package main

import (
	"archive/zip"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/adminclient"
	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/admin"
	"github.com/nklyshko/traffic-deck/gateway/internal/decoderworkspace"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/server"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
	"github.com/nklyshko/traffic-deck/gateway/internal/supervisor"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// inTreeBuildBackend is a minimal PEP 517 build backend with zero build-time
// dependencies so uv builds fixture packages offline with an empty cache.
const inTreeBuildBackend = `import base64, hashlib, os, tomllib, zipfile
from pathlib import Path

def _norm(name):
    return name.replace("-", "_").replace(".", "_").lower()

def _metadata(proj):
    lines = ["Metadata-Version: 2.1", f"Name: {proj['name']}", f"Version: {proj['version']}"]
    if "requires-python" in proj:
        lines.append(f"Requires-Python: {proj['requires-python']}")
    for dep in proj.get("dependencies", []):
        lines.append(f"Requires-Dist: {dep}")
    return ("\n".join(lines) + "\n").encode("utf-8")

def _entry_points(proj):
    eps = proj.get("entry-points", {})
    out = []
    for group, mapping in eps.items():
        out.append(f"[{group}]")
        for k, v in mapping.items():
            out.append(f"{k} = {v}")
        out.append("")
    return "\n".join(out).encode("utf-8")

def _write_wheel(wheel_dir, editable=False):
    raw = tomllib.loads(Path("pyproject.toml").read_text())
    proj = dict(raw.get("project", {}))
    fallback = raw.get("tool", {}).get("test-backend", {})
    for k, v in fallback.items():
        proj.setdefault(k, v)
    if proj.get("fail-build"):
        raise RuntimeError("injected build hook failure")
    dist = _norm(proj["name"])
    ver = proj["version"]
    whl = f"{dist}-{ver}-py3-none-any.whl"
    dist_info = f"{dist}-{ver}.dist-info"
    records = []
    with zipfile.ZipFile(Path(wheel_dir) / whl, "w", zipfile.ZIP_DEFLATED) as z:
        def add(arc, data):
            z.writestr(arc, data)
            h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            records.append(f"{arc},sha256={h},{len(data)}")
        if editable:
            add(f"_{dist}_editable.pth", (str(Path("src").resolve()) + "\n").encode("utf-8"))
        else:
            src = Path("src")
            for p in sorted(src.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts:
                    add(p.relative_to(src).as_posix(), p.read_bytes())
        add(f"{dist_info}/METADATA", _metadata(proj))
        add(f"{dist_info}/WHEEL", b"Wheel-Version: 1.0\nGenerator: td-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        ep = _entry_points(proj)
        if ep:
            add(f"{dist_info}/entry_points.txt", ep)
        records.append(f"{dist_info}/RECORD,,")
        z.writestr(f"{dist_info}/RECORD", ("\n".join(records) + "\n").encode("utf-8"))
    return whl

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return _write_wheel(wheel_directory, editable=False)

def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    return _write_wheel(wheel_directory, editable=True)
`

type acceptanceFixture struct {
	t         *testing.T
	root      string
	repoRoot  string
	home      string
	prefix    string
	gitRoot   string
	pypiDir   string
	gitSrv    *httptest.Server
	pypiSrv   *httptest.Server
	gitMu     sync.Mutex
	gitStatus map[string]int
	gitGate   map[string]struct {
		started chan struct{}
		release chan struct{}
	}
}

func newAcceptanceFixture(t *testing.T) *acceptanceFixture {
	t.Helper()
	if _, err := exec.LookPath("uv"); err != nil {
		t.Skip("uv not installed")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	_, file, _, _ := runtime.Caller(0)
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "../../.."))
	devPython := filepath.Join(repoRoot, "decoders", "host", ".venv", "bin", "python")
	if _, err := os.Stat(devPython); err != nil {
		t.Skipf("dev decoder host venv missing (%v); run uv sync in decoders/host", err)
	}
	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatalf("git --exec-path: %v", err)
	}
	httpBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if _, err := os.Stat(httpBackend); err != nil {
		t.Skipf("git-http-backend not available at %s", httpBackend)
	}

	root := t.TempDir()
	f := &acceptanceFixture{
		t:         t,
		root:      root,
		repoRoot:  repoRoot,
		home:      filepath.Join(root, "home"),
		prefix:    filepath.Join(root, "prefix"),
		gitRoot:   filepath.Join(root, "git"),
		pypiDir:   filepath.Join(root, "pypi"),
		gitStatus: map[string]int{},
		gitGate: map[string]struct {
			started chan struct{}
			release chan struct{}
		}{},
	}
	for _, d := range []string{f.home, f.prefix, f.gitRoot, f.pypiDir, filepath.Join(f.prefix, "wheels")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Build an offline installed prefix with prebuilt first-party wheels and a
	// local wheelhouse containing grpcio & protobuf repacked from decoders/host/.venv.
	f.buildOfflinePrefix(devPython, "g111111111111", "")

	// Local PEP 503 simple index serving repacked runtime wheels + controlled test deps.
	f.pypiSrv = httptest.NewServer(http.HandlerFunc(f.servePyPI))
	t.Cleanup(f.pypiSrv.Close)

	// Local HTTPS Git server backed by git-http-backend with programmable failure/gating.
	f.gitSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		repoName := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
		f.gitMu.Lock()
		code := f.gitStatus[repoName]
		gate, gated := f.gitGate[repoName]
		if gated {
			delete(f.gitGate, repoName)
		}
		f.gitMu.Unlock()
		if gated {
			close(gate.started)
			<-gate.release
		}
		if code == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if code != 0 {
			http.Error(w, "injected git error", code)
			return
		}
		h := &cgi.Handler{
			Path: httpBackend,
			Env: []string{
				"GIT_PROJECT_ROOT=" + f.gitRoot,
				"GIT_HTTP_EXPORT_ALL=1",
				"PATH=" + os.Getenv("PATH"),
			},
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(f.gitSrv.Close)

	// Export the test HTTPS server's cert for both git and uv.
	caPath := filepath.Join(root, "ca.pem")
	cert, err := x509.ParseCertificate(f.gitSrv.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Local SSH delegation script so ssh://git@local.test/<repo>.git works offline.
	sshScript := filepath.Join(root, "fake-ssh.sh")
	sshBody := fmt.Sprintf(`#!/bin/sh
# Translate: ssh git@local.test "git-upload-pack '/repo.git'"
for last; do :; done
repo=$(printf '%%s' "$last" | sed -E "s/.*git-upload-pack[[:space:]]+['\"]?\/?([^'\"]+)['\"]?.*/\1/")
exec git-upload-pack "%s/$repo"
`, f.gitRoot)
	if err := os.WriteFile(sshScript, []byte(sshBody), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TRAFFIC_DECK_HOME", f.home)
	t.Setenv("TRAFFICDECK_SERVICE_DECODERS", "")
	t.Setenv("GATEWAY_DECODERS", "")
	t.Setenv("UV_CACHE_DIR", filepath.Join(root, "uv-cache"))
	t.Setenv("UV_DEFAULT_INDEX", f.pypiSrv.URL+"/simple/")
	t.Setenv("SSL_CERT_FILE", caPath)
	t.Setenv("GIT_SSL_CAINFO", caPath)
	t.Setenv("GIT_SSH_COMMAND", sshScript)
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	return f
}

func (f *acceptanceFixture) buildOfflinePrefix(devPython, commitTag, sdkExtraCode string) {
	f.t.Helper()
	// Symlink prefix venv to dev decoders/host/.venv for the bundled host & base Python.
	venvLink := filepath.Join(f.prefix, "venvs", "decoder_host")
	if _, err := os.Lstat(venvLink); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(venvLink), 0o700); err != nil {
			f.t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(f.repoRoot, "decoders", "host", ".venv"), venvLink); err != nil {
			f.t.Fatal(err)
		}
	}
	script := `import base64, hashlib, json, os, sys, sysconfig, tomllib, zipfile
from pathlib import Path

repo = Path(sys.argv[1])
prefix_wheels = Path(sys.argv[2])
pypi_dir = Path(sys.argv[3])
commit_tag = sys.argv[4]
sdk_extra = sys.argv[5]

def pack_first_party(proj_dir, src_rel, pkg_name, base_ver, extra_init=""):
    ver = f"{base_ver}+{commit_tag}"
    dist = pkg_name.replace("-", "_")
    dist_info = f"{dist}-{ver}.dist-info"
    whl_path = prefix_wheels / f"{dist}-{ver}-py3-none-any.whl"
    proj = tomllib.loads((proj_dir / "pyproject.toml").read_text())["project"]
    meta_lines = ["Metadata-Version: 2.1", f"Name: {pkg_name}", f"Version: {ver}"]
    if "requires-python" in proj:
        meta_lines.append(f"Requires-Python: {proj['requires-python']}")
    for dep in proj.get("dependencies", []):
        meta_lines.append(f"Requires-Dist: {dep}")
    records = []
    with zipfile.ZipFile(whl_path, "w", zipfile.ZIP_DEFLATED) as z:
        def add(arc, data):
            z.writestr(arc, data)
            h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            records.append(f"{arc},sha256={h},{len(data)}")
        src_root = proj_dir / src_rel
        for p in sorted(src_root.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc"):
                arc = p.relative_to(src_root.parent).as_posix()
                data = p.read_bytes()
                if extra_init and p.name == "__init__.py":
                    data += ("\n" + extra_init + "\n").encode("utf-8")
                add(arc, data)
        add(f"{dist_info}/METADATA", ("\n".join(meta_lines) + "\n").encode("utf-8"))
        add(f"{dist_info}/WHEEL", b"Wheel-Version: 1.0\nGenerator: td-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        records.append(f"{dist_info}/RECORD,,")
        z.writestr(f"{dist_info}/RECORD", ("\n".join(records) + "\n").encode("utf-8"))

for old in prefix_wheels.glob("*.whl"):
    old.unlink()
pack_first_party(repo / "decoders" / "sdk", "src/trafficdeck_decoder_sdk", "trafficdeck-decoder-sdk", "1.0.0", sdk_extra)
pack_first_party(repo / "decoders" / "host", "src/trafficdeck_decoders", "trafficdeck-decoder-host", "1.0.0")
pack_first_party(repo / "proto" / "python", "traffic", "trafficdeck-proto", "0.0.0")

# Repack third-party runtime wheels (grpcio, protobuf, typing_extensions) once from host venv.
purelib = Path(sysconfig.get_path("purelib"))
for dist_info in sorted(purelib.glob("*.dist-info")):
    name = dist_info.name.split("-")[0].lower()
    if name not in {"grpcio", "protobuf", "typing_extensions"}:
        continue
    wheel_txt = (dist_info / "WHEEL").read_text()
    tags = [line.split(":", 1)[1].strip() for line in wheel_txt.splitlines() if line.startswith("Tag:")]
    tag = tags[0] if tags else "py3-none-any"
    stem = dist_info.name[:-len(".dist-info")]
    whl_path = pypi_dir / f"{stem}-{tag}.whl"
    if whl_path.exists():
        continue
    with zipfile.ZipFile(whl_path, "w", zipfile.ZIP_DEFLATED) as z:
        for line in (dist_info / "RECORD").read_text().splitlines():
            rel = line.split(",", 1)[0]
            if not rel or rel.startswith("..") or "__pycache__" in rel.split("/"):
                continue
            src = purelib / rel
            if src.is_file():
                z.write(src, rel)
`
	cmd := exec.Command(devPython, "-I", "-c", script, f.repoRoot, filepath.Join(f.prefix, "wheels"), f.pypiDir, commitTag, sdkExtraCode)
	if out, err := cmd.CombinedOutput(); err != nil {
		f.t.Fatalf("buildOfflinePrefix: %v\n%s", err, out)
	}
}

func (f *acceptanceFixture) addPyPIWheel(name, version string) {
	f.t.Helper()
	dist := strings.ReplaceAll(strings.ToLower(name), "-", "_")
	whlName := fmt.Sprintf("%s-%s-py3-none-any.whl", dist, version)
	whlPath := filepath.Join(f.pypiDir, whlName)
	file, err := os.Create(whlPath)
	if err != nil {
		f.t.Fatal(err)
	}
	z := zip.NewWriter(file)
	writeEntry := func(arc, content string) {
		w, err := z.Create(arc)
		if err != nil {
			f.t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			f.t.Fatal(err)
		}
	}
	writeEntry(dist+"/__init__.py", fmt.Sprintf("VERSION = %q\n", version))
	di := fmt.Sprintf("%s-%s.dist-info/", dist, version)
	writeEntry(di+"METADATA", fmt.Sprintf("Metadata-Version: 2.1\nName: %s\nVersion: %s\n", name, version))
	writeEntry(di+"WHEEL", "Wheel-Version: 1.0\nGenerator: td-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
	writeEntry(di+"RECORD", "")
	if err := z.Close(); err != nil {
		f.t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		f.t.Fatal(err)
	}
}

func (f *acceptanceFixture) servePyPI(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(f.pypiDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	if strings.HasPrefix(p, "files/") {
		http.ServeFile(w, r, filepath.Join(f.pypiDir, filepath.Base(p)))
		return
	}
	if p == "simple" || p == "simple/" {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintln(w, "<html><body>")
		seen := map[string]bool{}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".whl") {
				continue
			}
			pkg := strings.ReplaceAll(strings.ToLower(strings.SplitN(e.Name(), "-", 2)[0]), "_", "-")
			if !seen[pkg] {
				seen[pkg] = true
				fmt.Fprintf(w, "<a href=\"%s/\">%s</a>\n", pkg, pkg)
			}
		}
		fmt.Fprintln(w, "</body></html>")
		return
	}
	if strings.HasPrefix(p, "simple/") {
		pkg := strings.Trim(strings.TrimPrefix(p, "simple/"), "/")
		pkgNorm := strings.ReplaceAll(strings.ToLower(pkg), "_", "-")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintln(w, "<html><body>")
		found := false
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".whl") {
				continue
			}
			name := strings.ReplaceAll(strings.ToLower(strings.SplitN(e.Name(), "-", 2)[0]), "_", "-")
			if name == pkgNorm {
				found = true
				fmt.Fprintf(w, "<a href=\"/files/%s\">%s</a>\n", e.Name(), e.Name())
			}
		}
		fmt.Fprintln(w, "</body></html>")
		if !found {
			http.NotFound(w, r)
		}
		return
	}
	http.NotFound(w, r)
}

type pkgSpec struct {
	distName         string
	moduleName       string
	version          string
	decoderName      string
	hostMatch        string
	tagValue         string
	bothCarriers     bool
	deps             []string
	noEntryPoint     bool
	importError      bool
	failBuild        bool
	omitProjectTable bool
	dynamicName      bool
}

func writeDecoderPackage(t *testing.T, dir string, s pkgSpec) {
	t.Helper()
	if s.version == "" {
		s.version = "0.1.0"
	}
	if s.moduleName == "" {
		s.moduleName = strings.ReplaceAll(s.distName, "-", "_")
	}
	if s.decoderName == "" {
		s.decoderName = s.distName
	}
	if s.hostMatch == "" {
		s.hostMatch = s.decoderName + ".test"
	}
	if err := os.MkdirAll(filepath.Join(dir, "src", s.moduleName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "_build.py"), []byte(inTreeBuildBackend), 0o600); err != nil {
		t.Fatal(err)
	}
	deps := append([]string{"trafficdeck-decoder-sdk>=1.0,<2"}, s.deps...)
	var depLines []string
	for _, d := range deps {
		depLines = append(depLines, fmt.Sprintf("%q", d))
	}
	var epBlock string
	if !s.noEntryPoint {
		epBlock = fmt.Sprintf("\n[project.entry-points.\"trafficdeck.decoders\"]\ntcp = %q\n", s.moduleName+":TCPDecoder")
		if s.bothCarriers {
			epBlock += fmt.Sprintf("ws = %q\n", s.moduleName+":WSDecoder")
		}
	}
	failBuildLine := ""
	if s.failBuild {
		failBuildLine = "fail-build = true\n"
	}
	var pyproject string
	switch {
	case s.omitProjectTable:
		pyproject = fmt.Sprintf(`[build-system]
requires = []
build-backend = "_build"
backend-path = ["."]

[tool.test-backend]
name = %q
version = %q
requires-python = ">=3.12"
dependencies = [%s]

[tool.test-backend.entry-points."trafficdeck.decoders"]
tcp = %q
`, s.distName, s.version, strings.Join(depLines, ", "), s.moduleName+":TCPDecoder")
	case s.dynamicName:
		pyproject = fmt.Sprintf(`[project]
dynamic = ["name"]
version = %q
requires-python = ">=3.12"
dependencies = [%s]
%s
[build-system]
requires = []
build-backend = "_build"
backend-path = ["."]

[tool.test-backend]
name = %q
`, s.version, strings.Join(depLines, ", "), epBlock, s.distName)
	default:
		pyproject = fmt.Sprintf(`[project]
name = %q
version = %q
requires-python = ">=3.12"
dependencies = [%s]
%s%s
[build-system]
requires = []
build-backend = "_build"
backend-path = ["."]
`, s.distName, s.version, strings.Join(depLines, ", "), failBuildLine, epBlock)
	}
	if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte(pyproject), 0o600); err != nil {
		t.Fatal(err)
	}
	var pySrc string
	if s.importError {
		pySrc = "raise RuntimeError('broken decoder import')\n"
	} else {
		pySrc = fmt.Sprintf(`from trafficdeck_decoder_sdk import Decoder, MatchRules, Message, Transport

TAG = %q

class _Session:
    def feed(self, chunk):
        return [Message(chunk.from_client, (TAG + ":").encode() + chunk.data)]

class TCPDecoder(Decoder):
    name = %q
    transport = Transport.TCP
    match_rules = (MatchRules(host=[%q]),)
    def new_session(self, conn):
        return _Session()

class WSDecoder(TCPDecoder):
    transport = Transport.WS
`, s.tagValue, s.decoderName, s.hostMatch)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", s.moduleName, "__init__.py"), []byte(pySrc), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

type gitRepo struct {
	t       *testing.T
	workDir string
	bareDir string
	name    string
	subdir  string
}

func (f *acceptanceFixture) newGitRepo(repoName, branch, subdir string, spec pkgSpec) (*gitRepo, string) {
	f.t.Helper()
	if branch == "" {
		branch = "main"
	}
	bareDir := filepath.Join(f.gitRoot, repoName+".git")
	workDir := filepath.Join(f.root, "work-"+repoName)
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	runGit(f.t, f.gitRoot, "init", "--bare", bareDir)
	runGit(f.t, bareDir, "config", "http.receivepack", "true")
	runGit(f.t, workDir, "init", "-b", branch)
	targetDir := workDir
	if subdir != "" {
		targetDir = filepath.Join(workDir, subdir)
	}
	writeDecoderPackage(f.t, targetDir, spec)
	runGit(f.t, workDir, "add", ".")
	runGit(f.t, workDir, "commit", "-m", "initial "+spec.tagValue)
	runGit(f.t, workDir, "remote", "add", "origin", bareDir)
	runGit(f.t, workDir, "push", "-u", "origin", branch)
	runGit(f.t, bareDir, "symbolic-ref", "HEAD", "refs/heads/"+branch)
	sha := runGit(f.t, workDir, "rev-parse", "HEAD")
	return &gitRepo{t: f.t, workDir: workDir, bareDir: bareDir, name: repoName, subdir: subdir}, sha
}

func (r *gitRepo) commit(branch string, spec pkgSpec) string {
	r.t.Helper()
	targetDir := r.workDir
	if r.subdir != "" {
		targetDir = filepath.Join(r.workDir, r.subdir)
	}
	writeDecoderPackage(r.t, targetDir, spec)
	runGit(r.t, r.workDir, "add", ".")
	runGit(r.t, r.workDir, "commit", "-m", "update "+spec.tagValue)
	runGit(r.t, r.workDir, "push", "origin", branch)
	return runGit(r.t, r.workDir, "rev-parse", "HEAD")
}

func (r *gitRepo) tag(name string, annotated bool) {
	r.t.Helper()
	if annotated {
		runGit(r.t, r.workDir, "tag", "-fa", name, "-m", "annotated "+name)
	} else {
		runGit(r.t, r.workDir, "tag", "-f", name)
	}
	runGit(r.t, r.workDir, "push", "--force", "origin", "refs/tags/"+name)
}

func (f *acceptanceFixture) httpsURL(repoName string) string {
	return f.gitSrv.URL + "/" + repoName + ".git"
}

func (f *acceptanceFixture) sshURL(repoName string) string {
	return "ssh://git@local.test/" + repoName + ".git"
}

type runningGateway struct {
	host    *supervisor.DecoderHost
	manager *decoderworkspace.Manager
	client  *adminclient.Client
	stop    func()
	unlock  func()
}

func (f *acceptanceFixture) startGateway(version string, decodersEnabled bool) *runningGateway {
	f.t.Helper()
	if decodersEnabled {
		f.t.Setenv("GATEWAY_DECODERS", "on")
	} else {
		f.t.Setenv("GATEWAY_DECODERS", "off")
	}
	// Construct a DecoderHost backed by our isolated offline prefix Workspace.
	w := decoderworkspace.New(f.home, "", f.prefix, version)
	host := supervisor.NewDecoderHostWithWorkspace(f.home, w, decodersEnabled, 10*time.Second, version)
	if err := host.Start(context.Background()); err != nil {
		f.t.Logf("host start (non-fatal): %v", err)
	}
	mgr := decoderworkspace.NewManager(w, host)
	stop, unlock, err := admin.Listen(f.home, func() admin.Handler { return mgr })
	if err != nil {
		host.Close()
		f.t.Fatalf("admin.Listen: %v", err)
	}
	gw := &runningGateway{
		host:    host,
		manager: mgr,
		client:  adminclient.New(f.home),
		stop:    stop,
		unlock:  unlock,
	}
	return gw
}

func (g *runningGateway) shutdown() {
	g.stop()
	g.host.Close()
	g.unlock()
}

func TestAcceptanceSourcesUpdatesAndLocking(t *testing.T) {
	f := newAcceptanceFixture(t)
	f.addPyPIWheel("dep-helper", "1.0.0")
	f.addPyPIWheel("dep-only-b", "1.0.0")

	// Prepare local Git repos covering all source kinds.
	defaultRepo, defaultC1 := f.newGitRepo("dec-default", "main", "", pkgSpec{
		distName: "dec-default", tagValue: "d1", deps: []string{"dep-helper>=1.0"},
	})
	branchRepo, branchC1 := f.newGitRepo("dec-branch", "feat", "sub/pkg", pkgSpec{
		distName: "dec-branch", decoderName: "multi", tagValue: "b1", bothCarriers: true,
	})
	lightRepo, lightC1 := f.newGitRepo("dec-light", "main", "", pkgSpec{
		distName: "dec-light", tagValue: "l1", deps: []string{"dep-only-b>=1.0"},
	})
	lightRepo.tag("moving-light", false)

	annRepo, annC1 := f.newGitRepo("dec-ann", "main", "", pkgSpec{
		distName: "dec-ann", tagValue: "a1",
	})
	annRepo.tag("moving-ann", true)

	pinRepo, pinC1 := f.newGitRepo("dec-pin", "main", "", pkgSpec{
		distName: "dec-pin", tagValue: "p1",
	})
	_, _ = f.newGitRepo("dec-ssh", "main", "", pkgSpec{
		distName: "dec-ssh", tagValue: "s1",
	})
	authRepo, _ := f.newGitRepo("dec-auth", "main", "", pkgSpec{
		distName: "dec-auth", tagValue: "auth1",
	})
	_ = authRepo
	f.gitMu.Lock()
	f.gitStatus["dec-auth.git"] = http.StatusUnauthorized
	f.gitMu.Unlock()

	editableDir := filepath.Join(f.root, "editable-dec")
	writeDecoderPackage(t, editableDir, pkgSpec{distName: "dec-editable", tagValue: "ed1"})

	gw := f.startGateway("0.4.0+g111111111111", true)
	defer gw.shutdown()
	ctx := context.Background()

	// 1. Install all source kinds.
	for _, req := range []*trafficv1.InstallDecoderRequest{
		{Source: f.httpsURL(defaultRepo.name)},
		{Source: f.httpsURL(branchRepo.name), Branch: "feat", Subdirectory: "sub/pkg"},
		{Source: f.httpsURL(lightRepo.name), Tag: "moving-light"},
		{Source: f.httpsURL(annRepo.name), Tag: "moving-ann"},
		{Source: f.httpsURL(pinRepo.name), Rev: pinC1},
		{Source: "git@local.test:dec-ssh.git"},
		{Source: editableDir, Editable: true},
	} {
		res, err := gw.client.Install(ctx, req)
		if err != nil {
			t.Fatalf("install %+v: %v", req, err)
		}
		if !res.GetChanged() || res.GetEnvId() == "" {
			t.Fatalf("expected committed change for %+v, got %+v", req, res)
		}
	}

	// Verify Inspect distinguishes 7 distributions from 8 registered decoders (multi has TCP+WS).
	state, err := gw.client.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !state.GetCompatible() || len(state.GetDistributions()) != 7 {
		t.Fatalf("expected 7 compatible distributions, got compatible=%v count=%d", state.GetCompatible(), len(state.GetDistributions()))
	}
	if len(state.GetRuntime().GetDecoders()) != 8 {
		t.Fatalf("expected 8 runtime registrations (including TCP+WS for dec-branch), got %d", len(state.GetRuntime().GetDecoders()))
	}

	// 2. Duplicate identity: same source idempotent (Git, SCP-SSH & editable); different source rejected.
	sameGit, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(defaultRepo.name)})
	if err != nil || sameGit.GetChanged() {
		t.Fatalf("same-source Git install should be idempotent: res=%+v err=%v", sameGit, err)
	}
	sameSCP, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.sshURL("dec-ssh")})
	if err != nil || sameSCP.GetChanged() {
		t.Fatalf("ssh:// install matching prior SCP-style git@ install should be idempotent: res=%+v err=%v", sameSCP, err)
	}
	sameEd, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: editableDir, Editable: true})
	if err != nil || sameEd.GetChanged() {
		t.Fatalf("same-source editable install should be idempotent: res=%+v err=%v", sameEd, err)
	}
	if _, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(defaultRepo.name), Branch: "main"}); !errors.Is(err, adminclient.ErrConflict) {
		t.Fatalf("expected ErrConflict for different source of same distribution, got %v", err)
	}

	// 3. Editable checkout mutation + restart without modifying checkout.
	writeDecoderPackage(t, editableDir, pkgSpec{distName: "dec-editable", tagValue: "ed2"})
	if _, err := gw.host.Reload(ctx, &trafficv1.ReloadDecodersRequest{Restart: true}); err != nil {
		t.Fatalf("restart after editable edit: %v", err)
	}
	matched := decoders.MatchFirst(decoders.ConnMeta{Transport: decoders.TCP, Names: []decoders.Name{{Value: "dec-editable.test", Source: decoders.NameSourceSNI}}})
	if matched == nil {
		t.Fatal("dec-editable not registered after restart")
	}
	sess := matched.NewSession(decoders.ConnMeta{Transport: decoders.TCP})
	msgs, err := sess.Feed(decoders.Turn{FromClient: true, Data: []byte("hi")}, "")
	_ = sess.Close()
	if err != nil || len(msgs) != 1 || string(msgs[0].Payload) != "ed2:hi" {
		t.Fatalf("editable restart did not load ed2: msgs=%+v err=%v", msgs, err)
	}

	// 4. Lock preservation: publish dep-helper 2.0.0; verify dep-helper stays 1.0.0 on prepare & updates.
	f.addPyPIWheel("dep-helper", "2.0.0")
	// Verify no-op update skips rebuild/restart.
	envBeforeNoop := state.GetEnvId()
	noopPrev, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{All: true})
	if err != nil || noopPrev.GetChanged() || noopPrev.GetPreviewId() != "" {
		t.Fatalf("expected no-op preview: prev=%+v err=%v", noopPrev, err)
	}
	if len(noopPrev.GetSkipped()) != 2 { // dec-pin + dec-editable
		t.Fatalf("expected 2 skipped (pin + editable), got %+v", noopPrev.GetSkipped())
	}
	if afterNoop, _ := gw.client.Inspect(ctx); afterNoop.GetEnvId() != envBeforeNoop {
		t.Fatal("no-op preview changed committed env")
	}

	// 5. Moved lightweight tag (unchanged version 0.1.0) + exact confirmed revision despite remote movement!
	lightC2 := lightRepo.commit("main", pkgSpec{distName: "dec-light", version: "0.1.0", tagValue: "l2", deps: []string{"dep-only-b>=1.0"}})
	lightRepo.tag("moving-light", false)
	prevLight, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-light"})
	if err != nil || !prevLight.GetChanged() || prevLight.GetPreviewId() == "" {
		t.Fatalf("expected moved lightweight tag preview: prev=%+v err=%v", prevLight, err)
	}
	// Advance remote to C3 BEFORE applying the confirmed preview!
	lightC3 := lightRepo.commit("main", pkgSpec{distName: "dec-light", version: "0.1.0", tagValue: "l3", deps: []string{"dep-only-b>=1.0"}})
	lightRepo.tag("moving-light", false)
	if lightC2 == lightC3 || lightC1 == lightC2 {
		t.Fatal("expected distinct commits")
	}
	appliedLight, err := gw.client.ApplyUpdate(ctx, prevLight.GetPreviewId())
	if err != nil {
		t.Fatalf("apply confirmed lightweight tag preview: %v", err)
	}
	// Verify exact C2 (NOT C3) was locked and activated, and unrelated Git revisions + dep-helper 1.0.0 preserved!
	var gotLightRev, gotDefaultRev, gotBranchRev string
	for _, d := range appliedLight.GetState().GetDistributions() {
		switch d.GetName() {
		case "dec-light":
			gotLightRev = d.GetLockedRevision()
		case "dec-default":
			gotDefaultRev = d.GetLockedRevision()
		case "dec-branch":
			gotBranchRev = d.GetLockedRevision()
		}
	}
	if gotLightRev != lightC2 {
		t.Fatalf("apply installed %s instead of confirmed %s (remote moved to %s)", gotLightRev, lightC2, lightC3)
	}
	if gotDefaultRev != defaultC1 || gotBranchRev != branchC1 {
		t.Fatalf("unrelated Git revisions changed: default=%s (want %s) branch=%s (want %s)", gotDefaultRev, defaultC1, gotBranchRev, branchC1)
	}
	lockBytes, err := os.ReadFile(filepath.Join(f.home, "decoder-env", "envs", appliedLight.GetEnvId(), "uv.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lockBytes), "name = \"dep-helper\"\nversion = \"1.0.0\"") {
		t.Fatalf("dep-helper was not preserved at 1.0.0 in uv.lock")
	}

	// 6. Moved annotated tag at unchanged version 0.1.0 + stale preview on restart & committed mutation.
	annC2 := annRepo.commit("main", pkgSpec{distName: "dec-ann", version: "0.1.0", tagValue: "a2"})
	annRepo.tag("moving-ann", true)
	if annC1 == annC2 {
		t.Fatal("expected distinct annotated tag commit")
	}
	prevAnnStale, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-ann"})
	if err != nil || !prevAnnStale.GetChanged() {
		t.Fatalf("preview annotated tag: %+v err=%v", prevAnnStale, err)
	}
	// Restart Gateway -> preview must become stale!
	gw.shutdown()
	gw = f.startGateway("0.4.0+g111111111111", true)
	defer gw.shutdown()
	if _, err := gw.client.ApplyUpdate(ctx, prevAnnStale.GetPreviewId()); !errors.Is(err, adminclient.ErrStalePreview) {
		t.Fatalf("expected ErrStalePreview after Gateway restart, got %v", err)
	}
	// Preview again, then commit an unrelated prepare -> preview becomes stale!
	prevAnnStale2, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-ann"})
	if err != nil || !prevAnnStale2.GetChanged() {
		t.Fatalf("re-preview annotated tag: %+v err=%v", prevAnnStale2, err)
	}
	if _, err := gw.client.Prepare(ctx); err != nil {
		t.Fatalf("prepare invalidating preview: %v", err)
	}
	if _, err := gw.client.ApplyUpdate(ctx, prevAnnStale2.GetPreviewId()); !errors.Is(err, adminclient.ErrStalePreview) {
		t.Fatalf("expected ErrStalePreview after committed mutation, got %v", err)
	}
	// Fresh preview & apply succeeds for moved annotated tag.
	prevAnn, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-ann"})
	if err != nil || !prevAnn.GetChanged() {
		t.Fatalf("fresh preview annotated tag: %+v err=%v", prevAnn, err)
	}
	appliedAnn, err := gw.client.ApplyUpdate(ctx, prevAnn.GetPreviewId())
	if err != nil {
		t.Fatalf("apply annotated tag: %v", err)
	}
	for _, d := range appliedAnn.GetState().GetDistributions() {
		if d.GetName() == "dec-ann" && d.GetLockedRevision() != annC2 {
			t.Fatalf("dec-ann rev=%s want %s", d.GetLockedRevision(), annC2)
		}
	}

	// 7. Bulk --all failure atomicity: branch moves, annotated repo fails 500 -> whole preview fails!
	_ = branchRepo.commit("feat", pkgSpec{distName: "dec-branch", decoderName: "multi", tagValue: "b2", bothCarriers: true})
	f.gitMu.Lock()
	f.gitStatus["dec-ann.git"] = http.StatusInternalServerError
	f.gitMu.Unlock()
	if _, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{All: true}); err == nil {
		t.Fatal("expected bulk --all failure when one remote returns 500")
	}
	f.gitMu.Lock()
	delete(f.gitStatus, "dec-ann.git")
	f.gitMu.Unlock()

	// 8. Offline/auth diagnostics without secret leak or hang.
	if _, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL("dec-auth")}); err == nil {
		t.Fatal("expected 401 auth failure")
	}
	if _, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: "https://127.0.0.1:1/unreachable.git"}); err == nil {
		t.Fatal("expected unreachable diagnostic error")
	}

	// 9. Missing editable checkout blocks unrelated mutations, allows its own removal.
	if err := os.RemoveAll(editableDir); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.client.Prepare(ctx); err == nil {
		t.Fatal("expected missing editable checkout to block unrelated prepare")
	}
	if _, err := gw.client.Remove(ctx, "dec-editable"); err != nil {
		t.Fatalf("removing missing editable checkout failed: %v", err)
	}

	// 10. Inaccessible-source removal + unused transitive dependency cleanup (dep-only-b).
	f.gitMu.Lock()
	f.gitStatus["dec-light.git"] = http.StatusNotFound
	f.gitMu.Unlock()
	remLight, err := gw.client.Remove(ctx, "dec-light")
	if err != nil {
		t.Fatalf("removing inaccessible-source distribution failed: %v", err)
	}
	lockAfterRem, err := os.ReadFile(filepath.Join(f.home, "decoder-env", "envs", remLight.GetEnvId(), "uv.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(lockAfterRem), "dep-only-b") {
		t.Fatal("unused transitive dependency dep-only-b was not removed from uv.lock")
	}

	// 11. Final removal restores bundled default host offline (even with servers stopped!).
	for _, name := range []string{"dec-default", "dec-branch", "dec-ann", "dec-pin"} {
		if _, err := gw.client.Remove(ctx, name); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}
	f.gitSrv.Close()
	f.pypiSrv.Close()
	finalRes, err := gw.client.Remove(ctx, "dec-ssh")
	if err != nil {
		t.Fatalf("final offline removal failed: %v", err)
	}
	if finalRes.GetEnvId() != "" || finalRes.GetState().GetStatus() != string(decoderworkspace.StatusBuiltin) || len(finalRes.GetState().GetDistributions()) != 0 {
		t.Fatalf("expected bundled host after final removal, got %+v", finalRes)
	}
	if !finalRes.GetState().GetRuntime().GetRunning() {
		t.Fatalf("bundled host not running after final removal: %+v", finalRes.GetState().GetRuntime())
	}
}

func TestAcceptanceValidationFailureInjectionAndDisabledHost(t *testing.T) {
	f := newAcceptanceFixture(t)
	goodRepo, _ := f.newGitRepo("dec-good", "main", "", pkgSpec{distName: "dec-good", decoderName: "shared-name", tagValue: "g1"})
	badSDKRepo, _ := f.newGitRepo("dec-badsdk", "main", "", pkgSpec{distName: "dec-badsdk", deps: []string{"trafficdeck-decoder-sdk>=2.0"}})
	badBuildRepo, _ := f.newGitRepo("dec-badbuild", "main", "", pkgSpec{distName: "dec-badbuild", failBuild: true})
	badImportRepo, _ := f.newGitRepo("dec-badimport", "main", "", pkgSpec{distName: "dec-badimport", importError: true})
	noEPRepo, _ := f.newGitRepo("dec-noep", "main", "", pkgSpec{distName: "dec-noep", noEntryPoint: true})
	dupIDRepo, _ := f.newGitRepo("dec-dupid", "main", "", pkgSpec{distName: "dec-dupid", decoderName: "shared-name"})
	noProjRepo, _ := f.newGitRepo("dec-noproj", "main", "", pkgSpec{distName: "dec-noproj", omitProjectTable: true})
	noProjSubRepo, _ := f.newGitRepo("dec-noproj-sub", "main", "pkg/sub", pkgSpec{distName: "dec-noproj-sub", omitProjectTable: true})
	dynNameRepo, _ := f.newGitRepo("dec-dynname", "main", "", pkgSpec{distName: "dec-dynname", dynamicName: true})
	subGoodRepo, _ := f.newGitRepo("dec-sub-upd", "main", "pkg/sub", pkgSpec{distName: "dec-sub-upd", tagValue: "s1"})

	gw := f.startGateway("0.4.0+g111111111111", true)
	ctx := context.Background()

	goodRes, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(goodRepo.name)})
	if err != nil {
		gw.shutdown()
		t.Fatalf("install good: %v", err)
	}
	goodEnv := goodRes.GetEnvId()

	for _, tc := range []struct {
		name   string
		repo   string
		subdir string
	}{
		{"sdk-incompatible", badSDKRepo.name, ""},
		{"build-failure", badBuildRepo.name, ""},
		{"import-failure", badImportRepo.name, ""},
		{"missing-entrypoints", noEPRepo.name, ""},
		{"duplicate-runtime-id", dupIDRepo.name, ""},
		{"missing-project-table", noProjRepo.name, ""},
		{"missing-project-table-subdir", noProjSubRepo.name, "pkg/sub"},
		{"dynamic-project-name", dynNameRepo.name, ""},
	} {
		if _, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(tc.repo), Subdirectory: tc.subdir}); err == nil {
			gw.shutdown()
			t.Fatalf("%s unexpectedly succeeded", tc.name)
		}
		st, err := gw.client.Inspect(ctx)
		if err != nil || st.GetEnvId() != goodEnv || !st.GetRuntime().GetRunning() {
			gw.shutdown()
			t.Fatalf("after %s failure, committed env changed: env=%q want %q running=%v err=%v", tc.name, st.GetEnvId(), goodEnv, st.GetRuntime().GetRunning(), err)
		}
	}

	subRes, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(subGoodRepo.name), Branch: "main", Subdirectory: "pkg/sub"})
	if err != nil {
		gw.shutdown()
		t.Fatalf("install dec-sub-upd: %v", err)
	}
	subEnv := subRes.GetEnvId()
	_ = subGoodRepo.commit("main", pkgSpec{distName: "dec-sub-upd", tagValue: "s2", dynamicName: true})
	if _, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-sub-upd"}); err == nil {
		gw.shutdown()
		t.Fatal("PreviewUpdate accepted dynamic project.name in subdirectory")
	}
	_ = subGoodRepo.commit("main", pkgSpec{distName: "dec-sub-upd", tagValue: "s3", omitProjectTable: true})
	if _, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-sub-upd"}); err == nil {
		gw.shutdown()
		t.Fatal("PreviewUpdate accepted missing [project] table in subdirectory")
	}
	if st, err := gw.client.Inspect(ctx); err != nil || st.GetEnvId() != subEnv || !st.GetRuntime().GetRunning() {
		gw.shutdown()
		t.Fatalf("rejected update disrupted active host: env=%q want %q running=%v err=%v", st.GetEnvId(), subEnv, st.GetRuntime().GetRunning(), err)
	}
	gw.shutdown()

	// GATEWAY_DECODERS=off: still validates (accepts valid, rejects broken) without starting persistent host.
	fOff := newAcceptanceFixture(t)
	okRepo, _ := fOff.newGitRepo("dec-ok-off", "main", "", pkgSpec{distName: "dec-ok-off"})
	badRepo, _ := fOff.newGitRepo("dec-bad-off", "main", "", pkgSpec{distName: "dec-bad-off", noEntryPoint: true})
	gwOff := fOff.startGateway("0.4.0+g111111111111", false)
	defer gwOff.shutdown()

	if _, err := gwOff.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: fOff.httpsURL(badRepo.name)}); err == nil {
		t.Fatal("disabled host skipped probe validation for package without entry points")
	}
	resOff, err := gwOff.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: fOff.httpsURL(okRepo.name)})
	if err != nil {
		t.Fatalf("disabled host valid install failed: %v", err)
	}
	if resOff.GetEnvId() == "" || resOff.GetState().GetRuntime().GetRunning() {
		t.Fatalf("disabled host started persistent host or failed to commit: %+v", resOff)
	}
}

func TestAcceptanceConcurrencyExclusionDisconnectAndIsolation(t *testing.T) {
	f := newAcceptanceFixture(t)
	repoA, _ := f.newGitRepo("dec-conc-a", "main", "", pkgSpec{distName: "dec-conc-a", tagValue: "a1"})
	repoB, _ := f.newGitRepo("dec-conc-b", "main", "", pkgSpec{distName: "dec-conc-b", tagValue: "b1"})

	// Wire full Gateway gRPC TCP server alongside private Unix AdminService.
	ctx := context.Background()
	dataRoot := filepath.Join(f.root, "data")
	obj, err := objstore.NewFSStore(dataRoot)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dataRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	gw := f.startGateway("0.4.0+g111111111111", true)
	defer gw.shutdown()

	tcpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpSrv := grpc.NewServer()
	sources, services := server.Register(tcpSrv, st, obj, "", tcpLis.Addr().String(), false, false, false, gw.host)
	defer sources.Close()
	defer services.Close()
	go func() { _ = tcpSrv.Serve(tcpLis) }()
	defer tcpSrv.Stop()

	tcpConn, err := grpc.NewClient(tcpLis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	ctrl := trafficv1.NewControlServiceClient(tcpConn)
	ingest := trafficv1.NewIngestServiceClient(tcpConn)
	viewer := trafficv1.NewViewerServiceClient(tcpConn)

	// 1. Private service isolation & same-home lifetime lock exclusion.
	if _, err := trafficv1.NewAdminServiceClient(tcpConn).Inspect(ctx, &trafficv1.InspectDecodersRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("AdminService exposed on TCP server: %v", err)
	}
	if _, err := ctrl.ReloadDecoders(ctx, &trafficv1.ReloadDecodersRequest{Activate: true}); err == nil {
		t.Fatal("ControlService accepted activate=true")
	}
	if _, unlock2, err := admin.Listen(f.home, nil); err == nil {
		unlock2()
		t.Fatal("second Gateway acquired same TRAFFIC_DECK_HOME")
	}

	// Install repoA first so we can also test gated PreviewUpdate exclusion.
	if _, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(repoA.name)}); err != nil {
		t.Fatalf("install repoA: %v", err)
	}

	// 2. Capture active -> blocks mutations AND previews immediately (ErrBusy).
	capStream, err := ingest.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := capStream.Send(&trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Begin{Begin: &trafficv1.CaptureBegin{
		Shape: trafficv1.SourceShape_SOURCE_SHAPE_PCAP, Mode: trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE,
	}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := capStream.Recv(); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(repoB.name)}); !errors.Is(err, adminclient.ErrBusy) {
		t.Fatalf("expected ErrBusy for install during capture, got %v", err)
	}
	if _, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{All: true}); !errors.Is(err, adminclient.ErrBusy) {
		t.Fatalf("expected ErrBusy for preview during capture, got %v", err)
	}
	_ = capStream.Send(&trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_End{End: &trafficv1.CaptureEnd{}}})
	_ = capStream.CloseSend()
	_, _ = capStream.Recv()

	// 3. Standalone BeginDecode blocks Gateway mutations.
	relStandalone, err := supervisor.BeginDecode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.client.Prepare(ctx); !errors.Is(err, adminclient.ErrBusy) {
		relStandalone()
		t.Fatalf("expected ErrBusy when standalone BeginDecode held, got %v", err)
	}
	relStandalone()

	// 4. Gated mutation: blocks simultaneous client, capture, import, redecode, reload, standalone decode;
	// allows reads (Inspect, ListDecoders, ListSessions); survives client disconnect!
	started := make(chan struct{})
	release := make(chan struct{})
	f.gitMu.Lock()
	f.gitGate["dec-conc-b.git"] = struct {
		started chan struct{}
		release chan struct{}
	}{started: started, release: release}
	f.gitMu.Unlock()

	clientCtx, cancelClient := context.WithCancel(ctx)
	installDone := make(chan error, 1)
	go func() {
		_, err := gw.client.Install(clientCtx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(repoB.name)})
		installDone <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("timed out waiting for gated git fetch")
	}

	// Simultaneous client -> immediate ErrBusy.
	if _, err := gw.client.Prepare(ctx); !errors.Is(err, adminclient.ErrBusy) {
		close(release)
		t.Fatalf("expected ErrBusy for simultaneous client, got %v", err)
	}
	// Capture, ImportCapture, ReDecode, ReloadDecoders, standalone BeginDecode -> blocked!
	blockedCap, err := ingest.Capture(ctx)
	if err == nil {
		_ = blockedCap.Send(&trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Begin{Begin: &trafficv1.CaptureBegin{
			Shape: trafficv1.SourceShape_SOURCE_SHAPE_PCAP, Mode: trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE,
		}}})
		if _, err := blockedCap.Recv(); err == nil {
			close(release)
			t.Fatal("Capture succeeded during active mutation")
		}
	}
	if _, err := ctrl.ImportCapture(ctx, &trafficv1.ImportCaptureRequest{PcapPath: "/tmp/nonexistent.pcap"}); status.Code(err) != codes.FailedPrecondition {
		close(release)
		t.Fatalf("expected FailedPrecondition for ImportCapture during mutation, got %v", err)
	}
	redecStream, err := ctrl.ReDecode(ctx, &trafficv1.ReDecodeRequest{SessionId: "s1"})
	if err == nil {
		if _, err := redecStream.Recv(); status.Code(err) != codes.FailedPrecondition {
			close(release)
			t.Fatalf("expected FailedPrecondition for ReDecode during mutation, got %v", err)
		}
	}
	if _, err := ctrl.ReloadDecoders(ctx, &trafficv1.ReloadDecodersRequest{}); status.Code(err) != codes.FailedPrecondition {
		close(release)
		t.Fatalf("expected FailedPrecondition for ReloadDecoders during mutation, got %v", err)
	}
	if rel, err := supervisor.BeginDecode(); err == nil {
		rel()
		close(release)
		t.Fatal("standalone BeginDecode succeeded during active mutation")
	}

	// Uninterrupted reads!
	if _, err := gw.client.Inspect(ctx); err != nil {
		close(release)
		t.Fatalf("Inspect blocked during mutation: %v", err)
	}
	if _, err := ctrl.ListDecoders(ctx, &trafficv1.Empty{}); err != nil {
		close(release)
		t.Fatalf("ListDecoders blocked during mutation: %v", err)
	}
	if _, err := viewer.ListSessions(ctx, &trafficv1.ListSessionsRequest{}); err != nil {
		close(release)
		t.Fatalf("ListSessions blocked during mutation: %v", err)
	}

	// Disconnect client mid-mutation; release git gate; verify accepted mutation completes cleanly!
	cancelClient()
	<-installDone
	close(release)

	deadline := time.Now().Add(30 * time.Second)
	for {
		st, err := gw.client.Inspect(ctx)
		if err == nil && len(st.GetDistributions()) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("disconnected accepted mutation did not commit: st=%+v err=%v", st, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	_ = repoA.commit("main", pkgSpec{distName: "dec-conc-a", tagValue: "a2"})
	// Publish becomes visible to Inspect slightly before the disconnected mutation
	// finishes collect/unlock; retry only transient ErrBusy while preserving
	// immediate busy rejection in production.
	var prev *trafficv1.UpdatePreview
	busyDeadline := time.Now().Add(5 * time.Second)
	for {
		prev, err = gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-conc-a"})
		if err == nil || !errors.Is(err, adminclient.ErrBusy) || time.Now().After(busyDeadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || !prev.GetChanged() {
		t.Fatalf("preview repoA: %+v err=%v", prev, err)
	}
	// Start capture while awaiting human confirmation -> must succeed!
	cap2, err := ingest.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := cap2.Send(&trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Begin{Begin: &trafficv1.CaptureBegin{
		Shape: trafficv1.SourceShape_SOURCE_SHAPE_PCAP, Mode: trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE,
	}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cap2.Recv(); err != nil {
		t.Fatalf("capture blocked while awaiting human confirmation: %v", err)
	}
	// Apply while capture is running -> rejected (rechecked on apply!), preview kept valid.
	if _, err := gw.client.ApplyUpdate(ctx, prev.GetPreviewId()); !errors.Is(err, adminclient.ErrBusy) {
		t.Fatalf("expected ErrBusy for ApplyUpdate during capture, got %v", err)
	}
	_ = cap2.Send(&trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_End{End: &trafficv1.CaptureEnd{}}})
	_ = cap2.CloseSend()
	_, _ = cap2.Recv()

	// Once capture finishes, ApplyUpdate succeeds!
	if _, err := gw.client.ApplyUpdate(ctx, prev.GetPreviewId()); err != nil {
		t.Fatalf("ApplyUpdate after capture ended failed: %v", err)
	}
}

func TestAcceptanceUpgradesCompatibilityPrepareRecoveryAndLegacy(t *testing.T) {
	f := newAcceptanceFixture(t)
	f.addPyPIWheel("dep-helper", "1.0.0")
	repo, rev1 := f.newGitRepo("dec-upg", "main", "", pkgSpec{
		distName: "dec-upg", tagValue: "u1", deps: []string{"dep-helper>=1.0"},
	})

	legacyToml := filepath.Join(f.home, "decoders.toml")
	legacyPy := filepath.Join(f.home, "decoders", "legacy.py")
	if err := os.MkdirAll(filepath.Dir(legacyPy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyToml, []byte("packages = ['old']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPy, []byte("raise RuntimeError('must never execute')\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	gw := f.startGateway("0.4.0+g111111111111", true)
	res, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(repo.name)})
	if err != nil {
		gw.shutdown()
		t.Fatalf("install: %v", err)
	}
	env1 := res.GetEnvId()
	gw.shutdown()

	// 1. Go/UI-only installed upgrade (+g222222222222, identical wheel code) reuses env1 with zero network!
	devPython := filepath.Join(f.repoRoot, "decoders", "host", ".venv", "bin", "python")
	f.buildOfflinePrefix(devPython, "g222222222222", "")
	// Make Git server fail 500 during startup to prove startup performs zero network/resolution!
	f.gitMu.Lock()
	f.gitStatus["dec-upg.git"] = http.StatusInternalServerError
	f.gitMu.Unlock()

	gw = f.startGateway("0.4.0+g222222222222", true)
	st, err := gw.client.Inspect(ctx)
	if err != nil {
		gw.shutdown()
		t.Fatal(err)
	}
	if !st.GetCompatible() || st.GetEnvId() != env1 || !st.GetRuntime().GetRunning() {
		gw.shutdown()
		t.Fatalf("Go/UI-only upgrade did not reuse env1: compatible=%v env=%q want %q running=%v status=%q",
			st.GetCompatible(), st.GetEnvId(), env1, st.GetRuntime().GetRunning(), st.GetStatus())
	}
	// Legacy files detected in warnings, never loaded or deleted.
	if len(st.GetLegacyWarnings()) != 2 {
		gw.shutdown()
		t.Fatalf("expected 2 legacy warnings, got %+v", st.GetLegacyWarnings())
	}
	for _, p := range []string{legacyToml, legacyPy} {
		if _, err := os.Stat(p); err != nil {
			gw.shutdown()
			t.Fatalf("legacy file %s missing: %v", p, err)
		}
	}
	gw.shutdown()
	f.gitMu.Lock()
	delete(f.gitStatus, "dec-upg.git")
	f.gitMu.Unlock()

	// 2. Real SDK code change -> incompatible runtime on startup; declarations preserved; Gateway stays usable.
	f.buildOfflinePrefix(devPython, "g333333333333", "RUNTIME_BUMP = 2")
	gw = f.startGateway("0.4.0+g333333333333", true)
	st, err = gw.client.Inspect(ctx)
	if err != nil {
		gw.shutdown()
		t.Fatal(err)
	}
	if st.GetCompatible() || st.GetRuntime().GetRunning() || len(st.GetDistributions()) != 1 {
		gw.shutdown()
		t.Fatalf("expected incompatible stopped host with preserved declarations: %+v", st)
	}
	if !strings.Contains(st.GetStatus(), "prepare, update or remove") {
		gw.shutdown()
		t.Fatalf("missing recovery guidance: %q", st.GetStatus())
	}

	// 3. Explicit prepare adapts to new runtime WITHOUT advancing decoder revision or transitive deps
	// (even though remote moved to rev2 and dep-helper 2.0.0 is published!).
	f.addPyPIWheel("dep-helper", "2.0.0")
	rev2 := repo.commit("main", pkgSpec{distName: "dec-upg", tagValue: "u2", deps: []string{"dep-helper>=1.0"}})
	if rev1 == rev2 {
		t.Fatal("expected distinct commits")
	}
	prepRes, err := gw.client.Prepare(ctx)
	if err != nil {
		gw.shutdown()
		t.Fatalf("prepare on incompatible runtime failed: %v", err)
	}
	if !prepRes.GetState().GetCompatible() || !prepRes.GetState().GetRuntime().GetRunning() {
		gw.shutdown()
		t.Fatalf("prepare did not restore compatibility: %+v", prepRes.GetState())
	}
	if got := prepRes.GetState().GetDistributions()[0].GetLockedRevision(); got != rev1 {
		gw.shutdown()
		t.Fatalf("prepare silently advanced decoder revision to %s (want %s)", got, rev1)
	}
	envPrepared := prepRes.GetEnvId()
	prepLock, err := os.ReadFile(filepath.Join(f.home, "decoder-env", "envs", envPrepared, "uv.lock"))
	if err != nil {
		gw.shutdown()
		t.Fatal(err)
	}
	if !strings.Contains(string(prepLock), "name = \"dep-helper\"\nversion = \"1.0.0\"") {
		gw.shutdown()
		t.Fatalf("prepare did not preserve transitive dep-helper at 1.0.0:\n%s", prepLock)
	}
	gw.shutdown()

	envPreparedDir := filepath.Join(f.home, "decoder-env", "envs", envPrepared)
	for _, targetFile := range []string{"pyproject.toml", "uv.lock"} {
		fullPath := filepath.Join(envPreparedDir, targetFile)
		orig, err := os.ReadFile(fullPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte("not = [valid toml"), 0o600); err != nil {
			t.Fatal(err)
		}
		gwBad := f.startGateway("0.4.0+g333333333333", true)
		badState, err := gwBad.client.Inspect(ctx)
		gwBad.shutdown()
		if err := os.WriteFile(fullPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if err != nil {
			t.Fatalf("Inspect with corrupt %s: %v", targetFile, err)
		}
		if badState.GetCompatible() || badState.GetRuntime().GetRunning() {
			t.Fatalf("corrupt %s with intact .venv failed open: compatible=%v running=%v status=%q",
				targetFile, badState.GetCompatible(), badState.GetRuntime().GetRunning(), badState.GetStatus())
		}
	}

	// 4. Damaged .venv (host down) -> recovery via update advances to rev2!
	if err := os.Remove(filepath.Join(f.home, "decoder-env", "envs", envPrepared, ".venv", "bin", "python")); err != nil {
		t.Fatal(err)
	}
	gw = f.startGateway("0.4.0+g333333333333", true)
	prev, err := gw.client.PreviewUpdate(ctx, &trafficv1.PreviewUpdateRequest{Name: "dec-upg"})
	if err != nil || !prev.GetChanged() {
		gw.shutdown()
		t.Fatalf("preview on broken host failed: %+v err=%v", prev, err)
	}
	updRes, err := gw.client.ApplyUpdate(ctx, prev.GetPreviewId())
	if err != nil {
		gw.shutdown()
		t.Fatalf("apply on broken host failed: %v", err)
	}
	if !updRes.GetState().GetRuntime().GetRunning() || updRes.GetState().GetDistributions()[0].GetLockedRevision() != rev2 {
		gw.shutdown()
		t.Fatalf("update recovery failed: %+v", updRes.GetState())
	}
	envUpdated := updRes.GetEnvId()
	gw.shutdown()

	// 5. Damaged .venv (host down) -> recovery via remove restores bundled host!
	if err := os.Remove(filepath.Join(f.home, "decoder-env", "envs", envUpdated, ".venv", "bin", "python")); err != nil {
		t.Fatal(err)
	}
	gw = f.startGateway("0.4.0+g333333333333", true)
	defer gw.shutdown()
	remRes, err := gw.client.Remove(ctx, "dec-upg")
	if err != nil {
		t.Fatalf("remove on broken host failed: %v", err)
	}
	if !remRes.GetState().GetRuntime().GetRunning() || len(remRes.GetState().GetDistributions()) != 0 {
		t.Fatalf("remove recovery did not restore bundled host: %+v", remRes.GetState())
	}

	// Verify generation retention: only current (""), previous (envUpdated) should remain under envs/!
	entries, err := os.ReadDir(filepath.Join(f.home, "decoder-env", "envs"))
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, e := range entries {
		kept = append(kept, e.Name())
	}
	if !slices.Equal(kept, []string{envUpdated}) {
		t.Fatalf("expected only previous generation %s retained, got %v", envUpdated, kept)
	}
}

func TestAcceptanceOwnerHelper(t *testing.T) {
	if os.Getenv("TD_ACCEPTANCE_OWNER") != "1" {
		return
	}
	home := os.Getenv("TRAFFIC_DECK_HOME")
	prefix := os.Getenv("TD_ACCEPTANCE_PREFIX")
	ver := os.Getenv("TD_ACCEPTANCE_VERSION")
	pidFile := os.Getenv("TD_ACCEPTANCE_HOST_PID_FILE")
	w := decoderworkspace.New(home, "", prefix, ver)
	host := supervisor.NewDecoderHostWithWorkspace(home, w, true, 10*time.Second, ver)
	if err := host.Start(context.Background()); err != nil {
		os.Exit(2)
	}
	mgr := decoderworkspace.NewManager(w, host)
	_, _, err := admin.Listen(home, func() admin.Handler { return mgr })
	if err != nil {
		os.Exit(3)
	}
	if pidFile != "" {
		tmp := pidFile + ".tmp"
		_ = os.WriteFile(tmp, []byte(strconv.Itoa(host.ActivePID())), 0o600)
		_ = os.Rename(tmp, pidFile)
	}
	select {}
}

func TestAcceptanceGatewayInterruptionAndFusedTeardown(t *testing.T) {
	f := newAcceptanceFixture(t)
	repoA, _ := f.newGitRepo("dec-int-a", "main", "", pkgSpec{distName: "dec-int-a", tagValue: "a1"})
	repoB, _ := f.newGitRepo("dec-int-b", "main", "", pkgSpec{distName: "dec-int-b", tagValue: "b1"})

	ctx := context.Background()
	gw := f.startGateway("0.4.0+g111111111111", true)
	resA, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(repoA.name)})
	if err != nil {
		gw.shutdown()
		t.Fatalf("install repoA: %v", err)
	}
	envA := resA.GetEnvId()
	gw.shutdown()

	// Unrelated sibling process verifies orphan cleanup never signals other processes.
	unrelated := exec.Command("sleep", "60")
	if err := unrelated.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = unrelated.Process.Kill()
		_ = unrelated.Wait()
	})

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	startOwner := func(tag string) (*exec.Cmd, int) {
		t.Helper()
		pidFile := filepath.Join(f.root, "owner-host-"+tag+".pid")
		cmd := exec.Command(exe, "-test.run=^TestAcceptanceOwnerHelper$")
		cmd.Env = append(os.Environ(),
			"TD_ACCEPTANCE_OWNER=1",
			"TD_ACCEPTANCE_PREFIX="+f.prefix,
			"TD_ACCEPTANCE_VERSION=0.4.0+g111111111111",
			"TD_ACCEPTANCE_HOST_PID_FILE="+pidFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start owner %s: %v", tag, err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(pidFile); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
					return cmd, pid
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("owner %s did not report decoder host pid", tag)
		return nil, 0
	}

	owner1, hostPID1 := startOwner("after-commit")
	if err := owner1.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = owner1.Wait()
	exitDeadline := time.Now().Add(5 * time.Second)
	for !procExited(hostPID1) {
		if time.Now().After(exitDeadline) {
			_ = syscall.Kill(hostPID1, syscall.SIGKILL)
			t.Fatalf("detached decoder host pid %d survived owner SIGKILL", hostPID1)
		}
		time.Sleep(25 * time.Millisecond)
	}

	gw = f.startGateway("0.4.0+g111111111111", true)
	if _, err := gw.client.Prepare(ctx); err != nil {
		gw.shutdown()
		t.Fatalf("prepare 1 after SIGKILL: %v", err)
	}
	if _, err := gw.client.Prepare(ctx); err != nil {
		gw.shutdown()
		t.Fatalf("prepare 2 after SIGKILL: %v", err)
	}
	if st, err := gw.client.Inspect(ctx); err != nil || !st.GetCompatible() || !st.GetRuntime().GetRunning() {
		gw.shutdown()
		t.Fatalf("restarted Gateway unhealthy after two prepares: st=%+v err=%v", st, err)
	}
	currentAfterPrepares := gw.host.ActiveEnvID()
	gw.shutdown()

	owner2, hostPID2 := startOwner("before-commit")
	started := make(chan struct{})
	release := make(chan struct{})
	f.gitMu.Lock()
	f.gitGate["dec-int-b.git"] = struct {
		started chan struct{}
		release chan struct{}
	}{started: started, release: release}
	f.gitMu.Unlock()

	client := adminclient.New(f.home)
	go func() {
		_, _ = client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: f.httpsURL(repoB.name)})
	}()
	select {
	case <-started:
	case <-time.After(15 * time.Second):
		close(release)
		_ = owner2.Process.Kill()
		_ = owner2.Wait()
		t.Fatal("timed out waiting for in-flight mutation before SIGKILL")
	}
	if err := owner2.Process.Kill(); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	_ = owner2.Wait()
	exitDeadline = time.Now().Add(5 * time.Second)
	for !procExited(hostPID2) {
		if time.Now().After(exitDeadline) {
			_ = syscall.Kill(hostPID2, syscall.SIGKILL)
			t.Fatalf("detached decoder host pid %d survived pre-commit SIGKILL", hostPID2)
		}
		time.Sleep(25 * time.Millisecond)
	}

	gw = f.startGateway("0.4.0+g111111111111", true)
	st, err := gw.client.Inspect(ctx)
	if err != nil || !st.GetCompatible() || st.GetEnvId() != currentAfterPrepares || len(st.GetDistributions()) != 1 {
		gw.shutdown()
		t.Fatalf("pre-commit interruption did not recover committed pointer %s: st=%+v err=%v", currentAfterPrepares, st, err)
	}
	if envA == currentAfterPrepares {
		gw.shutdown()
		t.Fatalf("expected prepares to advance past %s", envA)
	}
	if procExited(unrelated.Process.Pid) {
		gw.shutdown()
		t.Fatal("unrelated process was terminated during recovery")
	}

	// Gate third-party discovery inside an editable package so SIGKILL strikes while
	// Registry() is still importing decoder code (before server.start()).
	barrierPkg := filepath.Join(f.root, "editable-barrier")
	writeDecoderPackage(t, barrierPkg, pkgSpec{distName: "dec-barrier", tagValue: "bar1"})
	barrierPy := `import os, sys, time
from pathlib import Path
from trafficdeck_decoder_sdk import Decoder, MatchRules, Message, Transport

_probe_only = os.environ.get("TD_BARRIER_PROBE_ONLY") == "1"
if not _probe_only or "--probe" in sys.argv:
    _ready = os.environ.get("TD_BARRIER_READY")
    _gate = os.environ.get("TD_BARRIER_GATE")
    if _ready:
        Path(_ready).write_text(str(os.getpid()))
    if _gate:
        while Path(_gate).exists():
            time.sleep(0.02)

class _Session:
    def feed(self, chunk):
        return [Message(chunk.from_client, chunk.data)]

class TCPDecoder(Decoder):
    name = "dec-barrier"
    transport = Transport.TCP
    match_rules = (MatchRules(host=["dec-barrier.test"]),)
    def new_session(self, conn):
        return _Session()
`
	if err := os.WriteFile(filepath.Join(barrierPkg, "src", "dec_barrier", "__init__.py"), []byte(barrierPy), 0o600); err != nil {
		gw.shutdown()
		t.Fatal(err)
	}
	if _, err := gw.client.Install(ctx, &trafficv1.InstallDecoderRequest{Source: barrierPkg, Editable: true}); err != nil {
		gw.shutdown()
		t.Fatalf("install dec-barrier: %v", err)
	}
	gw.shutdown()

	gateFile := filepath.Join(f.root, "discovery.gate")
	readyFile := filepath.Join(f.root, "discovery.ready")
	if err := os.WriteFile(gateFile, []byte("hold"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(gateFile) })

	owner3 := exec.Command(exe, "-test.run=^TestAcceptanceOwnerHelper$")
	owner3.Env = append(os.Environ(),
		"TD_ACCEPTANCE_OWNER=1",
		"TD_ACCEPTANCE_PREFIX="+f.prefix,
		"TD_ACCEPTANCE_VERSION=0.4.0+g111111111111",
		"TD_BARRIER_GATE="+gateFile,
		"TD_BARRIER_READY="+readyFile,
	)
	if err := owner3.Start(); err != nil {
		t.Fatal(err)
	}
	var blockedHostPID int
	waitReady := time.Now().Add(15 * time.Second)
	for time.Now().Before(waitReady) {
		if b, err := os.ReadFile(readyFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				blockedHostPID = pid
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if blockedHostPID == 0 {
		_ = os.Remove(gateFile)
		_ = owner3.Process.Kill()
		_ = owner3.Wait()
		t.Fatal("host did not enter discovery barrier")
	}

	// SIGKILL owner while Python is still blocked in discovery; pre-discovery parent watcher must exit host promptly.
	if err := owner3.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = owner3.Wait()
	exitDeadline = time.Now().Add(5 * time.Second)
	for !procExited(blockedHostPID) {
		if time.Now().After(exitDeadline) {
			_ = os.Remove(gateFile)
			_ = syscall.Kill(blockedHostPID, syscall.SIGKILL)
			t.Fatalf("discovery-blocked host pid %d survived owner SIGKILL", blockedHostPID)
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = os.Remove(gateFile)

	// SIGKILL owner while a candidate --probe is blocked in third-party discovery;
	// parent-death watcher must exit the probe before replacement recovery runs.
	probeGate := filepath.Join(f.root, "probe.gate")
	probeReady := filepath.Join(f.root, "probe.ready")
	probePidFile := filepath.Join(f.root, "owner-host-probe.pid")
	if err := os.WriteFile(probeGate, []byte("hold"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(probeGate) })

	owner4 := exec.Command(exe, "-test.run=^TestAcceptanceOwnerHelper$")
	owner4.Env = append(os.Environ(),
		"TD_ACCEPTANCE_OWNER=1",
		"TD_ACCEPTANCE_PREFIX="+f.prefix,
		"TD_ACCEPTANCE_VERSION=0.4.0+g111111111111",
		"TD_ACCEPTANCE_HOST_PID_FILE="+probePidFile,
		"TD_BARRIER_PROBE_ONLY=1",
		"TD_BARRIER_GATE="+probeGate,
		"TD_BARRIER_READY="+probeReady,
	)
	if err := owner4.Start(); err != nil {
		t.Fatal(err)
	}
	var hostPID4 int
	waitOwner4 := time.Now().Add(15 * time.Second)
	for time.Now().Before(waitOwner4) {
		if b, err := os.ReadFile(probePidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				hostPID4 = pid
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if hostPID4 == 0 {
		_ = os.Remove(probeGate)
		_ = owner4.Process.Kill()
		_ = owner4.Wait()
		t.Fatal("owner4 did not start persistent host")
	}

	go func() {
		_, _ = client.Prepare(ctx)
	}()
	var blockedProbePID int
	waitProbe := time.Now().Add(30 * time.Second)
	for time.Now().Before(waitProbe) {
		if b, err := os.ReadFile(probeReady); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				blockedProbePID = pid
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if blockedProbePID == 0 {
		_ = os.Remove(probeGate)
		_ = owner4.Process.Kill()
		_ = owner4.Wait()
		t.Fatal("candidate --probe did not enter discovery barrier")
	}
	if err := owner4.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = owner4.Wait()
	exitDeadline = time.Now().Add(5 * time.Second)
	for !procExited(blockedProbePID) || !procExited(hostPID4) {
		if time.Now().After(exitDeadline) {
			_ = os.Remove(probeGate)
			_ = syscall.Kill(blockedProbePID, syscall.SIGKILL)
			_ = syscall.Kill(hostPID4, syscall.SIGKILL)
			t.Fatalf("probe pid %d (exited=%v) or host pid %d (exited=%v) survived owner SIGKILL",
				blockedProbePID, procExited(blockedProbePID), hostPID4, procExited(hostPID4))
		}
		time.Sleep(25 * time.Millisecond)
	}
	gw = f.startGateway("0.4.0+g111111111111", true)
	if st, err := gw.client.Inspect(ctx); err != nil || !st.GetCompatible() || !st.GetRuntime().GetRunning() {
		gw.shutdown()
		t.Fatalf("replacement Gateway unhealthy after probe interruption: st=%+v err=%v", st, err)
	}
	gw.shutdown()
	_ = os.Remove(probeGate)

	hostClosed := false
	storeClosed := false
	expiredDeadline := time.Now().Add(-time.Second)
	teardownFused(
		expiredDeadline,
		func() { time.Sleep(10 * time.Millisecond) },
		func() { hostClosed = true },
		func() { storeClosed = true },
	)
	if !hostClosed || !storeClosed {
		t.Fatalf("teardownFused skipped cleanup after slow admin drain: hostClosed=%v storeClosed=%v", hostClosed, storeClosed)
	}
}
