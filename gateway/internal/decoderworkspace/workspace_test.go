package decoderworkspace

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

type event struct {
	Kind      string
	Args      []string
	Dir       string
	PriorLock string
	PythonEnv string
}

func writeTestFile(t *testing.T, p, s string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
}
func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func makeWheel(path, name, version, contents string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	z := zip.NewWriter(f)
	meta, err := z.Create(strings.ReplaceAll(name, "-", "_") + "-" + version + ".dist-info/METADATA")
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(meta, "Metadata-Version: 2.3\nName: %s\nVersion: %s\n\n", name, version); err != nil {
		return err
	}
	code, err := z.Create("payload.py")
	if err != nil {
		return err
	}
	if _, err = code.Write([]byte(contents)); err != nil {
		return err
	}
	if err = z.Close(); err != nil {
		return err
	}
	return f.Close()
}
func wheelPath(dir, name, version string) string {
	return filepath.Join(dir, strings.ReplaceAll(name, "-", "_")+"-"+version+"-py3-none-any.whl")
}
func seedWheels(t *testing.T, dir, tag string) {
	t.Helper()
	for name, base := range baseVersions {
		v := base + "+" + tag
		if err := makeWheel(wheelPath(dir, name, v), name, v, tag+name); err != nil {
			t.Fatal(err)
		}
	}
}
func helperScript(t *testing.T, kind string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return "#!/bin/sh\nexec '" + strings.ReplaceAll(exe, "'", "'\\''") + "' -test.run=^TestCommandHelper$ -- " + kind + " \"$@\"\n"
}
func fixture(t *testing.T) (*Workspace, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	prefix := filepath.Join(root, "install with spaces")
	bin := filepath.Join(root, "bin")
	log := filepath.Join(root, "events.jsonl")
	t.Setenv("WORKSPACE_HELPER", "1")
	t.Setenv("WORKSPACE_LOG", log)
	t.Setenv("WORKSPACE_MODE", "")
	t.Setenv("WORKSPACE_ABI", "abi-default")
	t.Setenv("WORKSPACE_BUSY", filepath.Join(root, "busy"))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeTestFile(t, filepath.Join(bin, "uv"), helperScript(t, "uv"), 0700)
	w := New(home, "", prefix)
	writeTestFile(t, w.python(), helperScript(t, "python"), 0700)
	seedWheels(t, filepath.Join(prefix, "wheels"), "g111111111111")
	return w, log
}
func events(t *testing.T, path string) []event {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []event
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e event
		if err = json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}
func countEvents(t *testing.T, path, kind string) int {
	t.Helper()
	n := 0
	for _, e := range events(t, path) {
		if e.Kind == kind {
			n++
		}
	}
	return n
}
func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func emit(e event) {
	p := os.Getenv("WORKSPACE_LOG")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	b = append(b, '\n')
	if _, err = f.Write(b); err != nil {
		panic(err)
	}
}

// Subprocesses are the fake tools, so argv, environment, cwd and flock behavior
// exercise the same OS boundaries as real uv and Python without network access.
func TestCommandHelper(t *testing.T) {
	if os.Getenv("WORKSPACE_HELPER") != "1" {
		return
	}
	var args []string
	for i, s := range os.Args {
		if s == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	if len(args) == 0 {
		return
	}
	kind := args[0]
	args = args[1:]
	fail := func(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(17) }
	switch kind {
	case "python":
		if contains(args, "-c") {
			emit(event{Kind: "abi", Args: args})
			fmt.Printf("[\"cpython\",\"%s\",\"linux-x86_64\",\"platform\"]\n", os.Getenv("WORKSPACE_ABI"))
			os.Exit(0)
		}
		emit(event{Kind: "probe", Args: args, PythonEnv: os.Getenv("DECODER_RUNTIME_ID") + ":" + os.Getenv("DECODER_GENERATION")})
		switch os.Getenv("WORKSPACE_MODE") {
		case "probe-exit":
			fail(errors.New("bad import"))
		case "probe-json":
			fmt.Print("not json")
			os.Exit(0)
		case "probe-diagnostics":
			fmt.Print(`{"api_version":1,"diagnostics":[{"source":"plugin","error":"bad import"}]}`)
			os.Exit(0)
		case "probe-contract":
			fmt.Print(`{"api_version":2,"diagnostics":[]}`)
			os.Exit(0)
		}
		fmt.Print(`{"api_version":1,"diagnostics":[]}`)
		os.Exit(0)
	case "uv":
		dir, _ := os.Getwd()
		prior, _ := os.ReadFile(filepath.Join(dir, "uv.lock"))
		e := event{Kind: args[0], Args: args, Dir: dir, PriorLock: string(prior), PythonEnv: os.Getenv("UV_PROJECT_ENVIRONMENT")}
		emit(e)
		if args[0] == "build" {
			output := ""
			for i, a := range args {
				if a == "--out-dir" {
					output = args[i+1]
				}
			}
			var raw map[string]any
			if _, err := toml.DecodeFile(filepath.Join(args[len(args)-1], "pyproject.toml"), &raw); err != nil {
				fail(err)
			}
			p := raw["project"].(map[string]any)
			name := p["name"].(string)
			version := p["version"].(string)
			if err := makeWheel(wheelPath(output, name, version), name, version, "built "+version); err != nil {
				fail(err)
			}
			os.Exit(0)
		}
		if args[0] == "pip" {
			if os.Getenv("WORKSPACE_MODE") == "check" {
				fail(errors.New("incompatible dependency"))
			}
			os.Exit(0)
		}
		if args[0] != "sync" {
			fail(errors.New("unexpected uv command"))
		}
		if os.Getenv("WORKSPACE_MODE") == "concurrent" {
			busy := os.Getenv("WORKSPACE_BUSY")
			if err := os.Mkdir(busy, 0700); err != nil {
				fail(errors.New("overlapping uv sync"))
			}
			defer os.Remove(busy)
			time.Sleep(80 * time.Millisecond)
		}
		python := filepath.Join(dir, ".venv", "bin", "python")
		if err := os.MkdirAll(filepath.Dir(python), 0700); err != nil {
			fail(err)
		}
		exe, _ := os.Executable()
		script := "#!/bin/sh\nexec '" + strings.ReplaceAll(exe, "'", "'\\''") + "' -test.run=^TestCommandHelper$ -- python \"$@\"\n"
		if realPython := os.Getenv("WORKSPACE_REAL_PYTHON"); realPython != "" {
			script = pythonProxy(realPython)
		}
		if err := os.WriteFile(python, []byte(script), 0700); err != nil {
			fail(err)
		}
		lockData := prior
		if len(lockData) == 0 {
			lockData = []byte("resolved-git-commit=111\n")
		}
		if contains(args, "--upgrade") {
			lockData = []byte("resolved-git-commit=222\n")
		}
		if err := os.WriteFile(filepath.Join(dir, "uv.lock"), lockData, 0600); err != nil {
			fail(err)
		}
		if os.Getenv("WORKSPACE_MODE") == "sync" {
			fail(errors.New("resolution failed"))
		}
		if os.Getenv("WORKSPACE_MODE") == "concurrent" {
			_ = os.Remove(os.Getenv("WORKSPACE_BUSY"))
		}
		os.Exit(0)
	case "sync-workspace":
		launch, err := New(args[0], "", args[1]).Sync(context.Background(), true)
		if err != nil {
			fail(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(launch)
		os.Exit(0)
	case "hold-lock":
		unlock, err := lock(context.Background(), args[0])
		if err != nil {
			fail(err)
		}
		if err = os.WriteFile(args[1], []byte("ready"), 0600); err != nil {
			fail(err)
		}
		for {
			if _, err = os.Stat(args[2]); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		unlock()
		os.Exit(0)
	default:
		fail(errors.New("unknown helper"))
	}
}

func TestInstalledSelectionHasNoMutationOrUV(t *testing.T) {
	w, log := fixture(t)
	w.checkout = filepath.Join(t.TempDir(), "foreign checkout")
	launch, err := w.Select(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if launch.Status != "builtin" || launch.Generation != "" || !reflect.DeepEqual(launch.Argv, []string{w.python(), "-I", "-m", "trafficdeck_decoders.host"}) {
		t.Fatalf("selection: %+v", launch)
	}
	if _, err = os.Stat(w.home); !os.IsNotExist(err) {
		t.Fatalf("startup created home: %v", err)
	}
	if countEvents(t, log, "sync") != 0 || countEvents(t, log, "build") != 0 || countEvents(t, log, "probe") != 0 {
		t.Fatal("startup invoked a mutating tool")
	}
	if len(launch.RuntimeID) != 64 {
		t.Fatal("missing runtime identity")
	}
	writeTestFile(t, filepath.Join(w.home, "config.toml"), "[decoders]\npackages = ['external-decoder>=1,<2']\n", 0600)
	pending, err := w.Select(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pending.Status != "sync-required" || len(pending.Argv) == 0 || pending.RuntimeID != launch.RuntimeID {
		t.Fatalf("degraded selection: %+v", pending)
	}
}

func TestGenerationsPreserveLockUpgradeOnlyExplicitly(t *testing.T) {
	w, log := fixture(t)
	ctx := context.Background()
	first, err := w.Add(ctx, "decoder-demo>=1,<2", false)
	if err != nil {
		t.Fatal(err)
	}
	original := mustRead(t, first.Argv[0])
	firstDir := filepath.Dir(filepath.Dir(filepath.Dir(first.Argv[0])))
	unchanged, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Generation != first.Generation || countEvents(t, log, "sync") != 1 {
		t.Fatal("unchanged sync was not a no-op")
	}
	second, err := w.Add(ctx, "second-decoder>=1", false)
	if err != nil {
		t.Fatal(err)
	}
	if first.Generation == second.Generation || first.RuntimeID != second.RuntimeID {
		t.Fatal("sync did not make an isolated generation")
	}
	if !bytes.Equal(mustRead(t, first.Argv[0]), original) {
		t.Fatal("sync mutated live environment")
	}
	if _, err = os.Stat(firstDir); err != nil {
		t.Fatal("old generation removed")
	}
	third, err := w.Sync(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	var syncs []event
	for _, e := range events(t, log) {
		if e.Kind == "sync" {
			syncs = append(syncs, e)
		}
	}
	if len(syncs) != 3 || syncs[0].PriorLock != "" || syncs[1].PriorLock != "resolved-git-commit=111\n" || syncs[2].PriorLock != "resolved-git-commit=111\n" {
		t.Fatalf("locks not preserved: %+v", syncs)
	}
	for i, e := range syncs {
		if contains(e.Args, "--upgrade") != (i == 2) {
			t.Fatalf("unexpected upgrade args: %v", e.Args)
		}
		if !contains(e.Args, w.python()) || !contains(e.Args, "--no-python-downloads") {
			t.Fatalf("Python not pinned: %v", e.Args)
		}
		if e.PythonEnv != filepath.Join(e.Dir, ".venv") {
			t.Fatal("wrong final venv path")
		}
	}
	selected, err := w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Generation != third.Generation || selected.Status != "ready" {
		t.Fatalf("bad selection: %+v", selected)
	}
	for _, e := range events(t, log) {
		if e.Kind == "pip" && (!contains(e.Args, "--python") || !strings.HasPrefix(e.Args[len(e.Args)-1], filepath.Join(w.home, "decoder-runtimes"))) {
			t.Fatalf("check used wrong interpreter: %v", e.Args)
		}
		if e.Kind == "probe" && e.PythonEnv == ":" {
			t.Fatal("probe missing identity environment")
		}
	}
}

func TestFailedSyncLeavesActiveAndDesiredConfiguration(t *testing.T) {
	for _, mode := range []string{"sync", "check", "probe-exit", "probe-json", "probe-diagnostics", "probe-contract"} {
		t.Run(mode, func(t *testing.T) {
			w, _ := fixture(t)
			ctx := context.Background()
			first, err := w.Sync(ctx, false)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(w.home, "decoder-runtimes", first.RuntimeID)
			pointer := mustRead(t, filepath.Join(root, "active.toml"))
			oldPython := mustRead(t, first.Argv[0])
			t.Setenv("WORKSPACE_MODE", mode)
			if _, err = w.Add(ctx, "new-decoder>=0.2", false); err == nil {
				t.Fatal("failed sync succeeded")
			}
			if !bytes.Equal(pointer, mustRead(t, filepath.Join(root, "active.toml"))) || !bytes.Equal(oldPython, mustRead(t, first.Argv[0])) {
				t.Fatal("failed sync mutated active state")
			}
			_, desired, err := readConfig(w.home)
			if err != nil {
				t.Fatal(err)
			}
			if !contains(desired.Packages, "new-decoder>=0.2") {
				t.Fatal("failed add lost desired package")
			}
			launch, err := w.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if launch.Status != "pending" || launch.Generation != first.Generation {
				t.Fatalf("desired/active status: %+v", launch)
			}
			dirs, err := os.ReadDir(filepath.Join(root, "generations"))
			if err != nil || len(dirs) != 1 {
				t.Fatalf("failed generation remained: %v %v", dirs, err)
			}
		})
	}
}

func TestConfigPreservesUnrelatedKeysAndEditableSources(t *testing.T) {
	w, _ := fixture(t)
	config := filepath.Join(w.home, "config.toml")
	writeTestFile(t, config, "GATEWAY_VIEWER = 'web'\nGATEWAY_MCP = false\n[unrelated]\nvalue = 42\n[decoders]\ndependencies = ['msgpack>=1,<2']\nextra = 'keep'\n", 0600)
	editable := filepath.Join(t.TempDir(), "local decoder ; not a shell")
	writeTestFile(t, filepath.Join(editable, "pyproject.toml"), "[project]\nname='Local.Decoder'\nversion='0.1.0'\n", 0600)
	launch, err := w.Add(context.Background(), editable, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, d, err := readConfig(w.home)
	if err != nil {
		t.Fatal(err)
	}
	if raw["GATEWAY_VIEWER"] != "web" || raw["GATEWAY_MCP"] != false || raw["unrelated"].(map[string]any)["value"] != int64(42) || raw["decoders"].(map[string]any)["extra"] != "keep" {
		t.Fatalf("unrelated config lost: %#v", raw)
	}
	if !reflect.DeepEqual(d.Editable, []string{editable}) || !reflect.DeepEqual(d.Dependencies, []string{"msgpack>=1,<2"}) {
		t.Fatalf("declarations: %+v", d)
	}
	dir := filepath.Dir(filepath.Dir(filepath.Dir(launch.Argv[0])))
	var p map[string]any
	if _, err = toml.DecodeFile(filepath.Join(dir, "pyproject.toml"), &p); err != nil {
		t.Fatal(err)
	}
	uv := p["tool"].(map[string]any)["uv"].(map[string]any)
	sources := uv["sources"].(map[string]any)
	if _, ok := uv["index"]; ok {
		t.Fatal("replaced index")
	}
	if len(sources) != 4 {
		t.Fatalf("missing explicit sources: %#v", sources)
	}
	local := sources["local-decoder"].(map[string]any)
	if local["path"] != editable || local["editable"] != true {
		t.Fatalf("bad editable: %#v", local)
	}
	for _, name := range hostPackages {
		s := sources[name].(map[string]any)
		if !strings.HasPrefix(s["path"].(string), "wheels/") {
			t.Fatalf("not exact local wheel: %#v", s)
		}
	}
}

func TestRejectCredentialSpecsBeforeConfigMutation(t *testing.T) {
	w, log := fixture(t)
	for _, spec := range []string{"thing @ git+https://token@example.org/repo.git@tag", "thing @ https://user:pass@example.org/a.whl", "thing @ https://example.org/a.whl?access_token=secret", "--index-url=elsewhere", "thing\nother"} {
		if _, err := w.Add(context.Background(), spec, false); err == nil {
			t.Fatalf("accepted %q", spec)
		}
	}
	if _, err := os.Stat(w.home); !os.IsNotExist(err) {
		t.Fatal("invalid input mutated config")
	}
	if len(events(t, log)) != 0 {
		t.Fatal("invalid input ran executables")
	}
	for _, spec := range []string{"example-decoder>=1,<2", "example @ git+https://example.org/team/repo.git@v1.2", "example @ file:///tmp/a.whl"} {
		if err := validateSpec(spec); err != nil {
			t.Fatalf("rejected ordinary spec %q: %v", spec, err)
		}
	}
}

func TestRuntimeIdentityIsContentAndABISeparated(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()
	a, err := w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prefix2 := filepath.Join(t.TempDir(), "copy")
	seedWheels(t, filepath.Join(prefix2, "wheels"), "g111111111111")
	w2 := New(w.home, "ignored", prefix2)
	writeTestFile(t, w2.python(), helperScript(t, "python"), 0700)
	b, err := w2.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a.RuntimeID != b.RuntimeID {
		t.Fatal("path became runtime identity")
	}
	v := "1.0.0+g111111111111"
	if err = makeWheel(wheelPath(filepath.Join(prefix2, "wheels"), "trafficdeck-decoder-sdk", v), "trafficdeck-decoder-sdk", v, "different bytes same version"); err != nil {
		t.Fatal(err)
	}
	b, err = w2.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a.RuntimeID == b.RuntimeID {
		t.Fatal("wheel bytes not in identity")
	}
	t.Setenv("WORKSPACE_ABI", "other-abi")
	b, err = w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a.RuntimeID == b.RuntimeID {
		t.Fatal("ABI not in identity")
	}
}

func TestSelectedBrokenGenerationDoesNotFallBack(t *testing.T) {
	for _, broken := range []string{"python", "lock", "wheel", "pointer", "metadata"} {
		t.Run(broken, func(t *testing.T) {
			w, _ := fixture(t)
			ctx := context.Background()
			a, err := w.Sync(ctx, false)
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Dir(filepath.Dir(filepath.Dir(a.Argv[0])))
			switch broken {
			case "python":
				_ = os.Remove(a.Argv[0])
			case "lock":
				writeTestFile(t, filepath.Join(dir, "uv.lock"), "tampered", 0600)
			case "wheel":
				_ = os.Remove(wheelPath(filepath.Join(dir, "wheels"), "trafficdeck-decoder-sdk", "1.0.0+g111111111111"))
			case "pointer":
				writeTestFile(t, filepath.Join(w.home, "decoder-runtimes", a.RuntimeID, "active.toml"), "generation = '../../escape'\n", 0600)
			case "metadata":
				_ = os.Remove(filepath.Join(dir, "generation.toml"))
			}
			selected, err := w.Select(ctx)
			if err == nil || selected.Status != "unavailable" || len(selected.Argv) != 0 {
				t.Fatalf("silently fell back: %+v %v", selected, err)
			}
		})
	}
}

func TestInterprocessSyncSerializesAndKeepsBothGenerations(t *testing.T) {
	w, _ := fixture(t)
	t.Setenv("WORKSPACE_MODE", "concurrent")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	outputs := make([][]byte, 2)
	errs := make([]error, 2)
	for i := range outputs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=^TestCommandHelper$", "--", "sync-workspace", w.home, w.prefix)
			outputs[i], errs[i] = cmd.CombinedOutput()
		}(i)
	}
	wg.Wait()
	var ids []string
	for i, out := range outputs {
		if errs[i] != nil {
			t.Fatalf("child failed %v: %s", errs[i], out)
		}
		var a Launch
		if err = json.Unmarshal(out, &a); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		ids = append(ids, a.Generation)
	}
	if ids[0] == ids[1] {
		t.Fatal("generation collision")
	}
	a, err := w.Select(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := os.ReadDir(filepath.Join(w.home, "decoder-runtimes", a.RuntimeID, "generations"))
	if err != nil || len(dirs) != 2 {
		t.Fatalf("generations not retained: %v %v", dirs, err)
	}
}

func TestInterprocessLockWaitIsCancelable(t *testing.T) {
	fixture(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "lock")
	ready := filepath.Join(dir, "ready")
	release := filepath.Join(dir, "release")
	exe, _ := os.Executable()
	cmd := exec.Command(exe, "-test.run=^TestCommandHelper$", "--", "hold-lock", path, ready, release)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.WriteFile(release, []byte("release"), 0600); _ = cmd.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lock holder did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	unlock, err := lock(ctx, path)
	if unlock != nil {
		unlock()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock did not wait for other process: %v", err)
	}
}
