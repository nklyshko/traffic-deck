package decoderworkspace

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/textproto"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

var projects = map[string]string{
	"trafficdeck-decoder-sdk":  "decoders/sdk",
	"trafficdeck-decoder-host": "decoders/host",
	"trafficdeck-proto":        "proto/python",
	"trafficdeck-capture-sdk":  "capture/capture_sdk",
}
var baseVersions = map[string]string{"trafficdeck-decoder-sdk": "1.0.0", "trafficdeck-decoder-host": "1.0.0", "trafficdeck-proto": "0.0.0", "trafficdeck-capture-sdk": "0.0.0"}
var hostPackages = []string{"trafficdeck-decoder-host", "trafficdeck-decoder-sdk", "trafficdeck-proto"}

// Wheel records the actual distribution metadata, never a guessed filename version.
type Wheel struct {
	Name     string `toml:"name" json:"name"`
	Version  string `toml:"version" json:"version"`
	Filename string `toml:"filename" json:"filename"`
	SHA256   string `toml:"sha256" json:"sha256"`
	Path     string `toml:"-" json:"-"`
}

func readWheel(path string) (Wheel, error) {
	result := Wheel{Path: path, Filename: filepath.Base(path)}
	b, err := os.ReadFile(path)
	if err != nil {
		return result, err
	}
	result.SHA256 = digest(b)
	z, err := zip.OpenReader(path)
	if err != nil {
		return result, err
	}
	defer z.Close()
	count := 0
	for _, f := range z.File {
		if !strings.HasSuffix(f.Name, ".dist-info/METADATA") {
			continue
		}
		count++
		if f.UncompressedSize64 > 1024*1024 {
			return result, errors.New("wheel metadata exceeds limit")
		}
		r, err := f.Open()
		if err != nil {
			return result, err
		}
		data, err := io.ReadAll(io.LimitReader(r, 1024*1024+1))
		r.Close()
		if err != nil {
			return result, err
		}
		if len(data) > 1024*1024 {
			return result, errors.New("wheel metadata exceeds limit")
		}
		// Core Metadata may end immediately after the headers when there is no
		// description. MIMEHeader otherwise reports EOF for a valid hatchling wheel.
		headers, err := textproto.NewReader(bufio.NewReader(strings.NewReader(string(data) + "\n\n"))).ReadMIMEHeader()
		if err != nil {
			return result, err
		}
		result.Name = normalize(headers.Get("Name"))
		result.Version = headers.Get("Version")
	}
	if count != 1 || !packageName.MatchString(result.Name) || result.Version == "" || strings.ContainsAny(result.Version, "\r\n\x00/\\\" ") {
		return result, fmt.Errorf("invalid wheel metadata: %s", path)
	}
	bits := strings.Split(result.Filename, "-")
	if len(bits) < 5 || normalize(bits[0]) != result.Name || bits[1] != result.Version {
		return result, fmt.Errorf("wheel filename disagrees with metadata: %s", path)
	}
	if base, ok := baseVersions[result.Name]; ok && strings.SplitN(result.Version, "+", 2)[0] != base {
		return result, fmt.Errorf("%s must retain semantic base version %s (got %s)", result.Name, base, result.Version)
	}
	return result, nil
}
func wheelsAt(dir string, names []string) ([]Wheel, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, n := range names {
		wanted[n] = true
	}
	found := map[string]Wheel{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".whl") {
			continue
		}
		name := normalize(strings.SplitN(entry.Name(), "-", 2)[0])
		if !wanted[name] {
			continue
		}
		wheel, err := readWheel(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		if _, ok := found[wheel.Name]; ok {
			return nil, fmt.Errorf("ambiguous first-party wheels for %s", wheel.Name)
		}
		found[wheel.Name] = wheel
	}
	out := make([]Wheel, 0, len(names))
	for _, n := range names {
		a, ok := found[n]
		if !ok {
			return nil, fmt.Errorf("missing first-party wheel %s in %s", n, dir)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// sourceFiles captures only selected first-party project trees, excluding mutable
// tool output. Content, rather than mtimes or a checkout pathname, identifies dev code.
func (w *Workspace) sourceFiles(names []string) (map[string][]byte, string, error) {
	files := map[string][]byte{}
	selected := map[string]string{}
	for _, name := range names {
		selected[name] = projects[name]
		if name == "trafficdeck-decoder-sdk" || name == "trafficdeck-decoder-host" {
			for _, firstParty := range hostPackages {
				selected[firstParty] = projects[firstParty]
			}
		}
	}
	for _, name := range sortedNames(selected) {
		rel := projects[name]
		root := filepath.Join(w.checkout, rel)
		_, err := os.Stat(root)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", "tests":
					return filepath.SkipDir
				}
				if strings.HasSuffix(d.Name(), ".egg-info") {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "uv.lock" || d.Name() == "conftest.py" || strings.HasSuffix(d.Name(), ".pyc") || strings.HasSuffix(d.Name(), ".pyo") {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("source symlink not supported: %s", path)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(w.checkout, path)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(relative)] = b
			return nil
		})
		if err != nil {
			return nil, "", err
		}
	}
	// A root license can be referenced by a project's build configuration.
	for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt"} {
		b, err := os.ReadFile(filepath.Join(w.checkout, name))
		if err == nil {
			files[name] = b
		} else if !os.IsNotExist(err) {
			return nil, "", err
		}
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var input strings.Builder
	for _, k := range keys {
		input.WriteString(k)
		input.WriteByte(0)
		input.WriteString(digest(files[k]))
		input.WriteByte(0)
	}
	return files, digest([]byte(input.String())), nil
}
func (w *Workspace) devCommit(ctx context.Context) string {
	out, err := command(ctx, w.checkout, nil, "git", "rev-parse", "--verify", "HEAD")
	if err != nil {
		return "unknown"
	}
	candidate := strings.TrimSpace(string(out))
	if len(candidate) < 12 {
		return "unknown"
	}
	return candidate[:12]
}

func (w *Workspace) artifacts(ctx context.Context, names []string) ([]Wheel, string, error) {
	if w.prefix != "" {
		a, err := wheelsAt(filepath.Join(w.prefix, "wheels"), names)
		return a, "", err
	}
	if w.checkout == "" {
		return nil, "", errors.New("no executable-selected TrafficDeck checkout or prefix")
	}
	files, source, err := w.sourceFiles(names)
	if err != nil {
		return nil, "", err
	}
	// Key the dev wheel cache by both HEAD commit and Python source digest so warm
	// and cold builds across commits with identical Python trees match (ADR-0016 §6.1).
	commit := w.devCommit(ctx)
	dir := filepath.Join(w.checkout, ".decoder-build", "wheels", commit+"-"+source)
	unlock, err := lock(ctx, filepath.Join(w.checkout, ".decoder-build", "build.lock"))
	if err != nil {
		return nil, source, err
	}
	defer unlock()
	if a, err := wheelsAt(dir, names); err == nil {
		return a, source, nil
	}
	// A staged copy gives wheels their provenance version without editing source files.
	stage, err := os.MkdirTemp(filepath.Join(w.checkout, ".decoder-build"), "source-*")
	if err != nil {
		return nil, source, err
	}
	defer os.RemoveAll(stage)
	for p, b := range files {
		if err = atomicWrite(filepath.Join(stage, filepath.FromSlash(p)), b, 0600); err != nil {
			return nil, source, err
		}
	}
	versionSuffix := "+g" + commit + ".d" + source[:16]
	output := filepath.Join(stage, "wheels")
	if err = os.MkdirAll(output, 0700); err != nil {
		return nil, source, err
	}
	missing := make([]string, 0, len(names))
	for _, name := range names {
		if _, err := wheelsAt(dir, []string{name}); err == nil {
			continue
		}
		missing = append(missing, name)
		rel := projects[name]
		var project map[string]any
		path := filepath.Join(stage, rel, "pyproject.toml")
		if _, err = toml.DecodeFile(path, &project); err != nil {
			return nil, source, err
		}
		meta, ok := project["project"].(map[string]any)
		if !ok {
			return nil, source, errors.New("missing first-party project metadata")
		}
		if normalize(fmt.Sprint(meta["name"])) != name || meta["version"] != baseVersions[name] {
			return nil, source, fmt.Errorf("unexpected first-party project name or version for %s", name)
		}
		meta["version"] = baseVersions[name] + versionSuffix
		if err = writeTOML(path, project); err != nil {
			return nil, source, err
		}
		buildPython := w.python()
		if executable(buildPython) != nil {
			buildPython = "3.12"
		}
		if _, err = command(ctx, stage, []string{"UV_PYTHON_DOWNLOADS=never"}, "uv", "build", "--wheel", "--no-sources", "--python", buildPython, "--no-python-downloads", "--out-dir", output, filepath.Join(stage, rel)); err != nil {
			return nil, source, err
		}
	}
	built, err := wheelsAt(output, missing)
	if err != nil {
		return nil, source, err
	}
	// Merge new selectors into the same content-addressed cache, never replace bytes.
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, source, err
	}
	for _, a := range built {
		dest := filepath.Join(dir, a.Filename)
		if old, err := os.ReadFile(dest); err == nil {
			if digest(old) != a.SHA256 {
				return nil, source, errors.New("conflicting wheel in dev artifact cache")
			}
			continue
		} else if !os.IsNotExist(err) {
			return nil, source, err
		}
		if err = copyFile(a.Path, dest); err != nil {
			return nil, source, err
		}
	}
	a, err := wheelsAt(dir, names)
	return a, source, err
}

// ExportResult's manifest is portable: it has filenames and hashes, no app paths.
type ExportResult struct {
	Directory string
	Manifest  string
	BuildID   string
	Wheels    []Wheel
}
type exportManifest struct {
	FormatVersion      int     `toml:"format_version"`
	SDKContract        int     `toml:"sdk_contract"`
	Selector           string  `toml:"selector"`
	TrafficDeckVersion string  `toml:"trafficdeck_version,omitempty"`
	BuildID            string  `toml:"build_id"`
	SourceDigest       string  `toml:"source_digest,omitempty"`
	Wheels             []Wheel `toml:"wheels"`
}

func wheelDigest(wheels []Wheel, source string) string {
	parts := []string{source}
	for _, a := range wheels {
		parts = append(parts, a.Name, a.Version, a.SHA256)
	}
	return digest([]byte(strings.Join(parts, "\x00")))
}

func (w *Workspace) Export(ctx context.Context, dir, sdkSelector string) (ExportResult, error) {
	if sdkSelector == "" {
		sdkSelector = "all"
	}
	var names []string
	switch sdkSelector {
	case "decoders":
		names = []string{"trafficdeck-decoder-sdk"}
	case "capture":
		names = []string{"trafficdeck-capture-sdk", "trafficdeck-proto"}
	case "all":
		names = []string{"trafficdeck-capture-sdk", "trafficdeck-decoder-sdk", "trafficdeck-proto"}
	default:
		return ExportResult{}, fmt.Errorf("unknown SDK selector %q", sdkSelector)
	}
	var artifacts []Wheel
	var source string
	var err error
	if w.prefix == "" && sdkSelector == "all" {
		// The public decoder SDK must be the same artifact exported by either selector.
		var decoder, capture []Wheel
		var decoderSource, captureSource string
		decoder, decoderSource, err = w.artifacts(ctx, []string{"trafficdeck-decoder-sdk"})
		if err == nil {
			capture, captureSource, err = w.artifacts(ctx, []string{"trafficdeck-capture-sdk", "trafficdeck-proto"})
		}
		artifacts = append(decoder, capture...)
		sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].Name < artifacts[j].Name })
		source = digest([]byte(decoderSource + "\x00" + captureSource))
	} else {
		artifacts, source, err = w.artifacts(ctx, names)
	}
	if err != nil {
		return ExportResult{}, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return ExportResult{}, err
	}
	buildID := wheelDigest(artifacts, source)
	manifest := exportManifest{FormatVersion: 1, SDKContract: 1, Selector: sdkSelector, TrafficDeckVersion: w.buildVersion(), BuildID: buildID, SourceDigest: source, Wheels: artifacts}
	result := ExportResult{Directory: dir, Manifest: filepath.Join(dir, "sdk-export.toml"), BuildID: buildID, Wheels: artifacts}
	lockPath := filepath.Join(os.TempDir(), fmt.Sprintf("trafficdeck-sdk-export-%d-%s.lock", os.Getuid(), digest([]byte(dir))[:16]))
	unlock, err := lock(ctx, lockPath)
	if err != nil {
		return ExportResult{}, err
	}
	defer unlock()
	if err = os.MkdirAll(dir, 0755); err != nil {
		return ExportResult{}, err
	}
	var old exportManifest
	_, err = toml.DecodeFile(result.Manifest, &old)
	existing := err == nil
	if err != nil && !os.IsNotExist(err) {
		return ExportResult{}, fmt.Errorf("refuse foreign SDK export manifest: %w", err)
	}
	if existing {
		a, _ := json.Marshal(old)
		b, _ := json.Marshal(manifest)
		if string(a) != string(b) {
			return ExportResult{}, errors.New("conflicting SDK export; use a new directory or deliberately remove the old export")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ExportResult{}, err
	}
	wanted := map[string]Wheel{}
	for _, a := range artifacts {
		wanted[a.Filename] = a
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".whl") {
			continue
		}
		name := normalize(strings.SplitN(entry.Name(), "-", 2)[0])
		if name != "trafficdeck-decoder-sdk" && name != "trafficdeck-capture-sdk" && name != "trafficdeck-proto" {
			continue
		}
		expected, ok := wanted[entry.Name()]
		if !existing || !ok {
			return ExportResult{}, fmt.Errorf("refuse foreign or conflicting existing SDK wheel %s", entry.Name())
		}
		b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return ExportResult{}, err
		}
		if digest(b) != expected.SHA256 {
			return ExportResult{}, fmt.Errorf("SDK export checksum mismatch for %s", entry.Name())
		}
	}
	created := []string{}
	success := false
	defer func() {
		if !success {
			for _, p := range created {
				_ = os.Remove(p)
			}
		}
	}()
	for _, a := range artifacts {
		dest := filepath.Join(dir, a.Filename)
		if _, err = os.Lstat(dest); err == nil {
			if !existing {
				return ExportResult{}, errors.New("refuse existing export path")
			}
			continue
		} else if !os.IsNotExist(err) {
			return ExportResult{}, err
		}
		if err = copyFile(a.Path, dest); err != nil {
			return ExportResult{}, err
		}
		created = append(created, dest)
	}
	if !existing {
		if err = writeTOML(result.Manifest, manifest); err != nil {
			return ExportResult{}, err
		}
	}
	success = true
	return result, nil
}
