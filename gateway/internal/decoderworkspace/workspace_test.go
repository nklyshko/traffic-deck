package decoderworkspace

import (
	"archive/zip"
	"bytes"

	"encoding/json"
	"errors"
	"fmt"
	"os"

	"path/filepath"

	"strings"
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
	info := strings.ReplaceAll(name, "-", "_") + "-" + version + ".dist-info/"
	if _, err := z.Create(info + "RECORD"); err != nil {
		return err
	}
	meta, err := z.Create(info + "METADATA")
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
	w := New(home, "", prefix, "0.4.0+g111111111111")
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
		venvDir := os.Getenv("UV_PROJECT_ENVIRONMENT")
		if venvDir == "" {
			venvDir = filepath.Join(dir, ".venv")
		}
		python := filepath.Join(venvDir, "bin", "python")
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
	default:
		fail(errors.New("unexpected helper"))
	}
}
func sameRealPath(a, b string) bool {
	return resolveRealPath(a) == resolveRealPath(b)
}

func resolveRealPath(p string) string {
	p = filepath.Clean(p)
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		tail = append([]string{filepath.Base(p)}, tail...)
		p = parent
	}
}
