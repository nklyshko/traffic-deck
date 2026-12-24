package decoderworkspace

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func hostPythonFixture(t *testing.T) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 is not installed")
	}
	venv := filepath.Join(t.TempDir(), "host")
	if out, err := exec.Command(python, "-I", "-m", "venv", "--without-pip", venv).CombinedOutput(); err != nil {
		t.Fatalf("prepare host interpreter: %v\n%s", err, out)
	}
	python = filepath.Join(venv, "bin", "python")
	out, err := exec.Command(python, "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))").Output()
	if err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(strings.TrimSpace(string(out)), "trafficdeck_decoders")
	writeTestFile(t, filepath.Join(pkg, "__init__.py"), "", 0600)
	writeTestFile(t, filepath.Join(pkg, "host.py"), `import json
print(json.dumps({"api_version": 1, "diagnostics": [], "entry_point_packages": ["demo-decoder"], "decoders": [{"name":"demo", "transport":1}], "origin": "selected"}))
`, 0600)
	return python
}

func shadowHostFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	pkg := filepath.Join(dir, "trafficdeck_decoders")
	writeTestFile(t, filepath.Join(pkg, "__init__.py"), "", 0600)
	writeTestFile(t, filepath.Join(pkg, "host.py"), "raise RuntimeError('working-directory host was imported')\n", 0600)
	return dir
}

func pythonProxy(python string) string {
	return "#!/bin/sh\nexec '" + strings.ReplaceAll(python, "'", "'\\''") + "' \"$@\"\n"
}

func TestSyncProbeAndManagedHostIgnorePythonPath(t *testing.T) {
	w, _ := fixture(t)
	python := hostPythonFixture(t)
	writeTestFile(t, w.python(), pythonProxy(python), 0700)
	t.Setenv("WORKSPACE_REAL_PYTHON", python)
	t.Setenv("PYTHONPATH", shadowHostFixture(t))
	launch, err := w.builtinLaunch("dev", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.probe(context.Background(), &launch, []string{"demo-decoder"}); err != nil {
		t.Fatal(err)
	}
	selected, err := w.Select(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{launch.Argv, selected.Argv} {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = shadowHostFixture(t)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("launch managed host: %v\n%s", err, out)
		}
		var result struct {
			Origin string `json:"origin"`
		}
		if err := json.Unmarshal(out, &result); err != nil || result.Origin != "selected" {
			t.Fatalf("unexpected managed host: %s (error %v)", out, err)
		}
	}
}

func TestSelectedHostIgnoresWorkingDirectory(t *testing.T) {
	w, _ := fixture(t)
	python := hostPythonFixture(t)
	writeTestFile(t, w.python(), pythonProxy(python), 0700)
	launch, err := w.Select(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(launch.Argv[0], launch.Argv[1:]...)
	cmd.Dir = shadowHostFixture(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("launch selected host: %v\n%s", err, out)
	}
	var result struct {
		Origin string `json:"origin"`
	}
	if err := json.Unmarshal(out, &result); err != nil || result.Origin != "selected" {
		t.Fatalf("unexpected host: %s (error %v)", out, err)
	}
	if _, err := os.Stat(w.home); !os.IsNotExist(err) {
		t.Fatalf("launch changed shared home: %v", err)
	}
}
