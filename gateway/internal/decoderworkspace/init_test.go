package decoderworkspace

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestInitProject(t *testing.T) {
	for _, transport := range []string{"", "tcp", "ws", "both"} {
		t.Run("transport-"+transport, func(t *testing.T) {
			w, log := fixture(t)
			dir := filepath.Join(t.TempDir(), "Example_Decoder")
			result, err := w.Init(context.Background(), dir, InitOptions{Transport: transport})
			if err != nil {
				t.Fatal(err)
			}
			wantTransport := transport
			if wantTransport == "" {
				wantTransport = "both"
			}
			if result.Name != "example-decoder" || result.Module != "example_decoder" || result.Transport != wantTransport || result.Synced {
				t.Fatalf("unexpected result: %+v", result)
			}
			for _, path := range []string{"README.md", ".gitignore", "pyproject.toml", "src/example_decoder/__init__.py", "src/example_decoder/decoder.py", "tests/test_decoder.py", "wheels/sdk-export.toml"} {
				if len(mustRead(t, filepath.Join(dir, path))) == 0 {
					t.Fatalf("empty generated file: %s", path)
				}
			}
			var project struct {
				Project struct {
					Name         string
					Dependencies []string
					EntryPoints  map[string]map[string]string `toml:"entry-points"`
				}
				Tool struct {
					UV struct {
						Sources map[string]struct{ Index string }
						Index   []struct {
							Name, URL, Format string
							Explicit          bool
						}
					}
				}
			}
			if _, err := toml.DecodeFile(filepath.Join(dir, "pyproject.toml"), &project); err != nil {
				t.Fatal(err)
			}
			wantEntries := map[string]string{}
			if wantTransport != "ws" {
				wantEntries[result.Name+"-tcp"] = result.Module + ":ExampleTCPDecoder"
			}
			if wantTransport != "tcp" {
				wantEntries[result.Name+"-ws"] = result.Module + ":ExampleWebSocketDecoder"
			}
			if project.Project.Name != result.Name || !reflect.DeepEqual(project.Project.Dependencies, []string{"trafficdeck-decoder-sdk>=1.0,<2"}) || !reflect.DeepEqual(project.Project.EntryPoints["trafficdeck.decoders"], wantEntries) {
				t.Fatalf("wrong package configuration: %+v; want entry points %v", project, wantEntries)
			}
			packageSource := string(mustRead(t, filepath.Join(dir, "src", result.Module, "__init__.py")))
			decoderSource := string(mustRead(t, filepath.Join(dir, "src", result.Module, "decoder.py")))
			testSource := string(mustRead(t, filepath.Join(dir, "tests", "test_decoder.py")))
			for class, enabled := range map[string]bool{"ExampleTCPDecoder": wantTransport != "ws", "ExampleWebSocketDecoder": wantTransport != "tcp"} {
				for path, source := range map[string]string{"package": packageSource, "decoder": decoderSource, "tests": testSource} {
					if strings.Contains(source, class) != enabled {
						t.Errorf("%s: class %s presence does not match transport %s", path, class, wantTransport)
					}
				}
			}
			if strings.Contains(decoderSource, "transports =") || strings.Count(decoderSource, `name = "`+result.Name+`"`) != 1 {
				t.Fatal("registrations must share a runtime name and declare singular transports")
			}
			if project.Tool.UV.Sources["trafficdeck-decoder-sdk"].Index != "trafficdeck-sdk" || len(project.Tool.UV.Index) != 1 || project.Tool.UV.Index[0].URL != "./wheels" || project.Tool.UV.Index[0].Format != "flat" || !project.Tool.UV.Index[0].Explicit {
				t.Fatalf("SDK is not sourced from the exported wheel: %+v", project.Tool.UV)
			}
			for path, content := range snapshotDir(t, dir) {
				if strings.Contains(string(content), w.prefix) || strings.Contains(string(content), w.home) {
					t.Errorf("nonportable path in %s", path)
				}
			}
			for _, path := range []string{".venv", "uv.lock", ".git"} {
				if _, err := os.Stat(filepath.Join(dir, path)); !os.IsNotExist(err) {
					t.Errorf("init without --sync created %s", path)
				}
			}
			if len(events(t, log)) != 0 {
				t.Fatal("default installed init executed tools")
			}
			if _, err := os.Stat(w.home); !os.IsNotExist(err) {
				t.Fatal("init touched runtime configuration/home")
			}
		})
	}
}

func TestInitGeneratedPythonTests(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 is not installed")
	}
	_, source, _, _ := runtime.Caller(0)
	sdk := filepath.Clean(filepath.Join(filepath.Dir(source), "../../../decoders/sdk/src"))
	const runner = `import sys, unittest
if sys.version_info < (3, 12):
    sys.exit(77)
sys.path[:0] = sys.argv[1:3]
suite = unittest.defaultTestLoader.discover(sys.argv[3])
result = unittest.TextTestRunner().run(suite)
sys.exit(not result.wasSuccessful())
`
	for _, transport := range []string{"tcp", "ws", "both"} {
		t.Run(transport, func(t *testing.T) {
			w, _ := fixture(t)
			dir := filepath.Join(t.TempDir(), "example")
			if _, err := w.Init(context.Background(), dir, InitOptions{Transport: transport}); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(python, "-I", "-c", runner, sdk, filepath.Join(dir, "src"), filepath.Join(dir, "tests"))
			out, err := cmd.CombinedOutput()
			if e, ok := err.(*exec.ExitError); ok && e.ExitCode() == 77 {
				t.Skip("Python 3.12+ is required")
			}
			if err != nil {
				t.Fatalf("generated Python tests failed: %v\n%s", err, out)
			}
			ignore := string(mustRead(t, filepath.Join(dir, ".gitignore")))
			if !strings.Contains(ignore, "wheels/\n") || !strings.Contains(ignore, "*.whl\n") {
				t.Fatal("generated SDK artifacts are not ignored")
			}
		})
	}
}

func TestInitExistingEmptyDirectory(t *testing.T) {
	w, _ := fixture(t)
	dir := t.TempDir()
	r, err := w.Init(context.Background(), dir, InitOptions{Name: "my.decoder"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "my-decoder" || r.Module != "my_decoder" {
		t.Fatalf("unexpected result: %+v", r)
	}
	before := snapshotDir(t, dir)
	if _, err := w.Init(context.Background(), dir, InitOptions{Name: "my-decoder"}); err == nil {
		t.Fatal("reinitialized a nonempty project")
	}
	if !reflect.DeepEqual(before, snapshotDir(t, dir)) {
		t.Fatal("modified existing project")
	}
}

func TestInitRefusesUnsafeTargetsAndNames(t *testing.T) {
	for _, kind := range []string{"nonempty", "git", "file", "symlink", "broken-symlink", "invalid-name", "keyword", "too-long", "reserved", "invalid-transport", "missing-target"} {
		t.Run(kind, func(t *testing.T) {
			w, log := fixture(t)
			root := t.TempDir()
			dir := filepath.Join(root, "project")
			opts := InitOptions{Name: "example"}
			switch kind {
			case "nonempty":
				writeTestFile(t, filepath.Join(dir, "keep"), "untouched", 0600)
			case "git":
				writeTestFile(t, filepath.Join(dir, ".git", "HEAD"), "untouched", 0600)
			case "file":
				writeTestFile(t, dir, "untouched", 0600)
			case "symlink", "broken-symlink":
				other := filepath.Join(root, "other")
				if kind == "symlink" {
					if err := os.Mkdir(other, 0700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(other, dir); err != nil {
					t.Skip(err)
				}
			case "invalid-name":
				opts.Name = "../unsafe"
			case "keyword":
				opts.Name = "class"
			case "too-long":
				opts.Name = strings.Repeat("x", 65)
			case "reserved":
				opts.Name = "trafficdeck-decoder-sdk"
			case "invalid-transport":
				opts.Transport = "udp"
			case "missing-target":
				dir = ""
			}
			before := initSnapshot(t, root)
			if _, err := w.Init(context.Background(), dir, opts); err == nil {
				t.Fatal("accepted unsafe input")
			}
			if !reflect.DeepEqual(before, initSnapshot(t, root)) {
				t.Fatal("modified rejected target")
			}
			if len(events(t, log)) != 0 {
				t.Fatal("ran tools on rejected input")
			}
		})
	}
}

func initSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			out[path] = "symlink:" + target
		} else if !entry.IsDir() {
			out[path] = string(mustRead(t, path))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestInitArtifactFailureLeavesTargetAlone(t *testing.T) {
	w, _ := fixture(t)
	if err := os.Remove(wheelPath(filepath.Join(w.prefix, "wheels"), "trafficdeck-decoder-sdk", "1.0.0+g111111111111")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := w.Init(context.Background(), dir, InitOptions{Name: "example"}); err == nil {
		t.Fatal("accepted missing SDK")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("artifact failure changed target: %v %v", entries, err)
	}
}

func TestInitSyncIsExplicitAndRetainsProjectOnFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[fail], func(t *testing.T) {
			w, log := fixture(t)
			if fail {
				t.Setenv("WORKSPACE_MODE", "sync")
			}
			dir := filepath.Join(t.TempDir(), "decoder space # ü")
			r, err := w.Init(context.Background(), dir, InitOptions{Name: "example", Sync: true})
			if (err != nil) != fail {
				t.Fatalf("unexpected error: %v", err)
			}
			if r.Synced == fail {
				t.Fatalf("wrong sync result: %+v", r)
			}
			if fail && !strings.Contains(err.Error(), "uv sync") {
				t.Fatalf("missing retry guidance: %v", err)
			}
			mustRead(t, filepath.Join(dir, "pyproject.toml"))
			events := events(t, log)
			if len(events) != 1 || events[0].Kind != "sync" || !sameRealPath(events[0].Dir, dir) || !reflect.DeepEqual(events[0].Args, []string{"sync"}) {
				t.Fatalf("wrong sync invocation: %+v", events)
			}
			if _, err := os.Stat(w.home); !os.IsNotExist(err) {
				t.Fatal("init enrolled project")
			}
		})
	}
}
