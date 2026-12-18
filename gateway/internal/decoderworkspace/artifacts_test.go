package decoderworkspace

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestReadWheelAcceptsMetadataWithoutTrailingBlankLine(t *testing.T) {
	for _, ending := range []string{"", "\n", "\r\n"} {
		path := wheelPath(t.TempDir(), "trafficdeck-decoder-sdk", "1.0.0+ghatchling")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		z := zip.NewWriter(f)
		meta, err := z.Create("trafficdeck_decoder_sdk-1.0.0+ghatchling.dist-info/METADATA")
		if err != nil {
			t.Fatal(err)
		}
		_, err = meta.Write([]byte("Metadata-Version: 2.3\nName: trafficdeck-decoder-sdk\nVersion: 1.0.0+ghatchling" + ending))
		if err != nil {
			t.Fatal(err)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		wheel, err := readWheel(path)
		if err != nil {
			t.Fatalf("valid header-only metadata ending %q: %v", ending, err)
		}
		if wheel.Version != "1.0.0+ghatchling" {
			t.Fatalf("wrong version: %+v", wheel)
		}
	}
}

func TestInstalledExportSelectorsIdempotenceAndChecksums(t *testing.T) {
	for _, selector := range []string{"decoders", "capture", "all", ""} {
		t.Run("selector-"+selector, func(t *testing.T) {
			w, log := fixture(t)
			out := filepath.Join(t.TempDir(), "wheel output")
			writeTestFile(t, filepath.Join(out, "unrelated.txt"), "leave alone", 0600)
			a, err := w.Export(context.Background(), out, selector)
			if err != nil {
				t.Fatal(err)
			}
			expected := map[string]int{"decoders": 1, "capture": 2, "all": 3, "": 3}[selector]
			if len(a.Wheels) != expected {
				t.Fatalf("wrong export: %+v", a)
			}
			before := mustRead(t, a.Manifest)
			if strings.Contains(string(before), w.prefix) {
				t.Fatal("export contains absolute installation path")
			}
			var manifest exportManifest
			if _, err = toml.DecodeFile(a.Manifest, &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.SDKContract != 1 || manifest.BuildID == "" {
				t.Fatalf("missing provenance: %+v", manifest)
			}
			for _, wheel := range a.Wheels {
				if wheel.Name == "trafficdeck-decoder-host" {
					t.Fatal("exported private host")
				}
				if digest(mustRead(t, filepath.Join(out, wheel.Filename))) != wheel.SHA256 {
					t.Fatal("wrong checksum")
				}
				if wheel.Name == "trafficdeck-decoder-sdk" && !strings.HasPrefix(wheel.Version, "1.0.0+") {
					t.Fatal("lost SDK base version")
				}
			}
			if _, err = w.Export(context.Background(), out, selector); err != nil {
				t.Fatal("not idempotent", err)
			}
			if !bytes.Equal(before, mustRead(t, a.Manifest)) {
				t.Fatal("idempotent export changed manifest")
			}
			if string(mustRead(t, filepath.Join(out, "unrelated.txt"))) != "leave alone" {
				t.Fatal("changed unrelated file")
			}
			if _, err = os.Stat(filepath.Join(out, ".sdk-export.lock")); !os.IsNotExist(err) {
				t.Fatalf("export left lockfile inside wheels directory: %v", err)
			}
			if len(events(t, log)) != 0 {
				t.Fatal("installed export ran an executable")
			}
		})
	}
}

func TestExportRefusesForeignOrChangedFiles(t *testing.T) {
	for _, kind := range []string{"foreign-manifest", "foreign-wheel", "conflicting-version", "changed-checksum", "changed-selector"} {
		t.Run(kind, func(t *testing.T) {
			w, _ := fixture(t)
			out := t.TempDir()
			preserve := filepath.Join(out, "unrelated.txt")
			writeTestFile(t, preserve, "keep", 0600)
			switch kind {
			case "foreign-manifest":
				writeTestFile(t, filepath.Join(out, "sdk-export.toml"), "owned = 'someone else'\n", 0600)
			case "foreign-wheel":
				v := "1.0.0+foreign"
				if err := makeWheel(wheelPath(out, "trafficdeck-decoder-sdk", v), "trafficdeck-decoder-sdk", v, "foreign"); err != nil {
					t.Fatal(err)
				}
			default:
				a, err := w.Export(context.Background(), out, "decoders")
				if err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "conflicting-version":
					old := wheelPath(filepath.Join(w.prefix, "wheels"), "trafficdeck-decoder-sdk", "1.0.0+g111111111111")
					_ = os.Remove(old)
					v := "1.0.0+new"
					if err = makeWheel(wheelPath(filepath.Join(w.prefix, "wheels"), "trafficdeck-decoder-sdk", v), "trafficdeck-decoder-sdk", v, "new"); err != nil {
						t.Fatal(err)
					}
				case "changed-checksum":
					writeTestFile(t, filepath.Join(out, a.Wheels[0].Filename), "tampered", 0600)
				case "changed-selector":
				}
			}
			before := snapshotDir(t, out)
			selector := "decoders"
			if kind == "changed-selector" {
				selector = "all"
			}
			if _, err := w.Export(context.Background(), out, selector); err == nil {
				t.Fatal("overwrote foreign export")
			}
			after := snapshotDir(t, out)
			for path, b := range before {
				if !bytes.Equal(b, after[path]) {
					t.Fatalf("changed %s", path)
				}
			}
		})
	}
}
func snapshotDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			out[p] = mustRead(t, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWheelMetadataAndAmbiguity(t *testing.T) {
	dir := t.TempDir()
	wrong := wheelPath(dir, "trafficdeck-decoder-sdk", "0.0.0+bad")
	if err := makeWheel(wrong, "trafficdeck-decoder-sdk", "0.0.0+bad", "bad base"); err != nil {
		t.Fatal(err)
	}
	if _, err := readWheel(wrong); err == nil {
		t.Fatal("accepted lost semantic base version")
	}
	_ = os.Remove(wrong)
	wrong = wheelPath(dir, "trafficdeck-decoder-sdk", "1.0.0+good")
	if err := makeWheel(wrong, "trafficdeck-decoder-host", "1.0.0+good", "name mismatch"); err != nil {
		t.Fatal(err)
	}
	if _, err := readWheel(wrong); err == nil {
		t.Fatal("trusted filename over metadata")
	}
	_ = os.Remove(wrong)
	for _, v := range []string{"1.0.0+first", "1.0.0+second"} {
		if err := makeWheel(wheelPath(dir, "trafficdeck-decoder-sdk", v), "trafficdeck-decoder-sdk", v, "ambiguous"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := wheelsAt(dir, []string{"trafficdeck-decoder-sdk"}); err == nil {
		t.Fatal("silently chose one ambiguous wheel")
	}
}

func devFixture(t *testing.T) (*Workspace, string) {
	t.Helper()
	installed, log := fixture(t)
	checkout := filepath.Join(t.TempDir(), "selected checkout")
	w := New(installed.home, checkout, "", "0.4.0-dev+g111111111111")
	for name, rel := range projects {
		writeTestFile(t, filepath.Join(checkout, rel, "pyproject.toml"), "[project]\nname = '"+name+"'\nversion = '"+baseVersions[name]+"'\n[build-system]\nrequires = ['hatchling']\nbuild-backend = 'hatchling.build'\n", 0600)
		writeTestFile(t, filepath.Join(checkout, rel, "source.py"), "source = 1\n", 0600)
	}
	writeTestFile(t, w.python(), helperScript(t, "python"), 0700)
	return w, log
}

func TestDevBuildExplicitContentProvenanceAndReuse(t *testing.T) {
	w, log := devFixture(t)
	ctx := context.Background()
	before := mustRead(t, filepath.Join(w.checkout, "decoders", "sdk", "pyproject.toml"))
	// Empty config selects the prepared dev host directly without building wheels.
	initial, err := w.Select(ctx)
	if err != nil || initial.Status != StatusBuiltin {
		t.Fatalf("empty dev select: %+v %v", initial, err)
	}
	if len(events(t, log)) != 0 {
		t.Fatal("dev startup built or ran tools")
	}
	if _, err := os.Stat(filepath.Join(w.checkout, ".decoder-build")); !os.IsNotExist(err) {
		t.Fatal("startup created dev cache")
	}
	a, err := w.Export(ctx, t.TempDir(), "decoders")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.Wheels[0].Version, "1.0.0+g") || !strings.Contains(a.Wheels[0].Version, ".d") {
		t.Fatalf("missing content provenance: %s", a.Wheels[0].Version)
	}
	if !bytes.Equal(before, mustRead(t, filepath.Join(w.checkout, "decoders", "sdk", "pyproject.toml"))) {
		t.Fatal("dev build mutated source version")
	}
	firstBuildCount := countEvents(t, log, "build")
	if firstBuildCount != 1 {
		t.Fatalf("SDK export built private packages: %d", firstBuildCount)
	}
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "packages = ['demo-decoder>=1']\n", 0600)
	first, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if countEvents(t, log, "build") != 3 {
		t.Fatal("sync did not reuse SDK and build only missing host/proto")
	}
	if _, err = w.Select(ctx); err != nil {
		t.Fatal(err)
	}
	if countEvents(t, log, "build") != 3 {
		t.Fatal("selection rebuilt cached dev artifacts")
	}
	// Tool outputs don't change source identity; actual source edits do, even without git.
	writeTestFile(t, filepath.Join(w.checkout, "decoders", "sdk", "__pycache__", "ignored.pyc"), "cache", 0600)
	selected, err := w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Status != StatusReady || selected.EnvID != first.EnvID {
		t.Fatalf("cache output invalidated dev env: %+v", selected)
	}
	writeTestFile(t, filepath.Join(w.checkout, "decoders", "sdk", "source.py"), "source = 2\n", 0600)
	stale, err := w.Select(ctx)
	if err != nil || stale.Status != StatusSyncRequired {
		t.Fatalf("dirty code did not require sync: %+v %v", stale, err)
	}
	second, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if second.EnvID == first.EnvID {
		t.Fatal("dirty source did not build new dev env")
	}
	if countEvents(t, log, "build") != 6 {
		t.Fatal("new source did not build exact new wheel set")
	}
	if _, err = os.Stat(first.Argv[0]); err != nil {
		t.Fatal("new dev env removed immediately previous live env")
	}
}

func TestFirstPartySourceCannotBeReplacedByEditable(t *testing.T) {
	w, _ := fixture(t)
	path := t.TempDir()
	writeTestFile(t, filepath.Join(path, "pyproject.toml"), "[project]\nname='trafficdeck_decoder_sdk'\n", 0600)
	if _, err := w.Add(context.Background(), path, true); err == nil {
		t.Fatal("editable project replaced first-party source")
	}
}

func TestDevWheelProvenanceMatchesAcrossWarmAndColdCommits(t *testing.T) {
	w, _ := devFixture(t)
	ctx := context.Background()
	gitEnv := []string{
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	}
	runGit := func(args ...string) string {
		t.Helper()
		out, err := command(ctx, w.checkout, gitEnv, "git", args...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init")
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	commit1 := runGit("rev-parse", "--verify", "HEAD")[:12]

	w1 := New(w.home, w.checkout, "", "0.4.0-dev+g"+commit1)
	first, err := w1.Export(ctx, t.TempDir(), "decoders")
	if err != nil {
		t.Fatalf("commit1 export: %v", err)
	}
	if !strings.HasPrefix(first.Wheels[0].Version, "1.0.0+g"+commit1+".d") {
		t.Fatalf("commit1 wheel version = %q, want prefix 1.0.0+g%s.d", first.Wheels[0].Version, commit1)
	}

	writeTestFile(t, filepath.Join(w.checkout, "unrelated.txt"), "go-only change\n", 0600)
	runGit("add", "unrelated.txt")
	runGit("commit", "-m", "unrelated change")
	commit2 := runGit("rev-parse", "--verify", "HEAD")[:12]
	if commit1 == commit2 {
		t.Fatal("expected distinct commits")
	}

	w2 := New(w.home, w.checkout, "", "0.4.0-dev+g"+commit2)
	warm, err := w2.Export(ctx, t.TempDir(), "decoders")
	if err != nil {
		t.Fatalf("commit2 warm export: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(w.checkout, ".decoder-build")); err != nil {
		t.Fatal(err)
	}
	cold, err := w2.Export(ctx, t.TempDir(), "decoders")
	if err != nil {
		t.Fatalf("commit2 cold export: %v", err)
	}

	if !strings.HasPrefix(warm.Wheels[0].Version, "1.0.0+g"+commit2+".d") {
		t.Fatalf("warm wheel version = %q, want commit2 prefix 1.0.0+g%s.d", warm.Wheels[0].Version, commit2)
	}
	if warm.BuildID != cold.BuildID || warm.Wheels[0].Version != cold.Wheels[0].Version || warm.Wheels[0].Filename != cold.Wheels[0].Filename || warm.Wheels[0].SHA256 != cold.Wheels[0].SHA256 {
		t.Fatalf("warm and cold exports disagreed:\nwarm=%+v\ncold=%+v", warm, cold)
	}
}
