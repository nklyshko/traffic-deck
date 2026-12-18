package install

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"sync"
	"testing"
)

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
}

func runningFrom(t *testing.T, exe string) {
	t.Helper()
	old := executable
	executable = func() (string, error) { return exe, nil }
	current = sync.OnceValue(load)
	t.Cleanup(func() { executable = old; current = sync.OnceValue(load) })
}

func TestDevBinaryFindsItsOwnCheckoutNotTheWorkingDirectory(t *testing.T) {
	binRepo := t.TempDir()
	touch(t, filepath.Join(binRepo, checkoutMarker))
	touch(t, filepath.Join(binRepo, "trafficdeck"))
	cwdRepo := t.TempDir()
	touch(t, filepath.Join(cwdRepo, checkoutMarker))
	t.Chdir(cwdRepo)
	runningFrom(t, filepath.Join(binRepo, "trafficdeck"))

	want, _ := filepath.EvalSymlinks(binRepo)
	if got := Checkout(); got != want {
		t.Errorf("Checkout() = %q, want %q", got, want)
	}
	if got := Prefix(); got != "" {
		t.Errorf("Prefix() = %q, want none", got)
	}
}

func TestAnUnrelatedRepoIsNotACheckout(t *testing.T) {
	runningFrom(t, filepath.Join(t.TempDir(), "trafficdeck"))
	if got := Checkout(); got != "" {
		t.Errorf("Checkout() = %q, want none", got)
	}
}

func TestInstalledBinaryNeverFindsACheckout(t *testing.T) {
	repo := t.TempDir()
	touch(t, filepath.Join(repo, checkoutMarker))
	prefix := filepath.Join(repo, "prefix")
	touch(t, filepath.Join(prefix, "bin", "trafficdeck"))
	touch(t, filepath.Join(prefix, manifestName))
	t.Chdir(repo)
	runningFrom(t, filepath.Join(prefix, "bin", "trafficdeck"))

	if got := Checkout(); got != "" {
		t.Errorf("Checkout() = %q, want none", got)
	}
	want, _ := filepath.EvalSymlinks(prefix)
	if got := Prefix(); got != want {
		t.Errorf("Prefix() = %q, want %q", got, want)
	}
}

func TestPrefixFollowsTheSymlinkOntoPath(t *testing.T) {
	prefix := t.TempDir()
	touch(t, filepath.Join(prefix, "bin", "trafficdeck"))
	touch(t, filepath.Join(prefix, manifestName))
	link := filepath.Join(t.TempDir(), "trafficdeck")
	if err := os.Symlink(filepath.Join(prefix, "bin", "trafficdeck"), link); err != nil {
		t.Fatal(err)
	}
	runningFrom(t, link)

	want, _ := filepath.EvalSymlinks(prefix)
	if got := Prefix(); got != want {
		t.Errorf("Prefix() = %q, want %q", got, want)
	}
}

func TestInstalledResolveStopsAtLibexec(t *testing.T) {
	prefix := t.TempDir()
	touch(t, filepath.Join(prefix, "bin", "trafficdeck"))
	touch(t, filepath.Join(prefix, manifestName))
	touch(t, filepath.Join(prefix, "libexec", "present"))
	runningFrom(t, filepath.Join(prefix, "bin", "trafficdeck"))

	pathDir := t.TempDir()
	touch(t, filepath.Join(pathDir, "absent"))
	t.Setenv("PATH", pathDir)
	never := func() []string { t.Error("an installed binary used the dev launcher"); return nil }

	real, _ := filepath.EvalSymlinks(prefix)
	want := []string{filepath.Join(real, "libexec", "present")}
	if got := Resolve("TD_TEST_UNSET", "present", never); !reflect.DeepEqual(got, want) {
		t.Errorf("Resolve(present) = %v, want %v", got, want)
	}
	if got := Resolve("TD_TEST_UNSET", "absent", never); got != nil {
		t.Errorf("Resolve(absent) = %v: fell through to PATH", got)
	}
	t.Setenv("TD_TEST_SET", "my launcher")
	if got := Resolve("TD_TEST_SET", "absent", never); !reflect.DeepEqual(got, []string{"my", "launcher"}) {
		t.Errorf("Resolve(override) = %v", got)
	}
}

func TestTheInstallRecordIsReadOnce(t *testing.T) {
	prefix := t.TempDir()
	touch(t, filepath.Join(prefix, "bin", "trafficdeck"))
	record := filepath.Join(prefix, manifestName)
	if err := os.WriteFile(record, []byte(`commit = "old"`), 0o644); err != nil {
		t.Fatal(err)
	}
	runningFrom(t, filepath.Join(prefix, "bin", "trafficdeck"))
	if info, err := Read(); err != nil || info.Commit != "old" {
		t.Fatalf("Read() = %+v, %v", info, err)
	}

	// A reinstall under a running gateway: first the prefix goes, then a new record appears.
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	if Prefix() == "" {
		t.Error("mid-reinstall, the running binary took itself for a dev build")
	}
	if err := os.WriteFile(record, []byte(`commit = "new"`), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, _ := Read(); info.Commit != "old" {
		t.Errorf("Read().Commit = %q: reports code it is not running", info.Commit)
	}
}

func TestViewerIsTheInstallsChoice(t *testing.T) {
	prefix := t.TempDir()
	touch(t, filepath.Join(prefix, "bin", "trafficdeck"))
	manifest := filepath.Join(prefix, manifestName)

	if err := os.WriteFile(manifest, []byte("viewer = \"web\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runningFrom(t, filepath.Join(prefix, "bin", "trafficdeck"))
	if got := Viewer(); got != "web" {
		t.Errorf("Viewer() = %q, want web", got)
	}

	// An install from before the setting existed has no key.
	if err := os.WriteFile(manifest, []byte("commit = \"abc\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runningFrom(t, filepath.Join(prefix, "bin", "trafficdeck"))
	if got := Viewer(); got != "" {
		t.Errorf("Viewer() = %q, want none", got)
	}
}

func TestVersionFormattingAndPrecedence(t *testing.T) {
	oldBuild := BuildVersion
	oldRead := readBuildInfo
	t.Cleanup(func() {
		BuildVersion = oldBuild
		readBuildInfo = oldRead
	})

	BuildVersion = "0.4.0+g1234567890ab"
	if got := Version(); got != "0.4.0+g1234567890ab" {
		t.Fatalf("explicit BuildVersion = %q", got)
	}

	BuildVersion = ""
	prefix := t.TempDir()
	touch(t, filepath.Join(prefix, "bin", "trafficdeck"))
	manifest := filepath.Join(prefix, manifestName)
	if err := os.WriteFile(manifest, []byte("version = \"0.4.0+gabcdef123456\"\ncommit = \"abcdef1234567890\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runningFrom(t, filepath.Join(prefix, "bin", "trafficdeck"))
	if got := Version(); got != "0.4.0+gabcdef123456" {
		t.Fatalf("installed version = %q", got)
	}

	if err := os.WriteFile(manifest, []byte("commit = \"abcdef1234567890\"\ndirty = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runningFrom(t, filepath.Join(prefix, "bin", "trafficdeck"))
	if got := Version(); got != "0.4.0+gabcdef123456.dirty" {
		t.Fatalf("legacy install.toml version = %q", got)
	}

	runningFrom(t, filepath.Join(t.TempDir(), "trafficdeck"))
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "11223344556677889900"},
			{Key: "vcs.modified", Value: "true"},
		}}, true
	}
	if got := Version(); got != "0.4.0-dev+g112233445566.dirty" {
		t.Fatalf("dev version = %q", got)
	}
}
