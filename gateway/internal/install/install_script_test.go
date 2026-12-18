package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestInstallerSyncsDecodersWithNewBinary(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	for _, mode := range []string{"fresh", "reinstall", "sync-failure"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			checkout := filepath.Join(root, "checkout")
			prefix := filepath.Join(root, "installed app")
			bin := filepath.Join(root, "user bin")
			home := filepath.Join(root, "shared home")
			tools := filepath.Join(root, "tools")
			events := filepath.Join(root, "sync-events")
			write := func(path, contents string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(contents), 0700); err != nil {
					t.Fatal(err)
				}
			}
			_, source, _, _ := runtime.Caller(0)
			installer, err := os.ReadFile(filepath.Join(filepath.Dir(source), "../../../scripts/install.sh"))
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(checkout, "scripts", "install.sh"), string(installer))
			write(filepath.Join(checkout, "VERSION"), "0.4.0\n")
			for _, project := range []string{"proto/python", "capture/capture_sdk", "decoders/sdk", "decoders/host", "tui", "gateway", "web/ui"} {
				write(filepath.Join(checkout, project, ".keep"), "")
			}
			const decodersCfg = "packages = ['example-decoder==1.0']\n"
			write(filepath.Join(home, "decoders.toml"), decodersCfg)
			write(filepath.Join(home, "decoders", "example.py"), "DECODERS = []\n")
			write(filepath.Join(home, "decoder-runtimes", "old", "keep"), "old environment")
			if mode == "reinstall" {
				write(filepath.Join(prefix, "install.toml"), "viewer = \"web\"\n")
				write(filepath.Join(prefix, "bin", "trafficdeck"), "#!/bin/sh\nexit 99\n")
			}
			gateway := filepath.Join(root, "new-gateway")
			write(gateway, `#!/bin/sh
prefix="$(dirname "$(dirname "$0")")"
[ -f "$prefix/install.toml" ] && [ ! -e "$prefix/.incomplete" ] || exit 81
[ -L "$BINDIR/trafficdeck" ] || exit 82
printf '%s\n' "$0" "$@" "$TRAFFIC_DECK_HOME" > "$INSTALL_TEST_EVENTS"
exit "$INSTALL_TEST_SYNC_EXIT"
`)
			write(filepath.Join(tools, "trafficdeck"), "#!/bin/sh\nprintf 'wrong binary\\n' > \"$INSTALL_TEST_EVENTS\"\nexit 83\n")
			write(filepath.Join(tools, "git"), `#!/bin/sh
case "$1" in
  status) ;;
  rev-parse)
    if [ "$2" = HEAD ]; then printf '%040d\n' 1; else printf 'main\n'; fi ;;
  config) exit 1 ;;
  ls-files) find . -type f -print0 ;;
  *) exit 84 ;;
esac
`)
			write(filepath.Join(tools, "go"), `#!/bin/sh
[ "$1" = build ] || exit 85
shift
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -ldflags) shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$out" ] || exit 85
cp "$INSTALL_TEST_GATEWAY" "$out"
`)
			write(filepath.Join(tools, "npm"), "#!/bin/sh\nexit 0\n")
			write(filepath.Join(tools, "uv"), `#!/bin/sh
case "$1" in
  run|build|pip) ;;
  export)
    while [ "$1" != -o ]; do shift; done
    : > "$2" ;;
  python)
    while [ "$1" != --install-dir ]; do shift; done
    mkdir -p "$2/cpython-test/bin" "$2/cpython-test/lib"
    printf '#!/bin/sh\nexit 0\n' > "$2/cpython-test/bin/python3"
    chmod +x "$2/cpython-test/bin/python3" ;;
  venv)
    for env; do :; done
    mkdir -p "$env/bin" ;;
  *) exit 86 ;;
esac
`)
			t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("PREFIX", prefix)
			t.Setenv("BINDIR", bin)
			t.Setenv("COMPONENTS", "tui")
			t.Setenv("VIEWER", "")
			t.Setenv("TRAFFIC_DECK_HOME", home)
			t.Setenv("INSTALL_TEST_GATEWAY", gateway)
			t.Setenv("INSTALL_TEST_EVENTS", events)
			exit := "0"
			if mode == "sync-failure" {
				exit = "17"
			}
			t.Setenv("INSTALL_TEST_SYNC_EXIT", exit)
			cmd := exec.Command("bash", filepath.Join(checkout, "scripts", "install.sh"))
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			b, err := os.ReadFile(events)
			if err != nil {
				t.Fatalf("missing decoder sync: %v\n%s", err, out)
			}
			want := []string{filepath.Join(prefix, "bin", "trafficdeck"), "decoders", "sync", "--no-activate", home}
			if got := strings.Split(strings.TrimSpace(string(b)), "\n"); !reflect.DeepEqual(got, want) {
				t.Fatalf("sync invocation=%q, want %q", got, want)
			}
			if b, err := os.ReadFile(filepath.Join(home, "decoders.toml")); err != nil || string(b) != decodersCfg {
				t.Fatalf("protocol decoder declarations changed: %q %v", b, err)
			}
			for _, file := range []string{"decoders/example.py", "decoder-runtimes/old/keep"} {
				if _, err := os.Stat(filepath.Join(home, file)); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "sync-failure" {
				if !strings.Contains(string(out), "protocol decoder sync failed") || !strings.Contains(string(out), "decoders sync --no-activate") {
					t.Fatalf("missing sync failure and retry instructions:\n%s", out)
				}
				if b, err := os.ReadFile(filepath.Join(prefix, "install.toml")); err != nil || !strings.Contains(string(b), `version = "0.4.0+g`) {
					t.Fatalf("install.toml missing version: %q %v", b, err)
				}
			} else if strings.Contains(string(out), "sync failed") {
				t.Fatalf("successful sync reported a failure:\n%s", out)
			}
		})
	}
}

func TestInstallerDirtyReinstallsChangeVersionOnSourceEdit(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	root := t.TempDir()
	checkout := filepath.Join(root, "checkout")
	prefix := filepath.Join(root, "installed app")
	bin := filepath.Join(root, "user bin")
	home := filepath.Join(root, "shared home")
	tools := filepath.Join(root, "tools")
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0700); err != nil {
			t.Fatal(err)
		}
	}
	_, source, _, _ := runtime.Caller(0)
	installer, err := os.ReadFile(filepath.Join(filepath.Dir(source), "../../../scripts/install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(checkout, "scripts", "install.sh"), string(installer))
	write(filepath.Join(checkout, "VERSION"), "0.4.0\n")
	for _, project := range []string{"proto/python", "capture/capture_sdk", "decoders/sdk", "decoders/host", "tui", "gateway", "web/ui"} {
		write(filepath.Join(checkout, project, ".keep"), "")
	}
	write(filepath.Join(checkout, "decoders/host/impl.py"), "VERSION = 1\n")

	write(filepath.Join(tools, "git"), `#!/bin/sh
case "$1" in
  status) printf ' M decoders/host/impl.py\n' ;;
  rev-parse)
    if [ "$2" = HEAD ]; then printf '%040d\n' 1; else printf 'main\n'; fi ;;
  config) exit 1 ;;
  ls-files) find . -type f -print0 ;;
  *) exit 84 ;;
esac
`)
	write(filepath.Join(tools, "go"), `#!/bin/sh
[ "$1" = build ] || exit 85
shift
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -ldflags) shift 2 ;;
    *) shift ;;
  esac
done
printf '#!/bin/sh\nexit 0\n' > "$out"
chmod +x "$out"
`)
	write(filepath.Join(tools, "npm"), "#!/bin/sh\nexit 0\n")
	write(filepath.Join(tools, "uv"), `#!/bin/sh
case "$1" in
  run|build|pip) ;;
  export)
    while [ "$1" != -o ]; do shift; done
    : > "$2" ;;
  python)
    while [ "$1" != --install-dir ]; do shift; done
    mkdir -p "$2/cpython-test/bin" "$2/cpython-test/lib"
    printf '#!/bin/sh\nexit 0\n' > "$2/cpython-test/bin/python3"
    chmod +x "$2/cpython-test/bin/python3" ;;
  venv)
    for env; do :; done
    mkdir -p "$env/bin" ;;
  *) exit 86 ;;
esac
`)
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PREFIX", prefix)
	t.Setenv("BINDIR", bin)
	t.Setenv("COMPONENTS", "tui")
	t.Setenv("VIEWER", "")
	t.Setenv("TRAFFIC_DECK_HOME", home)
	t.Setenv("ALLOW_DIRTY", "1")

	runInstall := func() string {
		t.Helper()
		cmd := exec.Command("bash", filepath.Join(checkout, "scripts", "install.sh"))
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("installer: %v\n%s", err, out)
		}
		b, err := os.ReadFile(filepath.Join(prefix, "install.toml"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "version = ") {
				return strings.Trim(strings.TrimPrefix(line, "version = "), `"`)
			}
		}
		t.Fatalf("no version line in install.toml:\n%s", b)
		return ""
	}

	v1 := runInstall()
	if !strings.HasPrefix(v1, "0.4.0+g000000000000.dirty.") || len(v1) != len("0.4.0+g000000000000.dirty.")+12 {
		t.Fatalf("dirty version = %q, want 0.4.0+g000000000000.dirty.<12hex>", v1)
	}
	if v1Again := runInstall(); v1Again != v1 {
		t.Fatalf("unchanged dirty reinstall version = %q, want %q", v1Again, v1)
	}

	write(filepath.Join(checkout, "decoders/host/impl.py"), "VERSION = 2\n")
	v2 := runInstall()
	if !strings.HasPrefix(v2, "0.4.0+g000000000000.dirty.") || v2 == v1 {
		t.Fatalf("edited dirty reinstall version = %q, want distinct dirty hash from %q", v2, v1)
	}
}
