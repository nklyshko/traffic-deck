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
	case "python":
		emit(event{Kind: "probe", Args: args, PythonEnv: os.Getenv("TRAFFICDECK_VERSION")})
		switch os.Getenv("WORKSPACE_MODE") {
		case "probe-exit":
			fail(errors.New("bad import"))
		case "probe-json":
			fmt.Print("not json")
			os.Exit(0)
		case "probe-diagnostics":
			fmt.Print(`{"api_version":1,"diagnostics":[{"source":"decoder","error":"bad import"}]}`)
			os.Exit(0)
		case "probe-diagnostics-exit":
			fmt.Print(`{"api_version":1,"diagnostics":[{"source":"package:broken-decoder:ep=broken:Bad","name":"broken","error":"ImportError: No module named 'missing_dep'"}],"entry_point_packages":[]}`)
			os.Exit(1)
		case "probe-contract":
			fmt.Print(`{"api_version":2,"diagnostics":[]}`)
			os.Exit(0)
		case "probe-missing-entry-point":
			fmt.Print(`{"api_version":1,"diagnostics":[],"entry_point_packages":[]}`)
			os.Exit(0)
		}
		var epPkgs []string
		if override, ok := os.LookupEnv("WORKSPACE_ENTRY_POINT_PACKAGES"); ok {
			if override != "" {
				epPkgs = strings.Split(override, ",")
			}
		} else if _, d, err := readConfig(os.Getenv("TRAFFIC_DECK_HOME")); err == nil {
			epPkgs, _ = requiredDecoderPackages(d, nil)
		}
		payload := map[string]any{
			"api_version":          1,
			"diagnostics":          []any{},
			"entry_point_packages": epPkgs,
		}
		if rawInstalled, ok := os.LookupEnv("WORKSPACE_INSTALLED_PACKAGES"); ok {
			installed := []string{}
			if rawInstalled != "" {
				installed = strings.Split(rawInstalled, ",")
			}
			payload["installed_packages"] = installed
		}
		_ = json.NewEncoder(os.Stdout).Encode(payload)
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
	case "sync-workspace":
		launch, err := New(args[0], "", args[1], "0.4.0+g111111111111").Sync(context.Background(), true)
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

func TestInstalledSelectionAndEmptySyncHaveNoMutationOrUV(t *testing.T) {
	w, log := fixture(t)
	w.checkout = filepath.Join(t.TempDir(), "foreign checkout")
	launch, err := w.Select(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if launch.Status != StatusBuiltin || launch.EnvID != "" || !reflect.DeepEqual(launch.Argv, []string{w.python(), "-I", "-m", "trafficdeck_decoders.host"}) {
		t.Fatalf("selection: %+v", launch)
	}
	if launch.Version != "0.4.0+g111111111111" {
		t.Fatalf("unexpected version: %q", launch.Version)
	}
	if _, err = os.Stat(w.home); !os.IsNotExist(err) {
		t.Fatalf("startup created home: %v", err)
	}
	if len(events(t, log)) != 0 {
		t.Fatalf("startup invoked a tool: %+v", events(t, log))
	}
	// Empty config Sync is a no-op: no home writes, no uv, no network (ADR-0017 / ADR-0016 §6.4).
	synced, err := w.Sync(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if synced.Status != StatusBuiltin || synced.EnvID != "" {
		t.Fatalf("empty sync: %+v", synced)
	}
	if _, err = os.Stat(w.home); !os.IsNotExist(err) {
		t.Fatalf("empty sync wrote to home: %v", err)
	}
	if len(events(t, log)) != 0 {
		t.Fatalf("empty sync ran tools: %+v", events(t, log))
	}
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "packages = ['external-decoder>=1,<2']\n", 0600)
	pending, err := w.Select(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pending.Status != StatusSyncRequired || len(pending.Argv) != 0 || pending.Version != launch.Version {
		t.Fatalf("degraded selection: %+v", pending)
	}
	if len(events(t, log)) != 0 {
		t.Fatalf("Select spawned subprocesses: %+v", events(t, log))
	}
}

func TestEnvsPreserveLockUpgradeWithRefreshAndPrune(t *testing.T) {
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
	if unchanged.EnvID != first.EnvID || countEvents(t, log, "sync") != 1 {
		t.Fatal("unchanged sync was not a no-op")
	}
	second, err := w.Add(ctx, "second-decoder>=1", false)
	if err != nil {
		t.Fatal(err)
	}
	if first.EnvID == second.EnvID {
		t.Fatal("sync did not make an isolated environment")
	}
	if !bytes.Equal(mustRead(t, first.Argv[0]), original) {
		t.Fatal("sync mutated live environment")
	}
	if _, err = os.Stat(firstDir); err != nil {
		t.Fatal("immediately previous environment removed")
	}
	third, err := w.Sync(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	// Disk usage stays bounded: first is pruned once third replaces second, keeping second + third.
	if _, err = os.Stat(firstDir); !os.IsNotExist(err) {
		t.Fatalf("superseded third-oldest env was not pruned: %v", err)
	}
	dirs, err := os.ReadDir(filepath.Join(w.envRoot(), "envs"))
	if err != nil || len(dirs) != 2 {
		t.Fatalf("expected 2 retained envs, got %v (%v)", dirs, err)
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
		if contains(e.Args, "--upgrade") != (i == 2) || contains(e.Args, "--refresh") != (i == 2) {
			t.Fatalf("unexpected upgrade/refresh args: %v", e.Args)
		}
		if !contains(e.Args, w.python()) || !contains(e.Args, "--no-python-downloads") {
			t.Fatalf("Python not pinned: %v", e.Args)
		}
		if !sameRealPath(e.PythonEnv, filepath.Join(e.Dir, ".venv")) {
			t.Fatalf("wrong final venv path: %q vs %q", e.PythonEnv, filepath.Join(e.Dir, ".venv"))
		}
	}
	selected, err := w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected.EnvID != third.EnvID || selected.Status != StatusReady {
		t.Fatalf("bad selection: %+v", selected)
	}
	for _, e := range events(t, log) {
		if e.Kind == "pip" && (!contains(e.Args, "--python") || !strings.HasPrefix(e.Args[len(e.Args)-1], filepath.Join(w.home, "decoder-env"))) {
			t.Fatalf("check used wrong interpreter: %v", e.Args)
		}
		if e.Kind == "probe" && e.PythonEnv != "0.4.0+g111111111111" {
			t.Fatalf("probe missing version env: %q", e.PythonEnv)
		}
	}
	// Removing all protocol decoders and syncing reverts cleanly to builtin.
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "packages = []\n", 0600)
	reverted, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if reverted.Status != StatusBuiltin || reverted.EnvID != "" {
		t.Fatalf("empty sync did not revert to builtin: %+v", reverted)
	}
}

type lockWaitContext struct {
	context.Context
	onWait func()
}

func (c lockWaitContext) Done() <-chan struct{} {
	c.onWait()
	return c.Context.Done()
}

func TestWaitingResetPreservesConcurrentAdd(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()
	if _, err := w.Add(ctx, "existing-decoder>=0.1", false); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "packages = []\n", 0600)
	unlock, err := lock(ctx, filepath.Join(w.envRoot(), "sync.lock"))
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceFunc(unlock)
	defer release()
	var installed Launch
	// The lock wait checks Done after the initial read, so Add can win without relying on scheduler timing.
	waiting := lockWaitContext{ctx, sync.OnceFunc(func() {
		release()
		var err error
		installed, err = w.Add(ctx, "new-decoder>=0.2", false)
		if err != nil {
			t.Fatal(err)
		}
	})}
	resumed, err := w.Sync(waiting, false)
	if err != nil || installed.EnvID == "" || resumed.EnvID != installed.EnvID {
		t.Fatalf("sync after add of %q: %+v, %v", installed.EnvID, resumed, err)
	}
	selected, err := w.Select(ctx)
	if err != nil || selected.Status != StatusReady || selected.EnvID != installed.EnvID {
		t.Fatalf("selection after waiting reset: %+v, %v", selected, err)
	}
}

func TestFailedResetPreservesActiveEnvironment(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()
	active, err := w.Add(ctx, "existing-decoder>=0.1", false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(w.envRoot(), "active.toml")
	pointer := mustRead(t, path)
	python := mustRead(t, active.Argv[0])
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "packages = []\n", 0600)
	if err := os.Remove(w.python()); err != nil {
		t.Fatal(err)
	}
	if launch, err := w.Sync(ctx, false); err == nil || launch.Status != StatusUnavailable {
		t.Fatalf("expected unavailable builtin host, got %+v, %v", launch, err)
	}
	if !bytes.Equal(pointer, mustRead(t, path)) || !bytes.Equal(python, mustRead(t, active.Argv[0])) {
		t.Fatal("failed reset mutated active state")
	}
}

func TestInvalidConfigKeepsValidatedActiveHost(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()
	first, err := w.Add(ctx, "existing-decoder>=0.1", false)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), `editable = ["../decoder"]`, 0600)
	if _, err := w.Sync(ctx, false); err == nil {
		t.Fatal("invalid configuration synced")
	}
	selected, err := w.Select(ctx)
	if err != nil || selected.Status != StatusPending || selected.EnvID != first.EnvID || len(selected.Argv) == 0 || selected.Argv[0] != first.Argv[0] || len(selected.Diagnostics) == 0 {
		t.Fatalf("selection after invalid edit = %+v, %v", selected, err)
	}
	if err := os.Remove(first.Argv[0]); err != nil {
		t.Fatal(err)
	}
	if selected, err := w.Select(ctx); err == nil || selected.Status != StatusUnavailable || len(selected.Argv) != 0 {
		t.Fatalf("broken host selected: %+v, %v", selected, err)
	}
}

func TestFailedSyncLeavesActiveAndDesiredConfiguration(t *testing.T) {
	for _, mode := range []string{"sync", "check", "probe-exit", "probe-json", "probe-diagnostics", "probe-diagnostics-exit", "probe-contract", "probe-missing-entry-point"} {
		t.Run(mode, func(t *testing.T) {
			w, _ := fixture(t)
			ctx := context.Background()
			first, err := w.Add(ctx, "existing-decoder>=0.1", false)
			if err != nil {
				t.Fatal(err)
			}
			root := w.envRoot()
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
			launch, err := w.Select(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if launch.Status != StatusPending || launch.EnvID != first.EnvID {
				t.Fatalf("desired/active status: %+v", launch)
			}
			dirs, err := os.ReadDir(filepath.Join(root, "envs"))
			if err != nil || len(dirs) != 1 {
				t.Fatalf("failed env remained: %v %v", dirs, err)
			}
		})
	}
}

func TestUVRespectsDirectFirstPartyRequirements(t *testing.T) {
	if _, err := exec.LookPath("uv"); err != nil {
		t.Skip("uv is not installed")
	}
	dir := t.TempDir()
	wheelDir := filepath.Join(dir, "wheels")
	seedWheels(t, wheelDir, "g111111111111")
	wheels, err := wheelsAt(wheelDir, hostPackages)
	if err != nil {
		t.Fatal(err)
	}
	lock := func(spec string) error {
		t.Helper()
		proj, err := project(declarations{Dependencies: []string{spec}}, wheels)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeTOML(filepath.Join(dir, "pyproject.toml"), proj); err != nil {
			t.Fatal(err)
		}
		_, err = command(t.Context(), dir, nil, "uv", "lock", "--offline")
		return err
	}
	if err := lock("trafficdeck-decoder-sdk>=1,<2"); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []string{"trafficdeck-decoder-sdk>=2", "trafficdeck_decoder_sdk<1", "trafficdeck-proto>=1"} {
		if err := lock(spec); err == nil || !strings.Contains(err.Error(), normalize(spec)) {
			t.Errorf("expected a first-party version conflict for %s, got %v", spec, err)
		}
	}
}

func TestConfigPreservesUnrelatedKeysAndEditableSources(t *testing.T) {
	w, _ := fixture(t)
	gatewayConfig := filepath.Join(w.home, "config.toml")
	const gatewayBody = "# hand-edited gateway settings\nGATEWAY_VIEWER = 'web'\nGATEWAY_MCP = false\n"
	writeTestFile(t, gatewayConfig, gatewayBody, 0600)
	decodersConfig := filepath.Join(w.home, "decoders.toml")
	writeTestFile(t, decodersConfig, "dependencies = ['msgpack>=1,<2']\nextra = 'keep'\n", 0600)
	editable := filepath.Join(t.TempDir(), "local decoder ; not a shell")
	writeTestFile(t, filepath.Join(editable, "pyproject.toml"), "[project]\nname='Local.Decoder'\nversion='0.1.0'\n", 0600)
	launch, err := w.Add(context.Background(), editable, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(mustRead(t, gatewayConfig)); got != gatewayBody {
		t.Fatalf("Add modified config.toml:\n%s", got)
	}
	raw, d, err := readConfig(w.home)
	if err != nil {
		t.Fatal(err)
	}
	if raw["extra"] != "keep" {
		t.Fatalf("unrelated decoders.toml key lost: %#v", raw)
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
	indexes := uv["index"].([]map[string]any)
	if len(indexes) != 1 || indexes[0]["url"] != "./wheels" || indexes[0]["explicit"] != true || indexes[0]["format"] != "flat" {
		t.Fatalf("expected an explicit local wheel index: %#v", indexes)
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
		if s["index"] != indexes[0]["name"] {
			t.Fatalf("not exact local wheel: %#v", s)
		}
	}
}

func TestRejectCredentialSpecsBeforeConfigMutation(t *testing.T) {
	w, log := fixture(t)
	badSpecs := []string{
		"thing @ git+https://token@example.org/repo.git@tag",
		"thing @ https://user:pass@example.org/a.whl",
		"demo[] @ https://user:pass@example.org/a.whl",
		"demo[ ] @ https://user:pass@example.org/a.whl",
		"demo[extra] @ https://user:pass@example.org/a.whl",
		"demo[,] @ https://example.org/a.whl",
		"thing @ https://example.org/a.whl?access_token=secret",
		"demo @ https://example.org/releases;v=1/demo.whl?api_key=SECRET",
		"demo @ https://example.org/releases;v=1/demo.whl?api_key=SECRET ; sys_platform == \"linux\"",
		"demo @ https://example.org/releases;v=1/demo.whl#token=SECRET",
		"demo @ https://example.org/demo.whl;sys_platform == \"linux\"",
		"demo @ https://example.org/demo.whl ;",
		"https://example.org/releases;v=1/demo.whl?api_key=SECRET",
		"demo @ https://example.org:badport/demo.whl?api_key=SECRET",
		"demo @ https://user:SECRET/demo.whl",
		"demo @ https://user:SECRET@example.org/%zz",
		"demo @ https://example.org:badport/releases;v=1/demo.whl#token=SECRET",
		"demo @ https://example.org/demo.whl?api_key=SECRET",
		"demo @ https://example.org/demo.whl?",
		"demo @ https://example.org/demo.whl#token=SECRET",
		"demo @ https://example.org/demo.whl#subdirectory=pkg&api_key=SECRET",
		"demo @ https://example.org/demo.whl#secret",
		"demo @ https:/user:pass@example.org/demo.whl",
		"demo @ ftp://example.org/demo.whl",
		"demo @ git@github.com:org/repo.git",
		"https://example.org/demo.whl?sig=SECRET",
		"demo @ https://example.org/demo.whl ; https://user:pass@example.org/x",
		"--index-url=elsewhere",
		"thing\nother",
	}
	assertNoSecretLeak := func(t *testing.T, spec string, err error) {
		t.Helper()
		msg := err.Error()
		for _, secret := range []string{"SECRET", "secret", "user:pass", "token@", "api_key"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("error for %q leaked %q: %s", spec, secret, msg)
			}
		}
	}
	for _, spec := range badSpecs {
		_, err := w.Add(context.Background(), spec, false)
		if err == nil {
			t.Fatalf("accepted %q", spec)
		}
		assertNoSecretLeak(t, spec, err)
	}
	if _, err := os.Stat(w.home); !os.IsNotExist(err) {
		t.Fatal("invalid input mutated config")
	}
	if len(events(t, log)) != 0 {
		t.Fatal("invalid input ran executables")
	}

	configPath := filepath.Join(w.home, decodersConfigFile)
	existing := "packages = [\"demo-decoder>=1\"]\n"
	writeTestFile(t, configPath, existing, 0600)
	for _, spec := range badSpecs {
		_, err := w.Add(context.Background(), spec, false)
		if err == nil {
			t.Fatalf("accepted %q with existing config", spec)
		}
		assertNoSecretLeak(t, spec, err)
	}
	if got := string(mustRead(t, configPath)); got != existing {
		t.Fatalf("existing decoders.toml changed: got %q, want %q", got, existing)
	}
	if len(events(t, log)) != 0 {
		t.Fatal("invalid input with existing config ran executables")
	}

	writeTestFile(t, configPath, "packages = [\"good-decoder>=1\", \"bad-demo @ https://example.org:badport/demo.whl?api_key=SECRET\"]\n", 0600)
	if _, _, err := readConfig(w.home); err == nil {
		t.Fatal("readConfig accepted malformed credential URL")
	} else {
		assertNoSecretLeak(t, "decoders.toml", err)
		if !strings.Contains(err.Error(), "decoders.packages[1]") || !strings.Contains(err.Error(), `package "bad-demo"`) {
			t.Fatalf("readConfig error = %q, want decoders.packages[1] and package \"bad-demo\"", err)
		}
	}

	goodSpecs := []string{
		"example-decoder>=1,<2",
		"example-decoder[extra]>=1; python_version >= \"3.11\"",
		"example @ git+https://example.org/team/repo.git@v1.2",
		"example @ git+https://example.org/team/repo.git@v1.2#subdirectory=decoders/example",
		"example @ https://example.org/releases;v=1/example-1.0-py3-none-any.whl",
		"example @ https://example.org/releases;v=1/example-1.0-py3-none-any.whl ; sys_platform == \"linux\"",
		"example[extra] @ https://example.org/releases;v=1/example-1.0-py3-none-any.whl#sha256=deadbeef",
		"example[] @ https://example.org/example-1.0-py3-none-any.whl",
		"example[ ] @ https://example.org/example-1.0-py3-none-any.whl ; sys_platform == \"linux\"",
		"example[a, b] @ https://example.org/example-1.0-py3-none-any.whl",
		"example @ https://example.org/example-1.0-py3-none-any.whl#sha256=deadbeef",
		"example @ https://example.org/example-1.0-py3-none-any.whl ; sys_platform == \"linux\"",
		"example @ file:///tmp/a.whl",
		"example @ git+ssh://example.org/team/repo.git@main",
	}
	for _, spec := range goodSpecs {
		if err := validateSpec(spec); err != nil {
			t.Fatalf("rejected ordinary spec %q: %v", spec, err)
		}
	}
}

func TestVersionIsolationAndRollbackPreservesPreviousEnv(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()
	first, err := w.Add(ctx, "demo-decoder>=1", false)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != StatusReady {
		t.Fatalf("first: %+v", first)
	}
	// A newer installed build sharing $TRAFFIC_DECK_HOME has its own versioned root:
	// it requires sync without launching the old version's env.
	upgraded := New(w.home, "", w.prefix, "0.4.0+g222222222222")
	selected, err := upgraded.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Status != StatusSyncRequired || selected.EnvID != "" || len(selected.Argv) != 0 {
		t.Fatalf("upgraded select did not report sync-required without launching stale env: %+v", selected)
	}
	// Syncing the upgraded build multiple times (triggering pruning for the new version)
	// must leave the previous version's active environment intact for rollback.
	for range 3 {
		if _, err := upgraded.Sync(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	rolledBack, err := w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rolledBack.Status != StatusReady || rolledBack.EnvID != first.EnvID {
		t.Fatalf("rollback lost previous version's env: got %+v, want EnvID=%q", rolledBack, first.EnvID)
	}
}

func TestSelectedBrokenEnvDoesNotFallBack(t *testing.T) {
	for _, broken := range []string{"python", "pointer"} {
		t.Run(broken, func(t *testing.T) {
			w, _ := fixture(t)
			ctx := context.Background()
			a, err := w.Add(ctx, "demo-decoder>=1", false)
			if err != nil {
				t.Fatal(err)
			}
			switch broken {
			case "python":
				_ = os.Remove(a.Argv[0])
			case "pointer":
				writeTestFile(t, filepath.Join(w.envRoot(), "active.toml"), "env_id = '../../escape'\n", 0600)
			}
			selected, err := w.Select(ctx)
			if err == nil || selected.Status != StatusUnavailable || len(selected.Argv) != 0 {
				t.Fatalf("silently fell back: %+v %v", selected, err)
			}
		})
	}
}

func TestInterprocessSyncSerializesAndKeepsPreviousEnv(t *testing.T) {
	w, _ := fixture(t)
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "packages = ['demo-decoder>=1']\n", 0600)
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
		ids = append(ids, a.EnvID)
	}
	if ids[0] == ids[1] {
		t.Fatal("env id collision")
	}
	dirs, err := os.ReadDir(filepath.Join(w.envRoot(), "envs"))
	if err != nil || len(dirs) != 2 {
		t.Fatalf("expected active + previous env retained: %v %v", dirs, err)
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

func TestUpdateMissingEntryPointLeavesActiveUnchanged(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()
	editable := filepath.Join(t.TempDir(), "local-decoder")
	writeTestFile(t, filepath.Join(editable, "pyproject.toml"), "[project]\nname='Local.Decoder'\nversion='0.1.0'\n", 0600)
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"),
		"packages = ['My_Pkg>=1']\ndependencies = ['msgpack>=1,<2']\neditable = ['"+editable+"']\n", 0600)

	// Ordinary dependencies (msgpack) are not required to export decoder entry points,
	// and configured package/editable names match PEP 503 normalized probe names.
	t.Setenv("WORKSPACE_ENTRY_POINT_PACKAGES", "my-pkg,local-decoder")
	initial, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}
	root := w.envRoot()
	activeBefore := mustRead(t, filepath.Join(root, "active.toml"))

	for _, tc := range []struct {
		name      string
		advertised string
		wantMiss  string
	}{
		{"package dropped entry point", "local-decoder", "my-pkg"},
		{"editable dropped entry point", "my-pkg", "local-decoder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WORKSPACE_ENTRY_POINT_PACKAGES", tc.advertised)
			_, err := w.Sync(ctx, true)
			if err == nil {
				t.Fatalf("expected update missing %s entry point to fail", tc.wantMiss)
			}
			if !strings.Contains(err.Error(), tc.wantMiss) {
				t.Fatalf("error = %q, want missing package %q", err, tc.wantMiss)
			}
			if !bytes.Equal(activeBefore, mustRead(t, filepath.Join(root, "active.toml"))) {
				t.Fatalf("failed update modified active.toml")
			}
			dirs, err := os.ReadDir(filepath.Join(root, "envs"))
			if err != nil || len(dirs) != 1 || dirs[0].Name() != initial.EnvID {
				t.Fatalf("staged env was not cleaned up: %v (%v)", dirs, err)
			}
		})
	}
}

func TestProbeDiagnosticsExitCodePreservesUnderlyingError(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()
	initial, err := w.Add(ctx, "existing-decoder>=0.1", false)
	if err != nil {
		t.Fatal(err)
	}
	root := w.envRoot()
	activeBefore := mustRead(t, filepath.Join(root, "active.toml"))

	t.Setenv("WORKSPACE_MODE", "probe-diagnostics-exit")
	_, err = w.Add(ctx, "broken-decoder>=0.2", false)
	if err == nil {
		t.Fatal("expected sync to fail on probe exit 1 with diagnostics")
	}
	for _, want := range []string{"package:broken-decoder:ep=broken:Bad", "ImportError: No module named 'missing_dep'"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("sync error = %q, want diagnostic detail %q", err, want)
		}
	}
	if !bytes.Equal(activeBefore, mustRead(t, filepath.Join(root, "active.toml"))) {
		t.Fatal("failed probe mutated active.toml")
	}
	dirs, err := os.ReadDir(filepath.Join(root, "envs"))
	if err != nil || len(dirs) != 1 || dirs[0].Name() != initial.EnvID {
		t.Fatalf("staged env was not cleaned up: %v (%v)", dirs, err)
	}
}

func TestPrepareDevHostPinsProjectEnvironment(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	checkout := filepath.Join(root, "checkout")
	hostDir := filepath.Join(checkout, "decoders", "host")
	if err := os.MkdirAll(hostDir, 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	logPath := filepath.Join(root, "events.jsonl")
	writeTestFile(t, filepath.Join(bin, "uv"), helperScript(t, "uv"), 0700)

	unrelatedVenv := filepath.Join(root, "unrelated-venv")
	sentinelPath := filepath.Join(unrelatedVenv, "sentinel.txt")
	writeTestFile(t, sentinelPath, "keep-me", 0600)

	t.Setenv("WORKSPACE_HELPER", "1")
	t.Setenv("WORKSPACE_LOG", logPath)
	t.Setenv("WORKSPACE_MODE", "")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("UV_PROJECT_ENVIRONMENT", unrelatedVenv)

	w := New(home, checkout, "", "0.4.0+dev")
	launch, err := w.Sync(context.Background(), false)
	if err != nil {
		t.Fatalf("Sync(dev checkout): %v", err)
	}

	wantVenv := filepath.Join(hostDir, ".venv")
	wantPython := filepath.Join(wantVenv, "bin", "python")
	if !sameRealPath(launch.Argv[0], wantPython) {
		t.Fatalf("launch python = %q, want %q", launch.Argv[0], wantPython)
	}
	if err := executable(wantPython); err != nil {
		t.Fatalf("expected dev host python at %q: %v", wantPython, err)
	}

	evs := events(t, logPath)
	if len(evs) != 1 || evs[0].Kind != "sync" {
		t.Fatalf("events = %+v, want one sync event", evs)
	}
	if !sameRealPath(evs[0].PythonEnv, wantVenv) {
		t.Fatalf("UV_PROJECT_ENVIRONMENT = %q, want %q", evs[0].PythonEnv, wantVenv)
	}

	if got := string(mustRead(t, sentinelPath)); got != "keep-me" {
		t.Fatalf("unrelated venv sentinel = %q, want keep-me", got)
	}
	entries, err := os.ReadDir(unrelatedVenv)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "sentinel.txt" {
		t.Fatalf("unrelated venv was modified: entries = %v", entries)
	}
}

func TestSyncAllowsInactivePlatformRequirements(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()

	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), `
packages = [
  "active-decoder>=0.1; sys_platform == 'linux'",
  "darwin-only>=0.1; sys_platform == 'darwin'",
]
`, 0600)

	// Active requirement installed with entry points, inactive requirement skipped by uv.
	t.Setenv("WORKSPACE_INSTALLED_PACKAGES", "active-decoder")
	t.Setenv("WORKSPACE_ENTRY_POINT_PACKAGES", "active-decoder")
	if _, err := w.Sync(ctx, false); err != nil {
		t.Fatalf("Sync with inactive platform requirement failed: %v", err)
	}

	// Active requirement installed without entry points must still fail, naming only it.
	t.Setenv("WORKSPACE_ENTRY_POINT_PACKAGES", "")
	_, err := w.Sync(ctx, true)
	if err == nil {
		t.Fatal("expected Sync to fail when active platform requirement exports no entry points")
	}
	if !strings.Contains(err.Error(), "active-decoder") || strings.Contains(err.Error(), "darwin-only") {
		t.Fatalf("error = %q, want active-decoder only", err)
	}

	// Unmarked requirement must remain required even when absent from installed_packages.
	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), `
packages = [
  "unmarked-decoder>=0.1",
  "darwin-only>=0.1; sys_platform == 'darwin'",
]
`, 0600)
	t.Setenv("WORKSPACE_INSTALLED_PACKAGES", "")
	t.Setenv("WORKSPACE_ENTRY_POINT_PACKAGES", "")
	_, err = w.Sync(ctx, true)
	if err == nil {
		t.Fatal("expected Sync to fail for unmarked requirement missing entry points")
	}
	if !strings.Contains(err.Error(), "unmarked-decoder") || strings.Contains(err.Error(), "darwin-only") {
		t.Fatalf("error = %q, want unmarked-decoder only", err)
	}

	// A semicolon inside a direct-reference URL path is not an environment marker.
	req, err := requiredDecoderPackages(declarations{
		Packages: []string{
			"semi-url @ https://example.org/releases;v=1/semi.whl",
			"marked-url @ https://example.org/releases;v=1/marked.whl ; sys_platform == 'darwin'",
		},
	}, map[string]bool{})
	if err != nil || !reflect.DeepEqual(req, []string{"semi-url"}) {
		t.Fatalf("requiredDecoderPackages(semicolon URL) = %v, %v; want [semi-url]", req, err)
	}
}

func TestSyncProbesLocalDecodersBeforeNoOpOrReset(t *testing.T) {
	ctx := context.Background()

	t.Run("unchanged declarations with broken local decoder fail without rebuild", func(t *testing.T) {
		w, log := fixture(t)
		first, err := w.Add(ctx, "demo-decoder>=1", false)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("WORKSPACE_MODE", "probe-diagnostics-exit")
		if _, err := w.Sync(ctx, false); err == nil || !strings.Contains(err.Error(), "missing_dep") {
			t.Fatalf("Sync with broken local decoder = %v, want missing_dep diagnostic", err)
		}
		if countEvents(t, log, "sync") != 1 {
			t.Fatalf("sync events = %d, want 1", countEvents(t, log, "sync"))
		}
		sel, err := w.Select(ctx)
		if err != nil || sel.EnvID != first.EnvID || sel.Status != StatusReady {
			t.Fatalf("Select after failed no-op probe = %+v, err=%v; want active %s", sel, err, first.EnvID)
		}
	})

	t.Run("removing last dependency preserves active env when prebuilt probe fails", func(t *testing.T) {
		w, _ := fixture(t)
		writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "dependencies = [\"helper-lib>=1\"]\n", 0600)
		first, err := w.Sync(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "dependencies = []\n", 0600)
		t.Setenv("WORKSPACE_MODE", "probe-diagnostics-exit")
		if _, err := w.Sync(ctx, false); err == nil || !strings.Contains(err.Error(), "missing_dep") {
			t.Fatalf("Sync clearing last dependency = %v, want missing_dep diagnostic", err)
		}
		if _, err := os.Stat(filepath.Join(w.envRoot(), "active.toml")); err != nil {
			t.Fatalf("active.toml was removed despite failed prebuilt probe: %v", err)
		}
		sel, err := w.Select(ctx)
		if err != nil || sel.EnvID != first.EnvID || sel.Status != StatusPending {
			t.Fatalf("Select after failed reset probe = %+v, err=%v; want pending %s", sel, err, first.EnvID)
		}
	})

	t.Run("empty builtin sync probes local decoders", func(t *testing.T) {
		w, _ := fixture(t)
		writeTestFile(t, filepath.Join(w.home, "decoders", "broken.py"), "import missing_dep\n", 0600)
		t.Setenv("WORKSPACE_MODE", "probe-diagnostics-exit")
		if _, err := w.Sync(ctx, false); err == nil || !strings.Contains(err.Error(), "missing_dep") {
			t.Fatalf("Sync on builtin with broken local decoder = %v, want missing_dep diagnostic", err)
		}
	})
}

func TestDirtyReinstallBuildsNewEnvAndPrunesOldDirtyEnvs(t *testing.T) {
	w, _ := fixture(t)
	ctx := context.Background()

	clean, err := w.Add(ctx, "demo-decoder>=1", false)
	if err != nil || clean.Status != StatusReady {
		t.Fatalf("clean add: %+v err=%v", clean, err)
	}

	dirty1Ver := "0.4.0+g111111111111.dirty.aaaaaaaaaaaa"
	if err := os.RemoveAll(filepath.Join(w.prefix, "wheels")); err != nil {
		t.Fatal(err)
	}
	seedWheels(t, filepath.Join(w.prefix, "wheels"), "g111111111111.dirty.aaaaaaaaaaaa")
	dirty1 := New(w.home, "", w.prefix, dirty1Ver)
	l1, err := dirty1.Sync(ctx, false)
	if err != nil || l1.Status != StatusReady {
		t.Fatalf("dirty1 sync: %+v err=%v", l1, err)
	}

	dirty2Ver := "0.4.0+g111111111111.dirty.bbbbbbbbbbbb"
	if err := os.RemoveAll(filepath.Join(w.prefix, "wheels")); err != nil {
		t.Fatal(err)
	}
	seedWheels(t, filepath.Join(w.prefix, "wheels"), "g111111111111.dirty.bbbbbbbbbbbb")
	dirty2 := New(w.home, "", w.prefix, dirty2Ver)
	sel, err := dirty2.Select(ctx)
	if err != nil || sel.Status != StatusSyncRequired {
		t.Fatalf("dirty2 select = %+v err=%v, want sync-required", sel, err)
	}
	l2, err := dirty2.Sync(ctx, false)
	if err != nil || l2.Status != StatusReady || l2.EnvID == l1.EnvID {
		t.Fatalf("dirty2 sync = %+v err=%v, want new ready env (old=%s)", l2, err, l1.EnvID)
	}
	if _, err := os.Stat(filepath.Join(w.home, "decoder-env", versionDir(dirty1Ver))); !os.IsNotExist(err) {
		t.Fatalf("old dirty env dir %s was not pruned: err=%v", dirty1Ver, err)
	}
	if _, err := os.Stat(filepath.Join(w.home, "decoder-env", versionDir(dirty2Ver), "active.toml")); err != nil {
		t.Fatalf("new dirty env dir missing active.toml: %v", err)
	}
	rolledBack, err := w.Select(ctx)
	if err != nil || rolledBack.Status != StatusReady || rolledBack.EnvID != clean.EnvID {
		t.Fatalf("clean rollback env was disturbed: %+v err=%v", rolledBack, err)
	}
}

func TestMovedPrefixRequiresSyncAndRebuilds(t *testing.T) {
	cases := []struct {
		name         string
		keepOriginal bool
		legacyState  bool
	}{
		{name: "moved_original_removed", keepOriginal: false, legacyState: false},
		{name: "moved_original_present", keepOriginal: true, legacyState: false},
		{name: "legacy_active_original_removed", keepOriginal: false, legacyState: true},
		{name: "legacy_active_original_present", keepOriginal: true, legacyState: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, _ := fixture(t)
			ctx := context.Background()

			first, err := w.Add(ctx, "demo-decoder>=1", false)
			if err != nil || first.Status != StatusReady {
				t.Fatalf("initial add: %+v err=%v", first, err)
			}

			// Simulate a real uv venv symlink chain into the original prefix's Python.
			oldBasePython := filepath.Join(w.prefix, "python", "bin", "python3")
			writeTestFile(t, oldBasePython, helperScript(t, "python"), 0700)
			venvBin := filepath.Dir(first.Argv[0])
			if err := os.Remove(first.Argv[0]); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("python3", first.Argv[0]); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(oldBasePython, filepath.Join(venvBin, "python3")); err != nil {
				t.Fatal(err)
			}

			if tc.legacyState {
				var st activeState
				activePath := filepath.Join(w.envRoot(), "active.toml")
				if _, err := toml.DecodeFile(activePath, &st); err != nil {
					t.Fatal(err)
				}
				st.Prefix = ""
				if err := writeTOML(activePath, st); err != nil {
					t.Fatal(err)
				}
			}

			movedPrefix := filepath.Join(filepath.Dir(w.prefix), "relocated prefix")
			moved := New(w.home, "", movedPrefix, w.version)
			writeTestFile(t, moved.python(), helperScript(t, "python"), 0700)
			seedWheels(t, filepath.Join(movedPrefix, "wheels"), "g111111111111")

			if !tc.keepOriginal {
				if err := os.RemoveAll(w.prefix); err != nil {
					t.Fatal(err)
				}
			}

			sel, err := moved.Select(ctx)
			if err != nil {
				t.Fatalf("Select after move returned error %v, want sync-required", err)
			}
			if sel.Status != StatusSyncRequired || sel.EnvID != "" || len(sel.Argv) != 0 {
				t.Fatalf("Select after move = %+v, want sync-required without launching old env", sel)
			}

			rebuilt, err := moved.Sync(ctx, false)
			if err != nil || rebuilt.Status != StatusReady || rebuilt.EnvID == first.EnvID {
				t.Fatalf("Sync after move = %+v err=%v, want new ready env (old=%s)", rebuilt, err, first.EnvID)
			}

			after, err := moved.Select(ctx)
			if err != nil || after.Status != StatusReady || after.EnvID != rebuilt.EnvID {
				t.Fatalf("Select after rebuild = %+v err=%v, want ready %s", after, err, rebuilt.EnvID)
			}
		})
	}
}

// sameRealPath compares two paths after resolving symlinks on their longest existing
// ancestor, so /tmp and /private/tmp match on macOS even when leaf directories were pruned.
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
