package decoderworkspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeManagerHost struct {
	mu           sync.Mutex
	busy         bool
	activeEnvID  string
	activateErr  error
	failPublish  bool
	list         *trafficv1.DecoderList
	activateHook func(Launch, func() error) error
}

func (h *fakeManagerHost) BeginMutation() (func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.busy {
		return nil, ErrBusy
	}
	h.busy = true
	return func() {
		h.mu.Lock()
		h.busy = false
		h.mu.Unlock()
	}, nil
}

func (h *fakeManagerHost) List(context.Context) (*trafficv1.DecoderList, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.list != nil {
		return h.list, nil
	}
	return &trafficv1.DecoderList{ApiVersion: 1, Running: true, Status: "ready"}, nil
}

func (h *fakeManagerHost) Activate(_ context.Context, launch Launch, publish func() error) error {
	if h.activateHook != nil {
		return h.activateHook(launch, publish)
	}
	if h.activateErr != nil {
		return h.activateErr
	}
	if h.failPublish {
		return errors.New("injected publish failure")
	}
	if err := publish(); err != nil {
		return err
	}
	h.mu.Lock()
	h.activeEnvID = launch.EnvID
	h.mu.Unlock()
	return nil
}

func (h *fakeManagerHost) ActiveEnvID() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.activeEnvID
}

func seedCommittedGen(t *testing.T, w *Workspace, id string, withDemo bool) {
	t.Helper()
	deps := `["trafficdeck-decoder-host==1.0.0+g111111111111", "trafficdeck-decoder-sdk==1.0.0+g111111111111", "trafficdeck-proto==0.0.0+g111111111111"]`
	demoSrc := ""
	demoLock := ""
	if withDemo {
		deps = `["demo", "trafficdeck-decoder-host==1.0.0+g111111111111", "trafficdeck-decoder-sdk==1.0.0+g111111111111", "trafficdeck-proto==0.0.0+g111111111111"]`
		demoSrc = "demo = { git = 'https://example.org/demo.git', branch = 'main' }\n"
		demoLock = "[[package]]\nname = 'demo'\nversion = '0.1.0'\nsource = { git = 'https://example.org/demo.git?branch=main#" + strings.Repeat("a", 40) + "' }\n"
	}
	pyproj := "[project]\nname = 'trafficdeck-decoder-environment'\nversion = '0.0.0'\ndependencies = " + deps + "\n" +
		"[tool.uv.sources]\n" + demoSrc +
		"trafficdeck-decoder-host = { index = 'trafficdeck-wheels' }\n" +
		"trafficdeck-decoder-sdk = { index = 'trafficdeck-wheels' }\n" +
		"trafficdeck-proto = { index = 'trafficdeck-wheels' }\n"
	lock := "[[package]]\nname = 'trafficdeck-decoder-environment'\nversion = '0.0.0'\n" +
		"[[package]]\nname = 'trafficdeck-decoder-host'\nversion = '1.0.0+g111111111111'\n" +
		"[[package]]\nname = 'trafficdeck-decoder-sdk'\nversion = '1.0.0+g111111111111'\n" +
		"[[package]]\nname = 'trafficdeck-proto'\nversion = '0.0.0+g111111111111'\n" +
		demoLock
	writeTestFile(t, filepath.Join(w.dir(id), "pyproject.toml"), pyproj, 0600)
	writeTestFile(t, filepath.Join(w.dir(id), "uv.lock"), lock, 0600)
	writeTestFile(t, filepath.Join(w.dir(id), ".venv", "pyvenv.cfg"), "version = 3.12\n", 0600)
	writeTestFile(t, filepath.Join(w.dir(id), ".venv", "bin", "python"), "#!/bin/sh\n", 0700)
}

func TestInstalledWheelRuntimeDigestIgnoresCommitSuffixOnly(t *testing.T) {
	prefix1 := t.TempDir()
	prefix2 := t.TempDir()
	wheels1 := filepath.Join(prefix1, "wheels")
	wheels2 := filepath.Join(prefix2, "wheels")

	for name, base := range baseVersions {
		if err := makeWheel(wheelPath(wheels1, name, base+"+g111111111111"), name, base+"+g111111111111", "same-code-"+name); err != nil {
			t.Fatal(err)
		}
		if err := makeWheel(wheelPath(wheels2, name, base+"+g222222222222"), name, base+"+g222222222222", "same-code-"+name); err != nil {
			t.Fatal(err)
		}
	}
	w1, err := wheelsAt(wheels1, hostPackages)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := wheelsAt(wheels2, hostPackages)
	if err != nil {
		t.Fatal(err)
	}
	d1, err := wheelRuntimeDigest(w1)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := wheelRuntimeDigest(w2)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("Go/UI-only commit tag changed wheelRuntimeDigest: %s vs %s", d1, d2)
	}

	if err := makeWheel(wheelPath(wheels2, "trafficdeck-decoder-sdk", "1.0.0+g222222222222"), "trafficdeck-decoder-sdk", "1.0.0+g222222222222", "changed-code"); err != nil {
		t.Fatal(err)
	}
	w2Changed, err := wheelsAt(wheels2, hostPackages)
	if err != nil {
		t.Fatal(err)
	}
	d3, err := wheelRuntimeDigest(w2Changed)
	if err != nil {
		t.Fatal(err)
	}
	if d3 == d1 {
		t.Fatal("SDK code change did not change wheelRuntimeDigest")
	}
}

func TestInstallArgsValidationAndSecretRedaction(t *testing.T) {
	validSHA := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name string
		req  *trafficv1.InstallDecoderRequest
		ok   bool
	}{
		{"https-default", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git"}, true},
		{"https-branch-subdir", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git", Branch: "main", Subdirectory: "pkg/sub"}, true},
		{"https-tag", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git", Tag: "v1.0"}, true},
		{"https-rev", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git", Rev: validSHA}, true},
		{"ssh-git-user", &trafficv1.InstallDecoderRequest{Source: "ssh://git@example.org/team/dec.git"}, true},
		{"ssh-custom-user", &trafficv1.InstallDecoderRequest{Source: "ssh://deploy@example.org/team/dec.git"}, true},
		{"ssh-scp-default", &trafficv1.InstallDecoderRequest{Source: "git@github.com:org/dec.git"}, true},
		{"ssh-scp-subdir-branch", &trafficv1.InstallDecoderRequest{Source: "git@gitlab.example.org:group/sub/dec.git", Branch: "main", Subdirectory: "pkg"}, true},
		{"ssh-scp-password-rejected", &trafficv1.InstallDecoderRequest{Source: "git:secret@github.com:org/dec.git"}, false},
		{"ssh-scp-dash-host-rejected", &trafficv1.InstallDecoderRequest{Source: "git@-oProxyCommand=bad:org/dec.git"}, false},
		{"ssh-scp-query-rejected", &trafficv1.InstallDecoderRequest{Source: "git@github.com:org/dec.git?token=abc"}, false},
		{"ssh-scp-fragment-rejected", &trafficv1.InstallDecoderRequest{Source: "git@github.com:org/dec.git#sub"}, false},
		{"ssh-scp-empty-path-rejected", &trafficv1.InstallDecoderRequest{Source: "git@github.com:"}, false},
		{"ssh-password-rejected", &trafficv1.InstallDecoderRequest{Source: "ssh://git:secret@example.org/team/dec.git"}, false},
		{"https-credentials-rejected", &trafficv1.InstallDecoderRequest{Source: "https://user:token@example.org/team/dec.git"}, false},
		{"https-query-rejected", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git?token=abc"}, false},
		{"https-fragment-rejected", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git#sub"}, false},
		{"http-rejected", &trafficv1.InstallDecoderRequest{Source: "http://example.org/team/dec.git"}, false},
		{"file-rejected", &trafficv1.InstallDecoderRequest{Source: "file:///tmp/repo"}, false},
		{"short-rev-rejected", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git", Rev: "deadbeef"}, false},
		{"parent-subdir-rejected", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git", Subdirectory: "../escape"}, false},
		{"multi-ref-rejected", &trafficv1.InstallDecoderRequest{Source: "https://example.org/team/dec.git", Branch: "main", Tag: "v1"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := installArgs(tc.req)
			if tc.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("expected rejection for %+v", tc.req)
			}
		})
	}

	scpArgs, err := installArgs(&trafficv1.InstallDecoderRequest{
		Source: "git@github.com:org/dec.git", Branch: "main", Subdirectory: "pkg",
	})
	if err != nil {
		t.Fatalf("scp installArgs: %v", err)
	}
	wantArg := "git+ssh://git@github.com/org/dec.git#subdirectory=pkg"
	if scpArgs[len(scpArgs)-1] != wantArg {
		t.Fatalf("normalized SCP arg = %q, want %q", scpArgs[len(scpArgs)-1], wantArg)
	}

	edDir := t.TempDir()
	for _, body := range []string{
		"[build-system]\nrequires = []\n",
		"[project]\ndynamic = [\"name\"]\nversion = \"0.1.0\"\n[project.entry-points.\"trafficdeck.decoders\"]\na = \"m:C\"\n",
		"[project]\nname = \"demo\"\ndynamic = [\"entry-points\"]\n",
		"[project]\nname = \"demo\"\nversion = \"0.1.0\"\n",
		"[project]\nname = \"trafficdeck-decoder-sdk\"\nversion = \"1.0.0\"\n[project.entry-points.\"trafficdeck.decoders\"]\na = \"m:C\"\n",
	} {
		writeTestFile(t, filepath.Join(edDir, "pyproject.toml"), body, 0600)
		if _, err := installArgs(&trafficv1.InstallDecoderRequest{Source: edDir, Editable: true}); err == nil {
			t.Fatalf("accepted invalid editable pyproject:\n%s", body)
		}
	}

	raw := "fatal: https://alice:topsecret@example.org/repo.git failed Authorization: Bearer xyz123 token=mysecret123 password=pw"
	got := redactSecrets(raw)
	for _, secret := range []string{"topsecret", "xyz123", "mysecret123", "pw"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in %q", secret, got)
		}
	}
}

func TestCollectRetainsCurrentPreviousLiveHostAndPreviewAndCleansOrphans(t *testing.T) {
	w, _ := fixture(t)
	curID := uuid.NewString()
	prevID := uuid.NewString()
	liveID := uuid.NewString()
	previewID := uuid.NewString()
	orphanID := uuid.NewString()

	for _, id := range []string{curID, prevID, liveID, previewID, orphanID} {
		writeTestFile(t, filepath.Join(w.dir(id), "marker"), id, 0600)
	}

	pendingFile := filepath.Join(w.root(), ".pending-crashed")
	writeTestFile(t, pendingFile, "partial", 0600)
	nonUUID := filepath.Join(w.dir(""), "not-a-uuid")
	writeTestFile(t, filepath.Join(nonUUID, "keep"), "x", 0600)

	w.collect(pointer{ID: curID, Previous: prevID, Runtime: "h"}, liveID, previewID)

	for _, kept := range []string{curID, prevID, liveID, previewID} {
		if _, err := os.Stat(w.dir(kept)); err != nil {
			t.Fatalf("protected generation %s was deleted: %v", kept, err)
		}
	}
	if _, err := os.Stat(w.dir(orphanID)); !os.IsNotExist(err) {
		t.Fatalf("orphan generation %s was not cleaned", orphanID)
	}
	if _, err := os.Stat(pendingFile); !os.IsNotExist(err) {
		t.Fatalf("abandoned .pending file was not cleaned")
	}
	if _, err := os.Stat(nonUUID); err != nil {
		t.Fatalf("non-UUID directory should not be touched: %v", err)
	}
}

func TestRecoveryAfterCrashEitherSideOfCommit(t *testing.T) {
	w, _ := fixture(t)
	hash, _, err := w.runtime()
	if err != nil {
		t.Fatal(err)
	}
	gen1 := uuid.NewString()
	gen2 := uuid.NewString()
	seedCommittedGen(t, w, gen1, true)
	seedCommittedGen(t, w, gen2, true)

	if err := w.publish(pointer{ID: gen1, Runtime: hash}); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(w.root(), ".pending-crash"), "incomplete", 0600)
	host := &fakeManagerHost{}
	_ = NewManager(w, host)
	sel, err := w.Select(context.Background())
	if err != nil || sel.EnvID != gen1 || sel.Status != StatusReady {
		t.Fatalf("crash-before-commit select: %+v err=%v", sel, err)
	}
	if _, err := os.Stat(w.dir(gen2)); !os.IsNotExist(err) {
		t.Fatal("orphan gen2 was not cleaned on recovery")
	}

	seedCommittedGen(t, w, gen2, true)
	gen3 := uuid.NewString()
	seedCommittedGen(t, w, gen3, true)
	if err := w.publish(pointer{ID: gen2, Previous: gen1, Runtime: hash}); err != nil {
		t.Fatal(err)
	}
	_ = NewManager(w, host)
	sel, err = w.Select(context.Background())
	if err != nil || sel.EnvID != gen2 || sel.Status != StatusReady {
		t.Fatalf("crash-after-commit select: %+v err=%v", sel, err)
	}
	if _, err := os.Stat(w.dir(gen1)); err != nil {
		t.Fatal("previous committed generation gen1 should be retained")
	}
	if _, err := os.Stat(w.dir(gen3)); !os.IsNotExist(err) {
		t.Fatal("abandoned gen3 was not cleaned on recovery")
	}
}

func TestPreviewExpiryAndStalenessAndInspectOnDamagedEnv(t *testing.T) {
	w, _ := fixture(t)
	hash, _, err := w.runtime()
	if err != nil {
		t.Fatal(err)
	}
	host := &fakeManagerHost{}
	m := NewManager(w, host)
	m.previewTTL = 40 * time.Millisecond

	previewID := uuid.NewString()
	writeTestFile(t, filepath.Join(w.dir(previewID), "pyproject.toml"), "[project]\nname = 'trafficdeck-decoder-environment'\n[tool.uv.sources]\n", 0600)
	writeTestFile(t, filepath.Join(w.dir(previewID), "uv.lock"), "[[package]]\nname = 'trafficdeck-decoder-environment'\nversion = '0.0.0'\n", 0600)

	m.mu.Lock()
	_ = m.remember(pointer{ID: previewID, Runtime: hash})
	m.mu.Unlock()
	time.Sleep(80 * time.Millisecond)

	_, err = m.ApplyUpdate(context.Background(), &trafficv1.ApplyUpdateRequest{PreviewId: previewID})
	if status.Code(err) != codes.Aborted {
		t.Fatalf("expected Aborted for expired preview, got %v", err)
	}
	if _, err := os.Stat(w.dir(previewID)); !os.IsNotExist(err) {
		t.Fatal("expired preview dir was not cleaned up")
	}

	writeTestFile(t, filepath.Join(w.home, "decoders.toml"), "packages = ['old']\n", 0600)
	writeTestFile(t, filepath.Join(w.home, "decoders", "legacy.py"), "DECODERS = []\n", 0600)
	damagedID := uuid.NewString()
	seedCommittedGen(t, w, damagedID, true)
	if err := os.Remove(filepath.Join(w.dir(damagedID), ".venv", "bin", "python")); err != nil {
		t.Fatal(err)
	}
	if err := w.publish(pointer{ID: damagedID, Runtime: hash}); err != nil {
		t.Fatal(err)
	}

	state, err := m.Inspect(context.Background(), &trafficv1.InspectDecodersRequest{})
	if err != nil {
		t.Fatalf("Inspect on damaged env failed: %v", err)
	}
	if state.GetCompatible() {
		t.Fatal("damaged env reported compatible")
	}
	if !strings.Contains(state.GetStatus(), "prepare, update or remove") {
		t.Fatalf("missing recovery guidance in status: %q", state.GetStatus())
	}
	if len(state.GetDistributions()) != 1 || state.GetDistributions()[0].GetName() != "demo" {
		t.Fatalf("declarations lost on damaged env: %+v", state.GetDistributions())
	}
	if len(state.GetLegacyWarnings()) != 2 {
		t.Fatalf("expected 2 legacy warnings, got %+v", state.GetLegacyWarnings())
	}
	if _, err := os.Stat(filepath.Join(w.home, "decoders.toml")); err != nil {
		t.Fatal("decoders.toml was deleted")
	}
	if _, err := os.Stat(filepath.Join(w.home, "decoders", "legacy.py")); err != nil {
		t.Fatal("decoders/legacy.py was deleted")
	}
}

func TestPipCheckFailurePreservesCommittedPointer(t *testing.T) {
	w, _ := fixture(t)
	hash, _, err := w.runtime()
	if err != nil {
		t.Fatal(err)
	}
	oldID := uuid.NewString()
	seedCommittedGen(t, w, oldID, true)
	if err := w.publish(pointer{ID: oldID, Runtime: hash}); err != nil {
		t.Fatal(err)
	}
	host := &fakeManagerHost{activeEnvID: oldID}
	m := NewManager(w, host)

	t.Setenv("WORKSPACE_MODE", "check")
	nextID := uuid.NewString()
	dir := w.dir(nextID)
	writeTestFile(t, filepath.Join(dir, "pyproject.toml"), "[project]\nname = 'trafficdeck-decoder-environment'\n[tool.uv.sources]\n", 0600)
	writeTestFile(t, filepath.Join(dir, "uv.lock"), "[[package]]\nname = 'trafficdeck-decoder-environment'\nversion = '0.0.0'\n", 0600)

	_, err = m.syncValidateAndCommit(context.Background(), pointer{ID: nextID, Previous: oldID, Runtime: hash}, dir, []string{"demo"}, "test")
	if err == nil || !strings.Contains(err.Error(), "incompatible dependency") {
		t.Fatalf("expected uv pip check failure, got %v", err)
	}
	cur, err := w.current()
	if err != nil || cur.ID != oldID {
		t.Fatalf("pointer changed on pip check failure: cur=%+v err=%v", cur, err)
	}
}

func TestSelectFailsClosedOnMalformedProjectOrLock(t *testing.T) {
	cases := []struct {
		name      string
		pyproject string
		lock      string
	}{
		{
			name:      "non-toml-pyproject",
			pyproject: "not = [valid toml",
			lock:      "[[package]]\nname = 'trafficdeck-decoder-environment'\nversion = '0.0.0'\n",
		},
		{
			name:      "invalid-root-pyproject",
			pyproject: "[project]\nname = 'wrong-root'\n[tool.uv.sources]\n",
			lock:      "[[package]]\nname = 'trafficdeck-decoder-environment'\nversion = '0.0.0'\n",
		},
		{
			name:      "non-toml-lock",
			pyproject: "[project]\nname = 'trafficdeck-decoder-environment'\n[tool.uv.sources]\n",
			lock:      "[[package]\nbroken",
		},
		{
			name:      "missing-root-lock",
			pyproject: "[project]\nname = 'trafficdeck-decoder-environment'\n[tool.uv.sources]\n",
			lock:      "[[package]]\nname = 'other'\nversion = '0.1.0'\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, _ := fixture(t)
			hash, _, err := w.runtime()
			if err != nil {
				t.Fatal(err)
			}
			id := uuid.NewString()
			writeTestFile(t, filepath.Join(w.dir(id), "pyproject.toml"), tc.pyproject, 0600)
			writeTestFile(t, filepath.Join(w.dir(id), "uv.lock"), tc.lock, 0600)
			writeTestFile(t, filepath.Join(w.dir(id), ".venv", "pyvenv.cfg"), "version = 3.12\n", 0600)
			writeTestFile(t, filepath.Join(w.dir(id), ".venv", "bin", "python"), "#!/bin/sh\n", 0700)
			if err := w.publish(pointer{ID: id, Runtime: hash}); err != nil {
				t.Fatal(err)
			}

			sel, err := w.Select(context.Background())
			if err != nil {
				t.Fatalf("Select returned fatal error instead of sync-required launch: %v", err)
			}
			if sel.Status != StatusSyncRequired || len(sel.Argv) != 0 {
				t.Fatalf("Select failed open: %+v", sel)
			}
			if len(sel.Diagnostics) == 0 || !strings.Contains(sel.Diagnostics[0], "prepare, update or remove") {
				t.Fatalf("missing recovery guidance: %+v", sel.Diagnostics)
			}
		})
	}
}

func TestInternalDeadlineExpiryCleansUpAndReleasesGuard(t *testing.T) {
	w, _ := fixture(t)
	hash, _, err := w.runtime()
	if err != nil {
		t.Fatal(err)
	}
	oldID := uuid.NewString()
	seedCommittedGen(t, w, oldID, true)
	if err := w.publish(pointer{ID: oldID, Runtime: hash}); err != nil {
		t.Fatal(err)
	}

	// Replace uv with a hanging child so the manager's internal deadline triggers
	// even though the caller's context is never cancelled.
	slowBin := t.TempDir()
	writeTestFile(t, filepath.Join(slowBin, "uv"), "#!/bin/sh\nsleep 30\n", 0700)
	t.Setenv("PATH", slowBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	host := &fakeManagerHost{activeEnvID: oldID}
	m := NewManager(w, host)
	m.deadline = 150 * time.Millisecond

	start := time.Now()
	_, err = m.Prepare(context.Background(), &trafficv1.PrepareDecodersRequest{})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected deadline error from hanging uv")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Prepare did not respect internal deadline (took %s)", elapsed)
	}

	cur, err := w.current()
	if err != nil || cur.ID != oldID {
		t.Fatalf("pointer changed after deadline expiry: cur=%+v err=%v", cur, err)
	}
	entries, err := os.ReadDir(w.dir(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != oldID {
		t.Fatalf("candidate directory leaked after deadline expiry: %v", entries)
	}

	release, err := host.BeginMutation()
	if err != nil {
		t.Fatalf("host mutation guard leaked after deadline expiry: %v", err)
	}
	release()
	if !m.mu.TryLock() {
		t.Fatal("manager mutex leaked after deadline expiry")
	}
	m.mu.Unlock()
}
