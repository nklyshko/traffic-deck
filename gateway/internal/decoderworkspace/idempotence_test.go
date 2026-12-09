package decoderworkspace

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncNoOpTracksEditableMetadataNotCode(t *testing.T) {
	w, log := fixture(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "editable project")
	project := filepath.Join(path, "pyproject.toml")
	writeTestFile(t, project, "[project]\nname='editable-decoder'\nversion='0.1.0'\n", 0600)
	first, err := w.Add(ctx, path, true)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(path, "decoder.py"), "code_changed = True\n", 0600)
	current, err := w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.Status != StatusReady {
		t.Fatal("code-only change should need restart, not dependency sync")
	}
	current, err = w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if current.EnvID != first.EnvID || countEvents(t, log, "sync") != 1 {
		t.Fatal("code-only edit forced new environment")
	}
	writeTestFile(t, project, "[project]\nname='editable-decoder'\nversion='0.2.0'\n", 0600)
	current, err = w.Select(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.Status != StatusPending {
		t.Fatal("editable metadata change not pending")
	}
	second, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if second.EnvID == first.EnvID || countEvents(t, log, "sync") != 2 {
		t.Fatal("editable metadata change did not sync")
	}
	writeTestFile(t, filepath.Join(path, "uv.lock"), "changed lock\n", 0600)
	third, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if third.EnvID == second.EnvID || countEvents(t, log, "sync") != 3 {
		t.Fatal("editable lock change did not sync")
	}
	current, err = w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if current.EnvID != third.EnvID || countEvents(t, log, "sync") != 3 {
		t.Fatal("unchanged editable sync not idempotent")
	}
}

func TestNoOpRequiresIntactEnvironment(t *testing.T) {
	w, log := fixture(t)
	ctx := context.Background()
	first, err := w.Add(ctx, "demo-decoder>=1", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first.Argv[0]); err != nil {
		t.Fatal(err)
	}
	next, err := w.Sync(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if first.EnvID == next.EnvID || countEvents(t, log, "sync") != 2 {
		t.Fatal("no-op accepted broken environment")
	}
}

func TestDevRuntimeSourceIdentityExcludesTestsLocksAndCaptureSDK(t *testing.T) {
	w, _ := devFixture(t)
	_, initial, err := w.sourceFiles(hostPackages)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(w.checkout, "decoders", "sdk", "tests", "test_new.py"), "test_code = 1\n", 0600)
	writeTestFile(t, filepath.Join(w.checkout, "decoders", "host", "uv.lock"), "development dependency lock", 0600)
	writeTestFile(t, filepath.Join(w.checkout, "capture", "capture_sdk", "source.py"), "capture_sdk_changed = True\n", 0600)
	_, after, err := w.sourceFiles(hostPackages)
	if err != nil {
		t.Fatal(err)
	}
	if initial != after {
		t.Fatal("non-runtime input changed decoder source identity")
	}
	writeTestFile(t, filepath.Join(w.checkout, "proto", "python", "source.py"), "rpc_changed = True\n", 0600)
	_, after, err = w.sourceFiles(hostPackages)
	if err != nil {
		t.Fatal(err)
	}
	if initial == after {
		t.Fatal("proto source missing from runtime identity")
	}
}

func TestAllDevExportUsesSamePublicDecoderWheel(t *testing.T) {
	w, _ := devFixture(t)
	ctx := context.Background()
	decoders, err := w.Export(ctx, t.TempDir(), "decoders")
	if err != nil {
		t.Fatal(err)
	}
	all, err := w.Export(ctx, t.TempDir(), "all")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range all.Wheels {
		if a.Name == "trafficdeck-decoder-sdk" {
			found = true
			if a.SHA256 != decoders.Wheels[0].SHA256 || a.Version != decoders.Wheels[0].Version {
				t.Fatal("selector changed decoder SDK artifact")
			}
		}
	}
	if !found {
		t.Fatal("all export missing decoder SDK")
	}
}
