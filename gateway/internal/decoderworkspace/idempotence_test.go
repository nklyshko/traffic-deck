package decoderworkspace

import (
	"context"

	"path/filepath"
	"testing"
)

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
