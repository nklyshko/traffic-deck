package decode

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// TestDecodeNativeFromFile covers the tshark-free import path: DecodeNative reads a stored
// pcap off disk and runs the in-process Go pipeline over it, returning fully-decoded flows
// (final state, not the mid-flight isNew emission).
func TestDecodeNativeFromFile(t *testing.T) {
	req := []byte("GET /hello?x=1 HTTP/1.1\r\nHost: plain.example.com\r\n" +
		"User-Agent: probe/1\r\n\r\n")
	resp := []byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n" +
		"Content-Length: 9\r\n\r\nnot found")

	path := filepath.Join(t.TempDir(), "capture.pcap")
	if err := os.WriteFile(path, buildPcap(t, req, resp), 0o644); err != nil {
		t.Fatal(err)
	}

	ds, err := DecodeNative(context.Background(), path, "")
	if err != nil {
		t.Fatalf("DecodeNative: %v", err)
	}
	if ds.Engine != EngineNative {
		t.Errorf("engine = %q, want %q", ds.Engine, EngineNative)
	}
	if len(ds.Flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(ds.Flows))
	}
	f := ds.Flows[0]
	if f.Method != "GET" || f.Path != "/hello" || f.Authority != "plain.example.com" {
		t.Errorf("req: method=%q path=%q authority=%q", f.Method, f.Path, f.Authority)
	}
	// The response must be reflected even though the flow was appended on its isNew emission
	// (the retained pointer's final state is read after EOF).
	if f.Status != 404 || string(f.ResponseBody) != "not found" {
		t.Errorf("resp: status=%d body=%q", f.Status, f.ResponseBody)
	}
}

// TestDecodeNativePcapng covers the import format most captures actually use: the native
// decoder must read a pcapng file (Wireshark/dumpcap default), not just classic pcap —
// newPacketReader sniffs the magic and dispatches to the pcapng reader.
func TestDecodeNativePcapng(t *testing.T) {
	ds, err := DecodeNative(context.Background(), "testdata/sample.pcap", "testdata/sample.key.log")
	if err != nil {
		t.Fatalf("DecodeNative(pcapng): %v", err)
	}
	if ds.Engine != EngineNative {
		t.Errorf("engine = %q, want %q", ds.Engine, EngineNative)
	}
	if len(ds.Flows) == 0 {
		t.Fatal("no flows decoded from the pcapng sample")
	}
}

// TestDecodeNativePcapngEmbeddedSecrets verifies that native decoding consumes pcapng
// Decryption Secrets Blocks (TLS Key Log) without an external --keylog file, whether
// the DSB precedes packets (as editcap --inject-secrets writes), follows packets (as
// Wireshark may append), or arrives on a non-seekable stream.
func TestDecodeNativePcapngEmbeddedSecrets(t *testing.T) {
	baseline, err := DecodeNative(context.Background(), "testdata/sample.pcap", "testdata/sample.key.log")
	if err != nil {
		t.Fatalf("baseline DecodeNative: %v", err)
	}
	if len(baseline.Flows) == 0 {
		t.Fatal("baseline decoded 0 flows")
	}

	rawPcap, err := os.ReadFile("testdata/sample.pcap")
	if err != nil {
		t.Fatal(err)
	}
	rawKeylog, err := os.ReadFile("testdata/sample.key.log")
	if err != nil {
		t.Fatal(err)
	}
	dsb := buildTLSDSB(rawKeylog)

	// Locate the end of the Section Header Block (block total length at bytes 4..8, LE).
	shbLen := binary.LittleEndian.Uint32(rawPcap[4:8])
	leading := make([]byte, 0, len(rawPcap)+len(dsb))
	leading = append(leading, rawPcap[:shbLen]...)
	leading = append(leading, dsb...)
	leading = append(leading, rawPcap[shbLen:]...)

	trailing := make([]byte, 0, len(rawPcap)+len(dsb))
	trailing = append(trailing, rawPcap...)
	trailing = append(trailing, dsb...)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"leading_dsb", leading},
		{"trailing_dsb", trailing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.name+".pcapng")
			if err := os.WriteFile(path, tc.data, 0o644); err != nil {
				t.Fatal(err)
			}
			ds, err := DecodeNative(context.Background(), path, "")
			if err != nil {
				t.Fatalf("DecodeNative(%s): %v", tc.name, err)
			}
			if !ds.TLSKeyLogUsed {
				t.Errorf("TLSKeyLogUsed = false, want true")
			}
			if len(ds.Flows) != len(baseline.Flows) {
				t.Fatalf("got %d flows, want %d (baseline with external keylog)", len(ds.Flows), len(baseline.Flows))
			}
		})
	}

	t.Run("streaming_non_seekable_leading_dsb", func(t *testing.T) {
		var flows atomic.Int64
		// io.NopCloser hides io.ReadSeeker, exercising ngGuard's inline DSB path.
		err := LiveDecode(io.NopCloser(bytes.NewReader(leading)), "", Sinks{
			OnFlow: func(_ *Flow, isNew bool) {
				if isNew {
					flows.Add(1)
				}
			},
		})
		if err != nil {
			t.Fatalf("LiveDecode(stream): %v", err)
		}
		if got := flows.Load(); got != int64(len(baseline.Flows)) {
			t.Fatalf("got %d flows, want %d", got, len(baseline.Flows))
		}
	})
}

func buildTLSDSB(secrets []byte) []byte {
	padded := (len(secrets) + 3) &^ 3
	total := uint32(16 + padded + 4)
	buf := make([]byte, total)
	le := binary.LittleEndian
	le.PutUint32(buf[0:4], ngDecryptionSecrets)
	le.PutUint32(buf[4:8], total)
	le.PutUint32(buf[8:12], dsbSecretsTypeTLS)
	le.PutUint32(buf[12:16], uint32(len(secrets)))
	copy(buf[16:16+len(secrets)], secrets)
	le.PutUint32(buf[total-4:total], total)
	return buf
}

// TestDecodeNativeMissingFile checks the open error surfaces rather than panicking.
func TestDecodeNativeMissingFile(t *testing.T) {
	if _, err := DecodeNative(context.Background(), filepath.Join(t.TempDir(), "nope.pcap"), ""); err == nil {
		t.Fatal("expected an error for a missing pcap, got nil")
	}
}
