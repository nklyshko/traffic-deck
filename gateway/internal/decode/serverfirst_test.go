package decode

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

// Optional replay keeps private captures out of the repository while exercising the
// packet reassembly and TLS-decryption order that exposed the server-first bug.
func TestServerFirstCaptureReplay(t *testing.T) {
	pcap := os.Getenv("TRAFFICDECK_REGRESSION_PCAP")
	if pcap == "" {
		t.Skip("set TRAFFICDECK_REGRESSION_PCAP and TRAFFICDECK_REGRESSION_KEYLOG for capture replay")
	}
	calls, opens := 0, 0
	d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
	d.Match[0].Host = []string{"max.ru", "oneme.ru"}
	d.Match[0].Prefix = nil
	d.Match[0].NeedsRpc = true
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{Descriptor: d, MatchRPC: func(decoders.ConnMeta) bool { calls++; return true }, NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} }}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { decoders.ReplaceRemote(nil) })
	ds, err := DecodeNative(context.Background(), pcap, os.Getenv("TRAFFICDECK_REGRESSION_KEYLOG"))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || opens != 0 {
		t.Fatalf("HTTP capture reached raw custom decoder: match calls=%d session opens=%d", calls, opens)
	}
	assets, sockets := 0, 0
	for _, f := range ds.Flows {
		if f.Protocol == "PIPELINE-TEST" {
			t.Fatal("fabricated custom flow")
		}
		if f.Authority == "st.max.ru" && strings.HasPrefix(f.Protocol, "HTTP/") && f.Status == 200 {
			assets++
		}
		if f.Authority == "api.oneme.ru" && f.Websocket && f.Status == 101 {
			sockets++
		}
	}
	if assets == 0 || sockets == 0 {
		t.Fatalf("lost native asset or real websocket: assets=%d sockets=%d", assets, sockets)
	}
	t.Logf("capture replay: %d native flows; %d static assets; %d real WebSockets; zero raw custom calls", len(ds.Flows), assets, sockets)
}

func TestServerFirstNativeHTTPStillDecodes(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP1", true: "HTTP2"}[h2], func(t *testing.T) {
			calls, opens := 0, 0
			d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
			d.Match[0].IpPrefix = []string{"192.0.2.44"}
			d.Match[0].NeedsRpc = true
			if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{Descriptor: d, MatchRPC: func(decoders.ConnMeta) bool { calls++; return true }, NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} }}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { decoders.ReplaceRemote(nil) })
			var messages []*Message
			var failures []*UndecodedConn
			stream := pipelineStream(&messages, &failures)
			var mu sync.Mutex
			flows := map[string]*Flow{}
			stream.lt.onFlow = func(f *Flow, _ bool) { mu.Lock(); defer mu.Unlock(); copy := *f; flows[f.ID] = &copy }
			if !h2 {
				stream.onApp(false, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				stream.onApp(true, []byte("GET /server-first HTTP/1.1\r\nHost: example.test\r\n\r\n"))
			} else {
				var server, client bytes.Buffer
				sf := http2.NewFramer(&server, nil)
				_ = sf.WriteSettings()
				_ = sf.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: h2encode(hpack.HeaderField{Name: ":status", Value: "200"}), EndHeaders: true})
				_ = sf.WriteData(1, true, []byte("ok"))
				client.WriteString(http2.ClientPreface)
				cf := http2.NewFramer(&client, nil)
				_ = cf.WriteSettings()
				_ = cf.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: h2encode(hpack.HeaderField{Name: ":method", Value: "GET"}, hpack.HeaderField{Name: ":scheme", Value: "https"}, hpack.HeaderField{Name: ":authority", Value: "example.test"}, hpack.HeaderField{Name: ":path", Value: "/server-first"}), EndHeaders: true, EndStream: true})
				for _, b := range server.Bytes() {
					stream.onApp(false, []byte{b})
				}
				for _, b := range client.Bytes() {
					stream.onApp(true, []byte{b})
				}
			}
			stream.ReassemblyComplete(nil)
			stream.lt.wg.Wait()
			if calls != 0 || opens != 0 || len(messages) != 0 {
				t.Fatalf("native HTTP reached custom decoder: calls=%d opens=%d", calls, opens)
			}
			if len(flows) != 1 {
				t.Fatalf("native decoding produced %d flows", len(flows))
			}
			for _, f := range flows {
				if f.Method != "GET" || f.Path != "/server-first" || f.Status != 200 || string(f.ResponseBody) != "ok" {
					t.Fatalf("native HTTP lost request/response: %+v", f)
				}
			}
		})
	}
}

func TestBatchControlOnlyHTTPBeforeCustomMatcher(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("tshark stub requires /bin/sh")
	}
	calls, opens := 0, 0
	d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
	d.Match[0].Host = []string{"example.test"}
	d.Match[0].NeedsRpc = true
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{Descriptor: d,
		MatchRPC:   func(decoders.ConnMeta) bool { calls++; return true },
		NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} },
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { decoders.ReplaceRemote(nil) })
	// The stub replaces only tshark's subprocess output, not the batch dispatch gate.
	tshark := filepath.Join(t.TempDir(), "tshark")
	if err := os.WriteFile(tshark, []byte("#!/bin/sh\nprintf '%s\\n' \"$TRAFFICDECK_TEST_FOLLOW\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, follow string
		native       bool
	}{
		{"HTTP2", "\t000012040000000000000300000080000400010000000500ffffff0000040800000000007fff0000", true},
		{"HTTP1", "\t485454502f312e3120323030204f4b0d0a0d0a", true},
		{"incomplete", "\t4854", true},
		{"custom", "\t6772656574696e67", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, opens = 0, 0
			t.Setenv("TRAFFICDECK_TEST_FOLLOW", tc.follow)
			ds := &Dataset{}
			st := newStitcher(ds, nil)
			st.streamMeta["1"] = &tlsStream{tlsStreamIdx: "1", sni: "example.test", serverHost: "192.0.2.44", serverPort: "443"}
			decodeCustomStreams(context.Background(), tshark, "unused.pcap", "", st)
			want := 1
			if tc.native {
				want = 0
			}
			if calls != want || opens != want {
				t.Fatalf("native=%v: custom match calls=%d session opens=%d; want %d each", tc.native, calls, opens, want)
			}
			if tc.native && (len(ds.Flows) != 0 || len(ds.Messages) != 0) {
				t.Fatal("native control-only connection fabricated a custom flow/message")
			}
		})
	}
}

func TestIncompleteNativePrefixNeverReachesCustomAtEOF(t *testing.T) {
	for _, data := range [][]byte{[]byte("HT"), []byte("HTTP/1."), {0, 0}, {0, 0, 18, 4, 0, 0, 0, 0, 0, 0}} {
		t.Run(hex.EncodeToString(data), func(t *testing.T) {
			opens := 0
			d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
			d.Match[0].IpPrefix = []string{"192.0.2.44"}
			installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} })
			var messages []*Message
			var failures []*UndecodedConn
			s := pipelineStream(&messages, &failures)
			s.onApp(false, data)
			s.ReassemblyComplete(nil)
			s.lt.wg.Wait()
			if opens != 0 || s.matched {
				t.Fatal("incomplete standard prefix claimed at EOF")
			}
		})
	}
}

func TestServerFirstHTTPBeforeCustomMatcher(t *testing.T) {
	// The complete server payload from the falsely claimed st.max.ru connection:
	// SETTINGS(length=18, stream=0), then WINDOW_UPDATE(length=4, stream=0).
	settings, err := hex.DecodeString("000012040000000000000300000080000400010000000500ffffff0000040800000000007fff0000")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		chunks [][]byte
		h2     bool
	}{
		{"HTTP2 captured settings", [][]byte{settings}, true},
		{"HTTP2 split header", [][]byte{settings[:3], settings[3:8], settings[8:]}, true},
		{"HTTP1 response", [][]byte{[]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")}, false},
		{"HTTP1 split response", [][]byte{[]byte("HT"), []byte("TP/1."), []byte("1 200 OK\r\nContent-Length: 0\r\n\r\n")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, opens := 0, 0
			descriptor := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
			descriptor.Match[0].IpPrefix = []string{"192.0.2.44"}
			descriptor.Match[0].NeedsRpc = true
			if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{Descriptor: descriptor,
				MatchRPC:   func(decoders.ConnMeta) bool { calls++; return true },
				NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} },
			}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { decoders.ReplaceRemote(nil) })
			var messages []*Message
			var failures []*UndecodedConn
			stream := pipelineStream(&messages, &failures)
			defer func() { stream.ReassemblyComplete(nil); stream.lt.wg.Wait() }()
			for _, chunk := range tc.chunks {
				stream.onApp(false, chunk)
				if calls != 0 || opens != 0 || stream.matched {
					t.Fatalf("recognized/pending native protocol reached custom API: match calls=%d, session opens=%d", calls, opens)
				}
			}
			if tc.h2 && !stream.isH2 {
				t.Fatal("server SETTINGS did not select HTTP/2")
			}
			if !tc.h2 && !stream.isHTTP {
				t.Fatal("server response did not select HTTP/1")
			}
		})
	}
}
