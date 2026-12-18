package decode

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

func TestNativeStreamResults(t *testing.T) {
	settings, _ := hex.DecodeString("000012040000000000000300000080000400010000000500ffffff0000040800000000007fff0000")
	for _, tc := range []struct {
		name  string
		turns []decoders.Turn
		want  nativeRecognition
	}{
		{"server HTTP2", []decoders.Turn{{Data: settings}}, nativeRecognized},
		{"fragmented server HTTP2", []decoders.Turn{{Data: settings[:3]}, {Data: settings[3:]}}, nativeRecognized},
		{"server HTTP1", []decoders.Turn{{Data: []byte("HTTP/1.1 200 OK\r\n\r\n")}}, nativeRecognized},
		{"client HTTP1", []decoders.Turn{{FromClient: true, Data: []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")}}, nativeRecognized},
		{"incomplete HTTP", []decoders.Turn{{Data: []byte("HT")}}, nativeNeedMore},
		{"custom server greeting", []decoders.Turn{{Data: []byte("greeting")}}, nativeNotRecognized},
		{"custom MAX request", []decoders.Turn{{FromClient: true, Data: []byte{10, 0, 0, 1, 0, 6, 0, 0, 0, 0}}}, nativeNotRecognized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := nativeStreamResult(tc.turns); got != tc.want {
				t.Fatalf("result=%v want %v", got, tc.want)
			}
		})
	}
}

func TestNativeRejectionIsTheOnlyCustomFallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client bool
		data   []byte
		custom bool
	}{
		{"malformed HTTP1 headers", true, []byte("GET / HTTP/1.1\r\nInvalid-Header\r\n\r\n"), false},
		{"malformed HTTP1 request line", true, []byte("GET /bad path HTTP/1.1\r\n\r\n"), false},
		{"response only", false, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), false},
		{"HTTP2 control only", false, []byte{0, 0, 0, 4, 0, 0, 0, 0, 0}, false},
		{"malformed SETTINGS tuple", false, []byte{0, 0, 1, 4, 0, 0, 0, 0, 0, 0}, false},
		{"malformed SETTINGS value", false, []byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2}, false},
		{"incomplete native", false, []byte("HT"), false},
		{"binary custom", true, []byte{10, 0, 0, 1, 0, 6, 0, 0, 0, 0}, true},
		{"unmatched binary", true, []byte{0x80, 0x81}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, opens := 0, 0
			d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
			d.Match[0].IpPrefix = []string{"192.0.2.44"}
			d.Match[0].NeedsRpc = true
			if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{Descriptor: d,
				MatchRPC:   func(decoders.ConnMeta) bool { calls++; return tc.name != "unmatched binary" },
				NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} },
			}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { decoders.ReplaceRemote(nil) })
			var messages []*Message
			var failures []*UndecodedConn
			s := pipelineStream(&messages, &failures)
			for _, b := range tc.data {
				s.onApp(tc.client, []byte{b})
			}
			s.ReassemblyComplete(nil)
			s.lt.wg.Wait()
			if tc.custom {
				if calls != 1 {
					t.Fatalf("custom matcher calls=%d", calls)
				}
				if tc.name == "unmatched binary" {
					if s.isHTTP || s.isH2 || opens != 0 || len(failures) != 1 || failures[0].Reason != UndecodedUnparsed {
						t.Fatal("native-rejected data was reparsed as HTTP or lost from undecoded index")
					}
				} else if opens != 1 {
					t.Fatalf("custom session opens=%d", opens)
				}
			} else if calls != 0 || opens != 0 {
				t.Fatalf("recognized/pending native data fell through: calls=%d opens=%d", calls, opens)
			}
		})
	}
}

func TestNativePendingAtPeekLimitDoesNotReachCustom(t *testing.T) {
	calls := 0
	d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
	d.Match[0].IpPrefix = []string{"192.0.2.44"}
	installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session { calls++; return &pipelineSession{} })
	var messages []*Message
	var failures []*UndecodedConn
	s := pipelineStream(&messages, &failures)
	s.onApp(true, []byte("GET /"+strings.Repeat("a", decoders.MaxPeek)))
	s.ReassemblyComplete(nil)
	s.lt.wg.Wait()
	if calls != 0 || s.isHTTP || s.isH2 || len(failures) != 1 || failures[0].Reason != UndecodedUnparsed {
		t.Fatal("unresolved native prefix was matched, speculatively parsed, or not indexed")
	}
}
