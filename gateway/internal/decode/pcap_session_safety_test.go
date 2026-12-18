package decode

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

func TestPcapRPCRejectionAndNilSessionRemainSafe(t *testing.T) {
	const payload = "\x00MAGICpayload"
	for _, nilSession := range []bool{false, true} {
		name := "rejected"
		if nilSession {
			name = "nil-session"
		}
		for _, engine := range []string{"live", "native-import"} {
			t.Run(name+"/"+engine, func(t *testing.T) {
				var peeks []string
				d := &trafficv1.DecoderDescriptor{Name: "pcap-safety", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
					Match: []*trafficv1.DecoderMatchRules{{IpPrefix: []string{"10.0.0.2"}, NeedsRpc: true, PeekBytes: 6}}}
				if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{Descriptor: d,
					MatchRPC: func(m decoders.ConnMeta) bool {
						peeks = append(peeks, string(m.FirstClientBytes))
						return nilSession || len(m.FirstClientBytes) == 0
					},
					NewSession: func(decoders.ConnMeta) decoders.Session { return nil },
				}}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { decoders.ReplaceRemote(nil) })
				p := newMultiPcap(t)
				cli, srv := net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}
				p.tcp(cli, srv, 40000, 7000, 1000, []byte(payload[:2]))
				p.tcp(cli, srv, 40000, 7000, 1002, []byte(payload[2:]))
				p.tcp(srv, cli, 7000, 40000, 9000, []byte("reply"))
				var flows []*Flow
				var messages []*Message
				var outcomes []*UndecodedConn
				if engine == "live" {
					if err := LiveDecode(bytes.NewReader(p.out.Bytes()), "", Sinks{
						OnFlow: func(f *Flow, added bool) {
							if added {
								flows = append(flows, f)
							}
						},
						OnMsg:       func(m *Message) { messages = append(messages, m) },
						OnUndecoded: func(u *UndecodedConn) { outcomes = append(outcomes, u) },
					}); err != nil {
						t.Fatal(err)
					}
				} else {
					path := filepath.Join(t.TempDir(), "custom.pcap")
					if err := os.WriteFile(path, p.out.Bytes(), 0600); err != nil {
						t.Fatal(err)
					}
					ds, err := DecodeNative(context.Background(), path, "")
					if err != nil {
						t.Fatal(err)
					}
					flows, messages, outcomes = ds.Flows, ds.Messages, ds.Undecoded
				}
				if !reflect.DeepEqual(peeks, []string{payload}) {
					t.Fatalf("match peeks=%q, want one completed client peek", peeks)
				}
				want := UndecodedUnparsed
				if nilSession {
					want = UndecodedDecoderFailed
				}
				if len(messages) != 0 || len(outcomes) != 1 || outcomes[0].Reason != want || outcomes[0].BytesUp != uint64(len(payload)) || outcomes[0].BytesDown != 5 {
					t.Fatalf("messages=%d outcomes=%+v, want %s with original byte counts", len(messages), outcomes, want)
				}
				if nilSession && (len(flows) != 1 || !strings.Contains(flows[0].Error, "nil session") || string(flows[0].RequestBody) != payload || string(flows[0].ResponseBody) != "reply") {
					t.Fatalf("nil session lost raw data or failure: %+v", flows)
				}
			})
		}
	}
}
