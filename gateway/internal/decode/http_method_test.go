package decode

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

func TestHTTPMethodsStayNativeAcrossPacketBoundaries(t *testing.T) {
	d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
	d.Match[0].IpPrefix = []string{"10.0.0.2"}
	installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} })
	for _, method := range []string{"PROPFIND", "REPORT", "X-CUSTOM", "custom!method"} {
		for split := 0; split <= len(method); split++ {
			t.Run(fmt.Sprintf("%s/split-%d", method, split), func(t *testing.T) {
				req := []byte(method + " /dav HTTP/1.1\r\nHost: example.test\r\n\r\n")
				p := newMultiPcap(t)
				cli, srv := net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}
				if split > 0 {
					p.tcp(cli, srv, 40000, 80, 1000, req[:split])
				}
				p.tcp(cli, srv, 40000, 80, 1000+uint32(split), req[split:])
				p.tcp(srv, cli, 80, 40000, 9000, []byte("HTTP/1.1 204 No Content\r\n\r\n"))
				capture := p.out.Bytes()
				for _, engine := range []string{"live", "native-import"} {
					t.Run(engine, func(t *testing.T) {
						var flows []*Flow
						var messages []*Message
						if engine == "live" {
							err := LiveDecode(bytes.NewReader(capture), "", Sinks{
								OnFlow: func(f *Flow, added bool) {
									if added {
										flows = append(flows, f)
									}
								},
								OnMsg: func(m *Message) { messages = append(messages, m) },
							})
							if err != nil {
								t.Fatal(err)
							}
						} else {
							path := filepath.Join(t.TempDir(), "http.pcap")
							if err := os.WriteFile(path, capture, 0600); err != nil {
								t.Fatal(err)
							}
							ds, err := DecodeNative(context.Background(), path, "")
							if err != nil {
								t.Fatal(err)
							}
							flows, messages = ds.Flows, ds.Messages
						}
						if len(flows) != 1 || flows[0].Method != method || flows[0].Status != 204 || len(messages) != 0 {
							t.Fatalf("HTTP method %q split at %d: flows=%+v messages=%d", method, split, flows, len(messages))
						}
					})
				}
			})
		}
	}
}
