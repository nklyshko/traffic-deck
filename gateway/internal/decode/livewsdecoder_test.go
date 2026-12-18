package decode

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlsdecrypt"
)

type fakeWSSession struct {
	emitRaw bool
}

func (s fakeWSSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	msg := decoders.Message{
		FromClient: turn.FromClient,
		Payload:    append([]byte("D:"), turn.Data...),
		Fields:     map[string]string{"fake.op": "custom"},
	}
	if s.emitRaw {
		msg.Raw = append([]byte("R:"), turn.Data...)
	}
	return []decoders.Message{msg}, nil
}
func (fakeWSSession) Close() error { return nil }

func TestLiveWebSocketCustomDecoder(t *testing.T) {
	installPipelineDecoder(t, &trafficv1.DecoderDescriptor{Name: "fakews-test",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"wsdec.test"}}}},
		func(decoders.ConnMeta) decoders.Session { return fakeWSSession{emitRaw: true} })

	var mu sync.Mutex
	var msgs []*Message
	lt := &liveTCP{
		onFlow: func(f *Flow, _ bool) {},
		onMsg:  func(m *Message) { mu.Lock(); msgs = append(msgs, m); mu.Unlock() },
	}
	s := &tcpStream{
		lt: lt, serverHost: "203.0.113.5", serverPort: "443", clientAddr: "198.51.100.2:51000",
		conn: tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
	}
	h := newHTTPStream(s)

	h.feed(true, []byte("GET /c HTTP/1.1\r\nHost: wsdec.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	h.feed(true, wsFrame(0x2, []byte("hello"), []byte{1, 2, 3, 4})) // client binary → decoded
	h.feed(false, wsFrame(0x1, []byte("world"), nil))               // server text → raw
	h.close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(msgs)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	// Two messages: the decoded binary frame (carrying its original bytes in Raw, queryable
	// via MCP) and the text frame.
	if len(msgs) != 2 {
		t.Fatalf("got %d ws messages, want 2: %+v", len(msgs), msgs)
	}
	var decoded, text *Message
	for _, m := range msgs {
		if m.FromClient {
			decoded = m
		} else {
			text = m
		}
	}
	// Reframed, but still labelled by the WebSocket frame it arrived in: the decoder's own
	// label is a field, so `~op ping` can only ever mean the control frame.
	if decoded == nil || decoded.Opcode != "binary" || decoded.DecoderName != "fakews-test" || string(decoded.Payload) != "D:hello" {
		t.Errorf("binary frame not reframed by the decoder: %+v", decoded)
	}
	if decoded != nil && decoded.Metadata["fake.op"] != "custom" {
		t.Errorf("decoder fields missing from the reframed message: %+v", decoded)
	}
	if decoded == nil || string(decoded.Raw) != "R:hello" {
		t.Errorf("decoded message should carry decoder-provided Raw: %+v", decoded)
	}
	if text == nil || text.Opcode != "text" || string(text.Payload) != "world" {
		t.Errorf("text frame should pass through raw: %+v", text)
	}
	if text != nil && len(text.Raw) != 0 {
		t.Errorf("non-decoded frame should have no Raw: %+v", text)
	}
}

func TestLiveWebSocketServerFirstPrefixDecoder(t *testing.T) {
	installPipelineDecoder(t, maxWSDescriptor(), func(decoders.ConnMeta) decoders.Session { return fakeWSSession{} })
	initPayload := []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06, 'i', 'n', 'i', 't'}

	// Exercise both guaranteed server-first delivery (server frames written before client
	// INIT is fed) and back-to-back replay delivery (where both directions race across
	// goroutines, as in capture replay).
	for _, mode := range []string{"server-first", "replay-race"} {
		t.Run(mode, func(t *testing.T) {
			iters := 1
			if mode == "replay-race" {
				iters = 20
			}
			for iter := 0; iter < iters; iter++ {
				var mu sync.Mutex
				var msgs []*Message
				var lastFlow *Flow
				lt := &liveTCP{
					onFlow: func(f *Flow, _ bool) {
						mu.Lock()
						cp := *f
						lastFlow = &cp
						mu.Unlock()
					},
					onMsg: func(m *Message) {
						mu.Lock()
						msgs = append(msgs, m)
						mu.Unlock()
					},
				}
				s := &tcpStream{
					lt: lt, serverHost: "203.0.113.5", serverPort: "443", clientAddr: "198.51.100.2:51000",
					conn: tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
				}
				h := newHTTPStream(s)

				h.feed(true, []byte("GET /websocket HTTP/1.1\r\nHost: api.oneme.ru\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
				h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))

				if mode == "server-first" {
					h.feed(false, wsFrame(0x2, []byte("srv-0"), nil))
					h.feed(false, wsFrame(0x1, []byte("srv-text"), nil))
					// Give the server reader goroutine time to consume both frames before client INIT arrives.
					time.Sleep(15 * time.Millisecond)
					h.feed(true, wsFrame(0x2, initPayload, []byte{1, 2, 3, 4}))
					h.feed(false, wsFrame(0x2, []byte("srv-1"), nil))
				} else {
					// Feed client INIT plus many server frames immediately (mimicking pcap replay).
					h.feed(true, wsFrame(0x2, initPayload, []byte{1, 2, 3, 4}))
					for i := 0; i < 8; i++ {
						h.feed(false, wsFrame(0x2, []byte(fmt.Sprintf("srv-%d", i)), nil))
					}
				}
				h.close()
				lt.wg.Wait()

				mu.Lock()
				wantBinary := 3
				wantText := 1
				if mode == "replay-race" {
					wantBinary = 9
					wantText = 0
				}
				gotBinary, gotText := 0, 0
				sawInit := false
				for _, m := range msgs {
					switch m.Opcode {
					case "binary":
						if m.DecoderName != "max" {
							t.Fatalf("iter %d: binary message not decoded by max: %+v", iter, m)
						}
						if len(m.Raw) != 0 {
							t.Fatalf("iter %d: unexpected Raw when decoder omitted it: %+v", iter, m)
						}
						if bytes.Equal(m.Payload, append([]byte("D:"), initPayload...)) && m.FromClient {
							sawInit = true
						}
						gotBinary++
					case "text":
						if m.DecoderName != "" || len(m.Raw) != 0 {
							t.Fatalf("iter %d: text frame should stay raw: %+v", iter, m)
						}
						gotText++
					}
				}
				if gotBinary != wantBinary || gotText != wantText || !sawInit {
					t.Fatalf("iter %d: got binary=%d text=%d sawInit=%v, want %d/%d/true", iter, gotBinary, gotText, sawInit, wantBinary, wantText)
				}
				if lastFlow == nil || !bytes.Equal(lastFlow.RequestBody, initPayload) || len(lastFlow.ResponseBody) == 0 {
					t.Fatalf("iter %d: raw bodies missing on flow: %+v", iter, lastFlow)
				}
				mu.Unlock()
			}
		})
	}
}

func TestLiveWebSocketServerOnlyPrefixDecoderFlushesOnClose(t *testing.T) {
	installPipelineDecoder(t, maxWSDescriptor(), func(decoders.ConnMeta) decoders.Session { return fakeWSSession{} })
	var mu sync.Mutex
	var msgs []*Message
	lt := &liveTCP{
		onFlow: func(*Flow, bool) {},
		onMsg:  func(m *Message) { mu.Lock(); msgs = append(msgs, m); mu.Unlock() },
	}
	s := &tcpStream{
		lt: lt, serverHost: "203.0.113.5", serverPort: "443", clientAddr: "198.51.100.2:51000",
		conn: tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
	}
	h := newHTTPStream(s)
	h.feed(true, []byte("GET /websocket HTTP/1.1\r\nHost: api.oneme.ru\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	h.feed(false, wsFrame(0x2, []byte("srv-only-1"), nil))
	h.feed(false, wsFrame(0x2, []byte("srv-only-2"), nil))
	h.close()
	lt.wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(msgs) != 2 || msgs[0].DecoderName != "" || string(msgs[0].Payload) != "srv-only-1" || msgs[1].DecoderName != "" || string(msgs[1].Payload) != "srv-only-2" {
		t.Fatalf("server-only buffered frames lost on close: %+v", msgs)
	}
}
