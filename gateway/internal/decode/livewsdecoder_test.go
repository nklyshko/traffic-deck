package decode

import (
	"sync"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlsdecrypt"
)

type fakeWSSession struct{}

func (fakeWSSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	return []decoders.Message{{FromClient: turn.FromClient, Payload: append([]byte("D:"), turn.Data...),
		Fields: map[string]string{"fake.op": "custom"}}}, nil
}
func (fakeWSSession) Close() error { return nil }

func TestLiveWebSocketCustomDecoder(t *testing.T) {
	installPipelineDecoder(t, &trafficv1.DecoderDescriptor{Name: "fakews-test",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"wsdec.test"}}}},
		func(decoders.ConnMeta) decoders.Session { return fakeWSSession{} })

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
	if decoded == nil || string(decoded.Raw) != "hello" {
		t.Errorf("decoded message should carry the original bytes in Raw: %+v", decoded)
	}
	if text == nil || text.Opcode != "text" || string(text.Payload) != "world" {
		t.Errorf("text frame should pass through raw: %+v", text)
	}
	if text != nil && len(text.Raw) != 0 {
		t.Errorf("non-decoded frame should have no Raw: %+v", text)
	}
}
