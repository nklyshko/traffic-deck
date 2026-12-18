package decode

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlsdecrypt"
)

// wsFrame builds one RFC 6455 frame with FIN=1. maskKey != nil masks the payload (client→server).
func wsFrame(opcode byte, payload []byte, maskKey []byte) []byte {
	return wsFrameFin(true, opcode, payload, maskKey)
}

func wsFrameFin(fin bool, opcode byte, payload []byte, maskKey []byte) []byte {
	var f []byte
	first := opcode & 0x0f
	if fin {
		first |= 0x80
	}
	f = append(f, first)
	masked := byte(0)
	if maskKey != nil {
		masked = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		f = append(f, masked|byte(n))
	case n < 1<<16:
		f = append(f, masked|126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		f = append(f, ext[:]...)
	default:
		f = append(f, masked|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		f = append(f, ext[:]...)
	}
	body := append([]byte(nil), payload...)
	if maskKey != nil {
		f = append(f, maskKey...)
		for i := range body {
			body[i] ^= maskKey[i&3]
		}
	}
	return append(f, body...)
}

func TestLiveWebSocketUpgradeAndFrames(t *testing.T) {
	var mu sync.Mutex
	var flow *Flow
	var msgs []*Message
	lt := &liveTCP{
		onFlow: func(f *Flow, _ bool) { mu.Lock(); flow = f; mu.Unlock() },
		onMsg:  func(m *Message) { mu.Lock(); msgs = append(msgs, m); mu.Unlock() },
	}
	s := &tcpStream{
		lt:         lt,
		serverHost: "203.0.113.5",
		serverPort: "443",
		clientAddr: "198.51.100.2:51000",
		conn:       tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
	}
	h := newHTTPStream(s)

	h.feed(true, []byte("GET /ws HTTP/1.1\r\nHost: e\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	// client text frame (masked), server text frame (unmasked).
	h.feed(true, wsFrame(0x1, []byte("ping-from-client"), []byte{0x01, 0x02, 0x03, 0x04}))
	h.feed(false, wsFrame(0x1, []byte("pong-from-server"), nil))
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
	if flow == nil || !flow.HasMessages || flow.Status != 101 {
		t.Fatalf("flow: %+v", flow)
	}
	if flow.Path != "/ws" {
		t.Errorf("path = %q, want /ws", flow.Path)
	}
	if len(msgs) != 2 {
		t.Fatalf("got %d ws messages, want 2", len(msgs))
	}
	// The two directions are read by concurrent goroutines, so order isn't fixed —
	// match by direction.
	var c, srv *Message
	for _, m := range msgs {
		if m.FromClient {
			c = m
		} else {
			srv = m
		}
	}
	if c == nil || c.Opcode != "text" || string(c.Payload) != "ping-from-client" {
		t.Errorf("client frame: %+v", c)
	}
	if srv == nil || srv.Opcode != "text" || string(srv.Payload) != "pong-from-server" {
		t.Errorf("server frame: %+v", srv)
	}
	if c != nil && c.FlowID != flow.ID || srv != nil && srv.FlowID != flow.ID {
		t.Errorf("ws message flow ids don't match the flow")
	}
}

// readWSFrames keeps whole payloads, read as they arrive: a frame's declared length is 64
// bits off the wire, and one that is garbage (a stream picked up mid-frame, a hostile
// peer) must cost only the bytes that are really there — never an allocation of what it
// claims, which used to be one make() away from taking the gateway down.
func TestWSFramesReadWholeAndDistrustTheLength(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 300<<10) // past the old 256 KiB live cap
	var in bytes.Buffer
	in.Write([]byte{0x82, 127}) // binary, unmasked, 64-bit length
	_ = binary.Write(&in, binary.BigEndian, uint64(len(big)))
	in.Write(big)
	// A header claiming 2^60 bytes followed by a handful: not a frame anyone can deliver.
	in.Write([]byte{0x82, 127})
	_ = binary.Write(&in, binary.BigEndian, uint64(1)<<60)
	in.WriteString("short")

	var got [][]byte
	readWSFrames(bufio.NewReader(&in), false, func(_ string, _ bool, p []byte) { got = append(got, p) })

	if len(got) != 1 {
		t.Fatalf("emitted %d frames, want only the whole one", len(got))
	}
	if !bytes.Equal(got[0], big) {
		t.Fatalf("payload = %d bytes, want all %d", len(got[0]), len(big))
	}
}

func TestWSFramesReassembleFragmentedMessagesAndInterleavedControl(t *testing.T) {
	var in bytes.Buffer
	mask := []byte{0x11, 0x22, 0x33, 0x44}
	// Fragmented binary message with an interleaved ping control frame.
	in.Write(wsFrameFin(false, 0x2, []byte("MA"), mask))
	in.Write(wsFrameFin(true, 0x9, []byte("hb"), mask))
	in.Write(wsFrameFin(false, 0x0, []byte("GI"), mask))
	in.Write(wsFrameFin(true, 0x0, []byte("C!"), mask))
	// Orphan continuation frame (e.g. mid-stream capture) is preserved.
	in.Write(wsFrameFin(true, 0x0, []byte("orphan"), mask))

	type item struct {
		op   string
		data string
	}
	var got []item
	readWSFrames(bufio.NewReader(&in), true, func(op string, _ bool, p []byte) {
		got = append(got, item{op, string(p)})
	})
	want := []item{
		{"ping", "hb"},
		{"binary", "MAGIC!"},
		{"continuation", "orphan"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("item %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestLiveWebSocketFragmentedPrefixMatchesAndDecodesContinuation(t *testing.T) {
	sess := &pipelineSession{}
	d := &trafficv1.DecoderDescriptor{
		Name:      "frag-ws",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match:     []*trafficv1.DecoderMatchRules{{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC!")}}}},
	}
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
		Descriptor: d,
		NewSession: func(decoders.ConnMeta) decoders.Session { return sess },
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { decoders.ReplaceRemote(nil) })

	var mu sync.Mutex
	var msgs []*Message
	lt := &liveTCP{
		onFlow: func(*Flow, bool) {},
		onMsg:  func(m *Message) { mu.Lock(); msgs = append(msgs, m); mu.Unlock() },
	}
	s := &tcpStream{
		lt:         lt,
		serverHost: "203.0.113.5",
		serverPort: "443",
		clientAddr: "198.51.100.2:51000",
		conn:       tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
	}
	h := newHTTPStream(s)

	h.feed(true, []byte("GET /ws HTTP/1.1\r\nHost: e\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	mask := []byte{0x01, 0x02, 0x03, 0x04}
	// First client message splits the 6-byte magic prefix across two fragments.
	h.feed(true, wsFrameFin(false, 0x2, []byte("MAG"), mask))
	h.feed(true, wsFrameFin(true, 0x0, []byte("IC!1"), mask))
	// Second message is also fragmented after decoder selection.
	h.feed(false, wsFrameFin(false, 0x2, []byte("part-a+"), nil))
	h.feed(false, wsFrameFin(true, 0x0, []byte("part-b"), nil))
	h.close()
	lt.wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(msgs) != 2 {
		t.Fatalf("got %d decoded messages, want 2: %+v", len(msgs), msgs)
	}
	gotPayloads := map[string]string{}
	for _, m := range msgs {
		if m.DecoderName != "frag-ws" || m.Opcode != "binary" {
			t.Fatalf("unexpected message metadata: %+v", m)
		}
		gotPayloads[string(m.Payload)] = string(m.Raw)
	}
	if gotPayloads["D:MAGIC!1"] != "MAGIC!1" || gotPayloads["D:part-a+part-b"] != "part-a+part-b" {
		t.Fatalf("decoded payloads = %+v", gotPayloads)
	}
}

func TestWSFramesPreserveInterruptedFragmentsWithoutDataOpcode(t *testing.T) {
	type item struct {
		op   string
		data string
	}
	run := func(frames ...[]byte) []item {
		var in bytes.Buffer
		for _, f := range frames {
			in.Write(f)
		}
		var got []item
		readWSFrames(bufio.NewReader(&in), true, func(op string, _ bool, p []byte) {
			got = append(got, item{op, string(p)})
		})
		return got
	}

	mask := []byte{0x11, 0x22, 0x33, 0x44}
	oldLimit := wsMaxMessageBytes
	wsMaxMessageBytes = 6
	t.Cleanup(func() { wsMaxMessageBytes = oldLimit })

	t.Run("eof_before_fin", func(t *testing.T) {
		got := run(wsFrameFin(false, 0x2, []byte("abc"), mask))
		want := []item{{"continuation", "abc"}}
		if len(got) != len(want) || got[0] != want[0] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("size_limit_on_initial_fragment_before_fin", func(t *testing.T) {
		got := run(
			wsFrameFin(false, 0x2, []byte("MAGIC!"), mask),
			wsFrameFin(true, 0x0, []byte("tail"), mask),
		)
		want := []item{{"continuation", "MAGIC!"}, {"continuation", "tail"}}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("size_limit_on_continuation_before_fin", func(t *testing.T) {
		got := run(
			wsFrameFin(false, 0x1, []byte("ab"), mask),
			wsFrameFin(false, 0x0, []byte("cdef"), mask),
			wsFrameFin(true, 0x0, []byte("gh"), mask),
		)
		want := []item{{"continuation", "abcdef"}, {"continuation", "gh"}}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("interrupted_by_new_data_frame", func(t *testing.T) {
		got := run(
			wsFrameFin(false, 0x2, []byte("cut"), mask),
			wsFrameFin(true, 0x2, []byte("ok"), mask),
		)
		want := []item{{"continuation", "cut"}, {"binary", "ok"}}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})
}

func TestLiveWebSocketIncompleteFragmentsNeverTriggerMatchingOrDecoding(t *testing.T) {
	oldLimit := wsMaxMessageBytes
	wsMaxMessageBytes = 6
	t.Cleanup(func() { wsMaxMessageBytes = oldLimit })

	runStream := func(t *testing.T, feed func(h *httpStream)) ([]*Message, int, int) {
		t.Helper()
		var matchCalls, openCalls int
		sess := &pipelineSession{}
		d := &trafficv1.DecoderDescriptor{
			Name:      "incomplete-ws",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			WsFrames:  []string{"binary", "text"},
			Match:     []*trafficv1.DecoderMatchRules{{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC!")}}, NeedsRpc: true}},
		}
		if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
			Descriptor: d,
			MatchRPC: func(decoders.ConnMeta) bool {
				matchCalls++
				return true
			},
			NewSession: func(decoders.ConnMeta) decoders.Session {
				openCalls++
				return sess
			},
		}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

		var mu sync.Mutex
		var msgs []*Message
		lt := &liveTCP{
			onFlow: func(*Flow, bool) {},
			onMsg:  func(m *Message) { mu.Lock(); msgs = append(msgs, m); mu.Unlock() },
		}
		s := &tcpStream{
			lt:         lt,
			serverHost: "203.0.113.5",
			serverPort: "443",
			clientAddr: "198.51.100.2:51000",
			conn:       tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
		}
		h := newHTTPStream(s)
		h.feed(true, []byte("GET /ws HTTP/1.1\r\nHost: e\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		feed(h)
		h.close()
		lt.wg.Wait()
		return msgs, matchCalls, openCalls
	}

	mask := []byte{0x01, 0x02, 0x03, 0x04}

	t.Run("eof_before_fin_does_not_match", func(t *testing.T) {
		msgs, matchCalls, openCalls := runStream(t, func(h *httpStream) {
			h.feed(true, wsFrameFin(false, 0x2, []byte("MAGIC!"), mask))
		})
		if matchCalls != 0 || openCalls != 0 {
			t.Fatalf("incomplete EOF fragment triggered decoder: match=%d open=%d", matchCalls, openCalls)
		}
		if len(msgs) != 1 || msgs[0].Opcode != "continuation" || msgs[0].DecoderName != "" || string(msgs[0].Payload) != "MAGIC!" {
			t.Fatalf("msgs = %+v, want 1 raw continuation %q", msgs, "MAGIC!")
		}
	})

	t.Run("size_limit_before_fin_does_not_match", func(t *testing.T) {
		msgs, matchCalls, openCalls := runStream(t, func(h *httpStream) {
			h.feed(true, wsFrameFin(false, 0x2, []byte("MAG"), mask))
			h.feed(true, wsFrameFin(false, 0x0, []byte("IC!"), mask))
			h.feed(true, wsFrameFin(true, 0x0, []byte("end"), mask))
		})
		if matchCalls != 0 || openCalls != 0 {
			t.Fatalf("oversized incomplete fragment triggered decoder: match=%d open=%d", matchCalls, openCalls)
		}
		if len(msgs) != 2 || msgs[0].Opcode != "continuation" || string(msgs[0].Payload) != "MAGIC!" ||
			msgs[1].Opcode != "continuation" || string(msgs[1].Payload) != "end" {
			t.Fatalf("msgs = %+v, want 2 raw continuations", msgs)
		}
	})

	t.Run("active_session_never_receives_incomplete_fragments", func(t *testing.T) {
		msgs, matchCalls, openCalls := runStream(t, func(h *httpStream) {
			// Complete first message selects the decoder and opens a session.
			h.feed(true, wsFrameFin(true, 0x2, []byte("MAGIC!"), mask))
			// Next client message hits size limit before FIN.
			h.feed(true, wsFrameFin(false, 0x2, []byte("part"), mask))
			h.feed(true, wsFrameFin(false, 0x0, []byte("1234"), mask))
			h.feed(true, wsFrameFin(true, 0x0, []byte("tail"), mask))
			// Trailing fragment interrupted by EOF.
			h.feed(true, wsFrameFin(false, 0x2, []byte("eof"), mask))
		})
		if matchCalls != 1 || openCalls != 1 {
			t.Fatalf("match=%d open=%d, want 1 each for the single complete message", matchCalls, openCalls)
		}
		if len(msgs) != 4 {
			t.Fatalf("got %d msgs, want 4: %+v", len(msgs), msgs)
		}
		if msgs[0].DecoderName != "incomplete-ws" || msgs[0].Opcode != "binary" || string(msgs[0].Payload) != "D:MAGIC!" {
			t.Fatalf("msg[0] = %+v, want decoded binary", msgs[0])
		}
		for i, want := range []string{"part1234", "tail", "eof"} {
			m := msgs[i+1]
			if m.DecoderName != "" || m.Opcode != "continuation" || string(m.Payload) != want {
				t.Fatalf("msg[%d] = %+v, want raw continuation %q", i+1, m, want)
			}
		}
	})
}
