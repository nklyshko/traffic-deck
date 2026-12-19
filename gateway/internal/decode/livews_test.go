package decode

import (
	"bufio"
	"bytes"
	"compress/flate"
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
	return wsFrameRSV1(fin, false, opcode, payload, maskKey)
}

func wsFrameRSV1(fin, rsv1 bool, opcode byte, payload []byte, maskKey []byte) []byte {
	var f []byte
	first := opcode & 0x0f
	if fin {
		first |= 0x80
	}
	if rsv1 {
		first |= 0x40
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
	h.feed(true, wsFrameFin(false, 0x2, []byte("MAG"), mask))
	h.feed(true, wsFrameFin(true, 0x0, []byte("IC!1"), mask))
	h.feed(false, wsFrameFin(false, 0x2, []byte("part-a+"), nil))
	h.feed(false, wsFrameFin(true, 0x0, []byte("part-b"), nil))
	h.close()
	lt.wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(msgs) != 2 {
		t.Fatalf("got %d decoded messages, want 2: %+v", len(msgs), msgs)
	}
	gotPayloads := map[string]bool{}
	for _, m := range msgs {
		if m.DecoderName != "frag-ws" || m.Opcode != "binary" {
			t.Fatalf("unexpected message metadata: %+v", m)
		}
		if len(m.Raw) != 0 {
			t.Fatalf("unexpected Raw when decoder omitted it: %+v", m)
		}
		gotPayloads[string(m.Payload)] = true
	}
	if !gotPayloads["D:MAGIC!1"] || !gotPayloads["D:part-a+part-b"] {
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
			h.feed(true, wsFrameFin(true, 0x2, []byte("MAGIC!"), mask))
			h.feed(true, wsFrameFin(false, 0x2, []byte("part"), mask))
			h.feed(true, wsFrameFin(false, 0x0, []byte("1234"), mask))
			h.feed(true, wsFrameFin(true, 0x0, []byte("tail"), mask))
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

func wsDeflate(t *testing.T, w *flate.Writer, buf *bytes.Buffer, plain []byte) []byte {
	t.Helper()
	buf.Reset()
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte{0x00, 0x00, 0xff, 0xff})
	return append([]byte(nil), out...)
}

func TestLiveWebSocketPerMessageDeflate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		extHeader string
		takeover  bool
	}{
		{name: "context_takeover", extHeader: "permessage-deflate", takeover: true},
		{name: "no_context_takeover", extHeader: "permessage-deflate; client_no_context_takeover; server_no_context_takeover", takeover: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			h.feed(true, []byte("GET /ws HTTP/1.1\r\nHost: e\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"))
			h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Extensions: "+tc.extHeader+"\r\n\r\n"))

			var cbuf bytes.Buffer
			cw, err := flate.NewWriter(&cbuf, flate.DefaultCompression)
			if err != nil {
				t.Fatal(err)
			}
			compress := func(plain []byte) []byte {
				if !tc.takeover {
					cbuf.Reset()
					cw.Reset(&cbuf)
				}
				return wsDeflate(t, cw, &cbuf, plain)
			}

			mask := []byte{0x11, 0x22, 0x33, 0x44}
			p1 := []byte(`{"type":"hello","shared":"the quick brown fox jumps over the lazy dog repeatedly"}`)
			p2 := []byte(`{"type":"frag","shared":"the quick brown fox jumps over the lazy dog repeatedly","part":2}`)
			p3 := []byte(`{"type":"plain","uncompressed":true}`)
			p4 := []byte(`{"type":"second","shared":"the quick brown fox jumps over the lazy dog repeatedly","part":4}`)

			c1 := compress(p1)
			c2 := compress(p2)
			split := len(c2) / 2
			c4 := compress(p4)

			// 1. Single-frame compressed text
			h.feed(true, wsFrameRSV1(true, true, 0x1, c1, mask))
			// 2. Fragmented compressed text (RSV1=1 on first frame, RSV1=0 on continuation) with interleaved ping
			h.feed(true, wsFrameRSV1(false, true, 0x1, c2[:split], mask))
			h.feed(true, wsFrameRSV1(true, false, 0x9, []byte("keepalive"), mask))
			h.feed(true, wsFrameRSV1(true, false, 0x0, c2[split:], mask))
			// 3. Uncompressed text on the same connection
			h.feed(true, wsFrameRSV1(true, false, 0x1, p3, mask))
			// 4. Subsequent compressed text reusing context takeover dictionary
			h.feed(true, wsFrameRSV1(true, true, 0x1, c4, mask))

			h.close()
			lt.wg.Wait()

			mu.Lock()
			defer mu.Unlock()
			want := []struct {
				op   string
				body string
			}{
				{"text", string(p1)},
				{"ping", "keepalive"},
				{"text", string(p2)},
				{"text", string(p3)},
				{"text", string(p4)},
			}
			if len(msgs) != len(want) {
				t.Fatalf("got %d msgs, want %d: %+v", len(msgs), len(want), msgs)
			}
			for i, w := range want {
				if msgs[i].Opcode != w.op || string(msgs[i].Payload) != w.body {
					t.Fatalf("msg[%d] = (%s, %q), want (%s, %q)", i, msgs[i].Opcode, msgs[i].Payload, w.op, w.body)
				}
			}
		})
	}
}

func TestLiveWebSocketInflateFailureBypassesDecoders(t *testing.T) {
	oldLimit := wsMaxMessageBytes
	wsMaxMessageBytes = 64
	t.Cleanup(func() { wsMaxMessageBytes = oldLimit })

	runStream := func(t *testing.T, extHeader string, feed func(h *httpStream)) ([]*Message, int, int, int) {
		t.Helper()
		var matchCalls, openCalls, feedCalls int
		d := &trafficv1.DecoderDescriptor{
			Name:      "deflate-ws",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			WsFrames:  []string{"text", "binary"},
			Match:     []*trafficv1.DecoderMatchRules{{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC:")}}, NeedsRpc: true}},
		}
		if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
			Descriptor: d,
			MatchRPC: func(decoders.ConnMeta) bool {
				matchCalls++
				return true
			},
			NewSession: func(decoders.ConnMeta) decoders.Session {
				openCalls++
				return &countingWSSession{onFeed: func() { feedCalls++ }}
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
			lt: lt, serverHost: "203.0.113.5", serverPort: "443", clientAddr: "198.51.100.2:51000",
			conn: tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
		}
		h := newHTTPStream(s)
		h.feed(true, []byte("GET /ws HTTP/1.1\r\nHost: e\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"))
		h.feed(false, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Extensions: "+extHeader+"\r\n\r\n"))
		feed(h)
		h.close()
		lt.wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		return msgs, matchCalls, openCalls, feedCalls
	}

	compressOnce := func(t *testing.T, plain []byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		return wsDeflate(t, w, &buf, plain)
	}

	mask := []byte{0x11, 0x22, 0x33, 0x44}
	oversizedPlain := bytes.Repeat([]byte("A"), 65)
	oversizedComp := compressOnce(t, oversizedPlain)

	for _, fragmented := range []bool{false, true} {
		name := "single_frame_over_limit"
		if fragmented {
			name = "fragmented_over_limit"
		}
		t.Run(name, func(t *testing.T) {
			msgs, matchCalls, openCalls, feedCalls := runStream(t, "permessage-deflate", func(h *httpStream) {
				if fragmented {
					split := len(oversizedComp) / 2
					h.feed(true, wsFrameRSV1(false, true, 0x1, oversizedComp[:split], mask))
					h.feed(true, wsFrameRSV1(true, false, 0x0, oversizedComp[split:], mask))
				} else {
					h.feed(true, wsFrameRSV1(true, true, 0x1, oversizedComp, mask))
				}
			})
			if matchCalls != 0 || openCalls != 0 || feedCalls != 0 {
				t.Fatalf("failed inflation triggered decoder: match=%d open=%d feed=%d", matchCalls, openCalls, feedCalls)
			}
			if len(msgs) != 1 || msgs[0].Opcode != "compressed" || msgs[0].DecoderName != "" || !bytes.Equal(msgs[0].Payload, oversizedComp) {
				t.Fatalf("msgs = %+v, want 1 raw compressed message with %x", msgs, oversizedComp)
			}
		})
	}

	t.Run("corrupt_payload_preserves_active_decoder", func(t *testing.T) {
		corrupt := []byte{0xff, 0xfe, 0xfd, 0xfc}
		msgs, matchCalls, openCalls, feedCalls := runStream(t, "permessage-deflate", func(h *httpStream) {
			h.feed(true, wsFrameRSV1(true, false, 0x1, []byte("MAGIC:one"), mask))
			h.feed(true, wsFrameRSV1(true, true, 0x1, corrupt, mask))
			h.feed(true, wsFrameRSV1(true, false, 0x1, []byte("MAGIC:two"), mask))
		})
		if matchCalls != 1 || openCalls != 1 || feedCalls != 2 {
			t.Fatalf("match=%d open=%d feed=%d, want 1/1/2", matchCalls, openCalls, feedCalls)
		}
		if len(msgs) != 3 {
			t.Fatalf("got %d msgs, want 3: %+v", len(msgs), msgs)
		}
		if msgs[0].DecoderName != "deflate-ws" || msgs[0].Opcode != "text" || string(msgs[0].Payload) != "D:MAGIC:one" {
			t.Fatalf("msg[0] = %+v", msgs[0])
		}
		if msgs[1].DecoderName != "" || msgs[1].Opcode != "compressed" || !bytes.Equal(msgs[1].Payload, corrupt) {
			t.Fatalf("msg[1] = %+v, want raw compressed %x", msgs[1], corrupt)
		}
		if msgs[2].DecoderName != "deflate-ws" || msgs[2].Opcode != "text" || string(msgs[2].Payload) != "D:MAGIC:two" {
			t.Fatalf("msg[2] = %+v", msgs[2])
		}
	})

	t.Run("context_takeover_invalidates_history_and_isolates_directions", func(t *testing.T) {
		var cbuf, sbuf bytes.Buffer
		cw, err := flate.NewWriter(&cbuf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		sw, err := flate.NewWriter(&sbuf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}

		// Message 1 establishes dictionary; message 2 exceeds 64B cap and introduces unique
		// history; message 3 references message 2's history and would silently decode to
		// garbage if inflated against the stale dictionary from message 1.
		p1 := []byte("MAGIC:alpha-beta-gamma-delta")
		p2 := []byte("MAGIC:UNIQUE_HISTORY_TOKEN_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_END")
		p3 := []byte("MAGIC:UNIQUE_HISTORY_TOKEN_0123456789")
		p4 := []byte("MAGIC:plain-after-fail")
		srvPlain := []byte("SERVER:ok")

		c1 := wsDeflate(t, cw, &cbuf, p1)
		c2 := wsDeflate(t, cw, &cbuf, p2)
		c3 := wsDeflate(t, cw, &cbuf, p3)
		srvComp := wsDeflate(t, sw, &sbuf, srvPlain)

		msgs, matchCalls, openCalls, feedCalls := runStream(t, "permessage-deflate", func(h *httpStream) {
			h.feed(true, wsFrameRSV1(true, true, 0x1, c1, mask))
			h.feed(true, wsFrameRSV1(true, true, 0x1, c2, mask))
			h.feed(true, wsFrameRSV1(true, true, 0x1, c3, mask))
			h.feed(true, wsFrameRSV1(true, false, 0x1, p4, mask))
			h.feed(false, wsFrameRSV1(true, true, 0x1, srvComp, nil))
		})

		if matchCalls != 1 || openCalls != 1 || feedCalls != 3 {
			t.Fatalf("match=%d open=%d feed=%d, want 1/1/3", matchCalls, openCalls, feedCalls)
		}
		var clientMsgs, serverMsgs []*Message
		for _, m := range msgs {
			if m.FromClient {
				clientMsgs = append(clientMsgs, m)
			} else {
				serverMsgs = append(serverMsgs, m)
			}
		}
		if len(clientMsgs) != 4 {
			t.Fatalf("got %d client msgs, want 4: %+v", len(clientMsgs), clientMsgs)
		}
		if clientMsgs[0].Opcode != "text" || clientMsgs[0].DecoderName != "deflate-ws" || string(clientMsgs[0].Payload) != "D:"+string(p1) {
			t.Fatalf("client[0] = %+v", clientMsgs[0])
		}
		if clientMsgs[1].Opcode != "compressed" || clientMsgs[1].DecoderName != "" || !bytes.Equal(clientMsgs[1].Payload, c2) {
			t.Fatalf("client[1] = %+v, want raw compressed c2", clientMsgs[1])
		}
		if clientMsgs[2].Opcode != "compressed" || clientMsgs[2].DecoderName != "" || !bytes.Equal(clientMsgs[2].Payload, c3) {
			t.Fatalf("client[2] = %+v, want raw compressed c3 (context invalidated)", clientMsgs[2])
		}
		if clientMsgs[3].Opcode != "text" || clientMsgs[3].DecoderName != "deflate-ws" || string(clientMsgs[3].Payload) != "D:"+string(p4) {
			t.Fatalf("client[3] = %+v", clientMsgs[3])
		}
		if len(serverMsgs) != 1 || serverMsgs[0].Opcode != "text" || serverMsgs[0].DecoderName != "deflate-ws" || string(serverMsgs[0].Payload) != "D:"+string(srvPlain) {
			t.Fatalf("serverMsgs = %+v, want decoded %q", serverMsgs, srvPlain)
		}
	})

	t.Run("context_takeover_invalidates_after_interrupted_compressed_fragment", func(t *testing.T) {
		var cbuf bytes.Buffer
		cw, err := flate.NewWriter(&cbuf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		p1 := []byte("MAGIC:first-message")
		p2 := []byte("MAGIC:truncated-fragment-history")
		p3 := []byte("MAGIC:after-truncated")
		c1 := wsDeflate(t, cw, &cbuf, p1)
		c2 := wsDeflate(t, cw, &cbuf, p2)
		c3 := wsDeflate(t, cw, &cbuf, p3)

		msgs, _, _, feedCalls := runStream(t, "permessage-deflate", func(h *httpStream) {
			h.feed(true, wsFrameRSV1(true, true, 0x1, c1, mask))
			// Interrupted compressed fragment (FIN=0 followed by a new data frame).
			h.feed(true, wsFrameRSV1(false, true, 0x1, c2[:len(c2)/2], mask))
			h.feed(true, wsFrameRSV1(true, true, 0x1, c3, mask))
		})
		if feedCalls != 1 {
			t.Fatalf("feedCalls = %d, want 1", feedCalls)
		}
		if len(msgs) != 3 {
			t.Fatalf("got %d msgs, want 3: %+v", len(msgs), msgs)
		}
		if msgs[0].Opcode != "text" || msgs[0].DecoderName != "deflate-ws" {
			t.Fatalf("msg[0] = %+v", msgs[0])
		}
		if msgs[1].Opcode != "continuation" || msgs[1].DecoderName != "" {
			t.Fatalf("msg[1] = %+v, want continuation", msgs[1])
		}
		if msgs[2].Opcode != "compressed" || msgs[2].DecoderName != "" || !bytes.Equal(msgs[2].Payload, c3) {
			t.Fatalf("msg[2] = %+v, want raw compressed c3", msgs[2])
		}
	})

	t.Run("no_context_takeover_recovers_after_failure", func(t *testing.T) {
		p1 := []byte("MAGIC:before")
		p3 := []byte("MAGIC:recovered")
		c1 := compressOnce(t, p1)
		c3 := compressOnce(t, p3)

		msgs, matchCalls, openCalls, feedCalls := runStream(
			t,
			"permessage-deflate; client_no_context_takeover; server_no_context_takeover",
			func(h *httpStream) {
				h.feed(true, wsFrameRSV1(true, true, 0x1, c1, mask))
				h.feed(true, wsFrameRSV1(true, true, 0x1, oversizedComp, mask))
				h.feed(true, wsFrameRSV1(true, true, 0x1, c3, mask))
			},
		)
		if matchCalls != 1 || openCalls != 1 || feedCalls != 2 {
			t.Fatalf("match=%d open=%d feed=%d, want 1/1/2", matchCalls, openCalls, feedCalls)
		}
		if len(msgs) != 3 {
			t.Fatalf("got %d msgs, want 3: %+v", len(msgs), msgs)
		}
		if msgs[0].Opcode != "text" || msgs[0].DecoderName != "deflate-ws" || string(msgs[0].Payload) != "D:"+string(p1) {
			t.Fatalf("msg[0] = %+v", msgs[0])
		}
		if msgs[1].Opcode != "compressed" || msgs[1].DecoderName != "" || !bytes.Equal(msgs[1].Payload, oversizedComp) {
			t.Fatalf("msg[1] = %+v", msgs[1])
		}
		if msgs[2].Opcode != "text" || msgs[2].DecoderName != "deflate-ws" || string(msgs[2].Payload) != "D:"+string(p3) {
			t.Fatalf("msg[2] = %+v", msgs[2])
		}
	})
}

type countingWSSession struct {
	onFeed func()
}

func (s *countingWSSession) Feed(t decoders.Turn, _ string) ([]decoders.Message, error) {
	if s.onFeed != nil {
		s.onFeed()
	}
	return []decoders.Message{{FromClient: t.FromClient, TSUnixMicros: t.TSUnixMicros, Payload: append([]byte("D:"), t.Data...)}}, nil
}

func (s *countingWSSession) Close() error { return nil }
