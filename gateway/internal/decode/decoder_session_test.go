package decode

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	"github.com/nklyshko/traffic-deck/gateway/decoders/remote"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlsdecrypt"
)

type pipelineSession struct {
	turns    []decoders.Turn
	frames   []string
	closes   int
	failAt   int
	closeErr error
}

func (s *pipelineSession) Feed(turn decoders.Turn, frame string) ([]decoders.Message, error) {
	turn.Data = append([]byte(nil), turn.Data...)
	s.turns = append(s.turns, turn)
	s.frames = append(s.frames, frame)
	msgs := []decoders.Message{{FromClient: turn.FromClient, TSUnixMicros: turn.TSUnixMicros, Payload: append([]byte("D:"), turn.Data...), Fields: map[string]string{"test.field": "kept"}}}
	if len(s.turns) == s.failAt {
		return msgs, errors.New("failed first line\nprivate stack")
	}
	return msgs, nil
}
func (s *pipelineSession) Close() error { s.closes++; return s.closeErr }

func installPipelineDecoder(t *testing.T, d *trafficv1.DecoderDescriptor, factory func(decoders.ConnMeta) decoders.Session) {
	t.Helper()
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{Descriptor: d, NewSession: factory}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := decoders.ReplaceRemote(nil); err != nil {
			t.Error(err)
		}
	})
}
func pipelineDescriptor(transport trafficv1.DecoderTransport, peek uint32) *trafficv1.DecoderDescriptor {
	// NUL distinguishes this fixture from an unfinished HTTP method token.
	return &trafficv1.DecoderDescriptor{Name: "pipeline-test", Transport: transport,
		Match: []*trafficv1.DecoderMatchRules{{PeekBytes: peek, Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC\x00")}}, Host: []string{"pipeline.test"}}}}
}
func pipelineStream(msgs *[]*Message, failures *[]*UndecodedConn) *tcpStream {
	lt := &liveTCP{onFlow: func(*Flow, bool) {}, onMsg: func(m *Message) { *msgs = append(*msgs, m) }, onUndecoded: func(u *UndecodedConn) { *failures = append(*failures, u) }}
	return &tcpStream{lt: lt, connID: "17", serverHost: "192.0.2.44", serverPort: "443", clientAddr: "192.0.2.1:1234",
		conn: tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil), httpFlows: new(atomic.Int32), transport: transportClassifier{kind: transportClear}}
}

func TestDecoderConnMetaPreservesNamesAndEndpoints(t *testing.T) {
	m := packetTCPConnMeta(tcpEndpoint{sni: "tls.test", serverHost: "2001:db8::44", serverPort: "8443", clientAddr: "[2001:db8::1]:1234"})
	if m.Transport != decoders.TCP || m.ServerIP != "2001:db8::44" || m.ServerPort != 8443 || m.ClientAddr != "[2001:db8::1]:1234" || !reflect.DeepEqual(m.Names, []decoders.Name{{Value: "tls.test", Source: decoders.NameSourceSNI}}) {
		t.Fatalf("TCP metadata %+v", m)
	}
	m = packetWSConnMeta(&Flow{Authority: "upgrade.test:8443", Path: "/socket", SrcAddr: "client:1234", DstAddr: "[2001:db8::44]:8443"}, "tls.test")
	if m.Transport != decoders.WS || m.ServerIP != "2001:db8::44" || m.ServerPort != 8443 || m.Path != "/socket" || !reflect.DeepEqual(m.Names, []decoders.Name{{Value: "tls.test", Source: decoders.NameSourceSNI}, {Value: "upgrade.test:8443", Source: decoders.NameSourceAuthority}}) {
		t.Fatalf("WS metadata %+v", m)
	}
	m = packetTCPConnMeta(tcpEndpoint{serverHost: "tunnel.test", serverPort: "443", clientAddr: "client:1234"})
	if m.ServerIP != "" || m.SNI() != "" || !reflect.DeepEqual(m.Names, []decoders.Name{{Value: "tunnel.test", Source: decoders.NameSourceHost}}) {
		t.Fatalf("hostname became IP/SNI %+v", m)
	}
}

func TestLiveDecoderNilSessionIsFailure(t *testing.T) {
	installPipelineDecoder(t, pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0), func(decoders.ConnMeta) decoders.Session { return nil })
	var msgs []*Message
	var failures []*UndecodedConn
	s := pipelineStream(&msgs, &failures)
	s.onApp(true, []byte("MAGIC\x00payload"))
	s.ReassemblyComplete(nil)
	if len(msgs) != 0 || len(failures) != 1 || failures[0].Reason != UndecodedDecoderFailed || string(s.flow.RequestBody) != "MAGIC\x00payload" {
		t.Fatalf("nil session lost failure/raw data: %+v %+v", s.flow, failures)
	}
}

func TestWSDecoderNilSessionIsFailure(t *testing.T) {
	opens := 0
	installPipelineDecoder(t, pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, 0), func(decoders.ConnMeta) decoders.Session { opens++; return nil })
	s := &WSDecoderState{Meta: decoders.ConnMeta{Transport: decoders.WS}}
	res := s.Feed(decoders.Turn{FromClient: true, Data: []byte("MAGIC\x00")}, "binary", WSFrameTag{})
	if len(res) != 1 || !res[0].Handled || res[0].Err == nil {
		t.Fatalf("nil session res=%+v", res)
	}
	s.Feed(decoders.Turn{Data: []byte("after")}, "binary", WSFrameTag{})
	_, err1 := s.Close()
	_, err2 := s.Close()
	if err1 == nil || err2 == nil || opens != 1 {
		t.Fatalf("nil session retried/lost failure: %+v opens=%d", s, opens)
	}
}

func TestLiveDecoderPrefixPeekWaitReplayAndTime(t *testing.T) {
	sess := &pipelineSession{}
	var meta decoders.ConnMeta
	installPipelineDecoder(t, pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0), func(m decoders.ConnMeta) decoders.Session { meta = m; return sess })
	var msgs []*Message
	var failures []*UndecodedConn
	s := pipelineStream(&msgs, &failures)
	s.curTS = time.Unix(100, 0)
	s.onApp(true, []byte("MA"))
	if s.decided || len(sess.turns) != 0 {
		t.Fatal("short prefix dispatched")
	}
	s.curTS = time.Unix(101, 0)
	s.onApp(true, []byte("GIC\x00payload"))
	s.curTS = time.Unix(102, 0)
	s.onApp(false, []byte("reply"))
	s.ReassemblyComplete(nil)
	if len(meta.Names) != 0 || string(meta.FirstClientBytes) != "MAGIC\x00payload" {
		t.Fatalf("metadata %+v", meta)
	}
	if len(sess.turns) != 3 || string(sess.turns[0].Data) != "MA" || string(sess.turns[1].Data) != "GIC\x00payload" || sess.turns[2].FromClient {
		t.Fatalf("replay %+v", sess.turns)
	}
	if len(msgs) != 3 || msgs[0].TSUnixMicros != 100_000_000 || msgs[1].TSUnixMicros != 101_000_000 {
		t.Fatalf("timestamps %+v", msgs)
	}
	if string(s.flow.RequestBody) != "MAGIC\x00payload" || string(s.flow.ResponseBody) != "reply" || sess.closes != 1 || len(failures) != 0 {
		t.Fatalf("raw/close/failure %+v %d %+v", s.flow, sess.closes, failures)
	}
}

func TestLiveDecoderPeekServerFirstAndBound(t *testing.T) {
	for _, serverFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "server first", false: "bounded"}[serverFirst], func(t *testing.T) {
			sess := &pipelineSession{}
			d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, decoders.MaxPeek)
			d.Match[0].IpPrefix = []string{"192.0.2.44"}
			var meta decoders.ConnMeta
			installPipelineDecoder(t, d, func(m decoders.ConnMeta) decoders.Session { meta = m; return sess })
			var msgs []*Message
			var failures []*UndecodedConn
			s := pipelineStream(&msgs, &failures)
			s.curTS = time.Unix(1, 0)
			if serverFirst {
				s.onApp(false, []byte("greeting"))
				if !s.decided {
					t.Fatal("server-first held")
				}
				s.onApp(true, []byte("client"))
			} else {
				payload := bytes.Repeat([]byte{0x80}, decoders.MaxPeek*2+7)
				s.onApp(true, payload)
				if len(meta.FirstClientBytes) != decoders.MaxPeek || s.peek.total() != 0 || len(s.preBuf) != 0 || !bytes.Equal(s.flow.RequestBody, payload) {
					t.Fatal("peek window or replay exceeded bounds")
				}
			}
			s.ReassemblyComplete(nil)
			if serverFirst && (len(meta.FirstClientBytes) != 0 || len(sess.turns) != 2 || sess.turns[0].FromClient) {
				t.Fatalf("server first %+v %+v", meta, sess.turns)
			}
		})
	}
}

func TestLiveDecoderHTTPFirstWithSplitRequest(t *testing.T) {
	var opens int
	d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0)
	d.Match[0].IpPrefix = []string{"192.0.2.44"}
	installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} })
	for _, parts := range [][]string{
		{"GE", "T / HTTP/1.1\r\nHost: pipeline.test\r\n\r\n"},
		{"GET /café", " HTTP/1.1\r\nHost: pipeline.test\r\n\r\n"},
		{"PRI ", "* HTTP/2.0\r\n\r\nSM\r\n\r\n"},
	} {
		var msgs []*Message
		var failures []*UndecodedConn
		s := pipelineStream(&msgs, &failures)
		s.onApp(true, []byte(parts[0]))
		if s.decided {
			t.Fatal("HTTP prefix prematurely classified")
		}
		s.onApp(true, []byte(parts[1]))
		if s.matched || (!s.isHTTP && !s.isH2) {
			t.Fatal("HTTP swallowed by matching host")
		}
		s.ReassemblyComplete(nil)
		s.lt.wg.Wait()
	}
	if opens != 0 {
		t.Fatalf("HTTP opened %d decoders", opens)
	}
}

func TestLiveDecoderFailureKeepsMessagesRawAndCloses(t *testing.T) {
	for _, onClose := range []bool{false, true} {
		t.Run(map[bool]string{false: "feed", true: "close"}[onClose], func(t *testing.T) {
			sess := &pipelineSession{failAt: 2}
			if onClose {
				sess.failAt = 0
				sess.closeErr = errors.New("close failed\nstack")
			}
			installPipelineDecoder(t, pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0), func(decoders.ConnMeta) decoders.Session { return sess })
			var msgs []*Message
			var failures []*UndecodedConn
			s := pipelineStream(&msgs, &failures)
			s.onApp(true, []byte("MAGIC\x00"))
			s.onApp(false, []byte("second"))
			s.onApp(true, []byte("after"))
			s.ReassemblyComplete(nil)
			if len(failures) != 1 || failures[0].Reason != UndecodedDecoderFailed || bytes.Contains([]byte(failures[0].Detail), []byte("stack")) || bytes.Contains([]byte(failures[0].Detail), []byte("private")) {
				t.Fatalf("failure %+v", failures)
			}
			if len(msgs) < 2 || string(s.flow.RequestBody) != "MAGIC\x00after" || string(s.flow.ResponseBody) != "second" || sess.closes != 1 || !s.flow.BodyDone {
				t.Fatalf("preservation %+v %+v closes %d", msgs, s.flow, sess.closes)
			}
		})
	}
}

func TestDecoderErrorNormalizesHostUnavailable(t *testing.T) {
	f := &Flow{ID: "f1"}
	u := DecoderFailure(f, "max", fmt.Errorf("%w: context canceled", remote.ErrUnavailable))
	if u.Detail != "max: decoder host unavailable" || f.Error != "max: decoder host unavailable" {
		t.Fatalf("detail=%q flow.Error=%q", u.Detail, f.Error)
	}
}

func TestCoalesceTurnsBoundsChronologyAndTimestamps(t *testing.T) {
	in := []decoders.Turn{{FromClient: true, Data: []byte("a"), TSUnixMicros: 1}, {FromClient: true, Data: []byte("b"), TSUnixMicros: 2}, {Data: []byte("c"), TSUnixMicros: 3}, {FromClient: true, Data: bytes.Repeat([]byte("d"), batchCoalesceBytes+128), TSUnixMicros: 4}}
	out := CoalesceTurns(in)
	if string(out[0].Data) != "ab" || out[0].TSUnixMicros != 2 || out[1].FromClient || string(out[1].Data) != "c" {
		t.Fatalf("chronology %+v", out[:2])
	}
	if len(out) != 4 || len(out[2].Data) != batchCoalesceBytes || len(out[3].Data) != 128 {
		t.Fatalf("expected split at batchCoalesceBytes (%d), got %d chunks", batchCoalesceBytes, len(out))
	}
	var client []byte
	for _, turn := range out {
		if len(turn.Data) > batchCoalesceBytes {
			t.Fatal("unbounded chunk")
		}
		if turn.FromClient {
			client = append(client, turn.Data...)
		}
	}
	if !bytes.Equal(client, append([]byte("ab"), in[3].Data...)) {
		t.Fatal("bytes lost/reordered")
	}
}

func TestNativeBatchCoalescesAdjacentDirections(t *testing.T) {
	sess := &pipelineSession{}
	installPipelineDecoder(t, pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, 0), func(decoders.ConnMeta) decoders.Session { return sess })
	var msgs []*Message
	var failures []*UndecodedConn
	s := pipelineStream(&msgs, &failures)
	s.lt.coarseCustom = true
	for i, p := range []string{"MAGIC\x00", "a", "b"} {
		s.curTS = time.Unix(int64(i+1), 0)
		s.onApp(true, []byte(p))
	}
	s.curTS = time.Unix(4, 0)
	s.onApp(false, []byte("c"))
	s.curTS = time.Unix(5, 0)
	s.onApp(true, []byte("d"))
	s.ReassemblyComplete(nil)
	var got []string
	for _, turn := range sess.turns {
		got = append(got, string(turn.Data))
	}
	if !reflect.DeepEqual(got, []string{"MAGIC\x00ab", "c", "d"}) || sess.turns[0].TSUnixMicros != 3_000_000 {
		t.Fatalf("coarse %+v", sess.turns)
	}
}

func TestStitchWSTextPrefixMetadataAndCloseFailure(t *testing.T) {
	sess := &pipelineSession{closeErr: errors.New("close failed")}
	var meta decoders.ConnMeta
	d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, 0)
	d.WsFrames = []string{"text"}
	installPipelineDecoder(t, d, func(m decoders.ConnMeta) decoders.Session { meta = m; return sess })
	ds := &Dataset{}
	st := newStitcher(ds, nil)
	st.add(layers{fTCPStream: {"5"}, fFrameTime: {"100"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fIPDst: {"10.0.0.2"}, fTCPDstPort: {"443"}, fH1Method: {"GET"}, fH1Host: {"unrelated.test"}, fH1URI: {"/ws"}})
	st.add(layers{fTCPStream: {"5"}, fFrameTime: {"101"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSOpcode: {"1"}, fWSPayload: {hexOf("MAGIC\x00text")}})
	st.finish()
	if len(ds.Messages) != 1 || ds.Messages[0].Opcode != "text" || ds.Messages[0].DecoderName != "pipeline-test" || string(ds.Messages[0].Payload) != "D:MAGIC\x00text" || ds.Messages[0].TSUnixMicros != 101_000_000 {
		t.Fatalf("messages %+v", ds.Messages)
	}
	if string(meta.FirstClientBytes) != "MAGIC\x00text" || len(meta.Names) != 1 || meta.Names[0].Source == "sni" {
		t.Fatalf("fake SNI or absent prefix %+v", meta)
	}
	if len(ds.Undecoded) != 0 || ds.Flows[0].Error != "pipeline-test: close failed" || string(ds.Flows[0].RequestBody) != "MAGIC\x00text" || sess.closes != 1 {
		t.Fatalf("closure undecoded=%+v flow.Error=%q closes=%d", ds.Undecoded, ds.Flows[0].Error, sess.closes)
	}
}

func maxWSDescriptor() *trafficv1.DecoderDescriptor {
	return &trafficv1.DecoderDescriptor{
		Name:      "max",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match: []*trafficv1.DecoderMatchRules{{
			Combine:    trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
			Host:       []string{"oneme.ru"},
			PathPrefix: []string{"/websocket"},
			Prefix:     []*trafficv1.DecoderPrefix{{Magic: []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06}}},
		}},
	}
}

func TestWSDecoderServerFirstBuffersUntilClientInit(t *testing.T) {
	sess := &pipelineSession{}
	var meta decoders.ConnMeta
	installPipelineDecoder(t, maxWSDescriptor(), func(m decoders.ConnMeta) decoders.Session { meta = m; return sess })

	s := &WSDecoderState{Meta: decoders.ConnMeta{
		Transport: decoders.WS,
		Names:     []decoders.Name{{Value: "api.oneme.ru", Source: decoders.NameSourceSNI}},
		Path:      "/websocket",
	}}

	// Control frames pass through immediately without triggering selection.
	pingRes := s.Feed(decoders.Turn{Data: []byte("ping"), TSUnixMicros: 1}, "ping", WSFrameTag{FrameNumber: 1})
	if len(pingRes) != 1 || pingRes[0].Handled || pingRes[0].Tag.FrameNumber != 1 || s.decided {
		t.Fatalf("control frame %+v decided=%v", pingRes, s.decided)
	}

	// Server frames and empty client frames wait for client payload bytes.
	if res := s.Feed(decoders.Turn{Data: []byte("srv-text"), TSUnixMicros: 10}, "text", WSFrameTag{FrameNumber: 2}); len(res) != 0 || s.decided {
		t.Fatalf("server text prematurely decided: %+v", res)
	}
	srv1 := []byte("srv-bin-1")
	if res := s.Feed(decoders.Turn{Data: srv1, TSUnixMicros: 20}, "binary", WSFrameTag{FrameNumber: 3}); len(res) != 0 || s.decided {
		t.Fatalf("server binary 1 prematurely decided: %+v", res)
	}
	copy(srv1, "MUTATED!!") // buffered payload must be copied
	if res := s.Feed(decoders.Turn{Data: []byte("srv-bin-2"), TSUnixMicros: 30}, "binary", WSFrameTag{FrameNumber: 4}); len(res) != 0 || s.decided {
		t.Fatalf("server binary 2 prematurely decided: %+v", res)
	}
	if res := s.Feed(decoders.Turn{FromClient: true, TSUnixMicros: 35}, "binary", WSFrameTag{FrameNumber: 5}); len(res) != 0 || s.decided {
		t.Fatalf("empty client frame prematurely decided: %+v", res)
	}

	initBytes := []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06, 'i', 'n', 'i', 't'}
	res := s.Feed(decoders.Turn{FromClient: true, Data: initBytes, TSUnixMicros: 40}, "binary", WSFrameTag{FrameNumber: 6})
	if !s.decided || s.Dec == nil || s.Dec.Name() != "max" {
		t.Fatalf("decoder not selected: decided=%v dec=%v", s.decided, s.Dec)
	}
	if !bytes.Equal(meta.FirstClientBytes, initBytes) {
		t.Fatalf("FirstClientBytes=%x, want %x", meta.FirstClientBytes, initBytes)
	}
	if len(res) != 5 {
		t.Fatalf("got %d flushed results, want 5: %+v", len(res), res)
	}
	// The max decoder accepts only binary frames, even during replay.
	if res[0].Handled || res[0].Frame != "text" || string(res[0].Turn.Data) != "srv-text" || res[0].Tag.FrameNumber != 2 {
		t.Fatalf("result[0] = %+v", res[0])
	}
	if !res[1].Handled || res[1].Tag.FrameNumber != 3 || len(res[1].Messages) != 1 || string(res[1].Messages[0].Payload) != "D:srv-bin-1" || res[1].Messages[0].TSUnixMicros != 20 {
		t.Fatalf("result[1] = %+v", res[1])
	}
	if !res[2].Handled || res[2].Tag.FrameNumber != 4 || len(res[2].Messages) != 1 || string(res[2].Messages[0].Payload) != "D:srv-bin-2" {
		t.Fatalf("result[2] = %+v", res[2])
	}
	if !res[3].Handled || res[3].Tag.FrameNumber != 5 || len(res[3].Messages) != 1 || string(res[3].Messages[0].Payload) != "D:" {
		t.Fatalf("result[3] = %+v", res[3])
	}
	if !res[4].Handled || res[4].Tag.FrameNumber != 6 || len(res[4].Messages) != 1 || !bytes.Equal(res[4].Messages[0].Payload, append([]byte("D:"), initBytes...)) {
		t.Fatalf("result[4] = %+v", res[4])
	}

	after := s.Feed(decoders.Turn{Data: []byte("srv-bin-3"), TSUnixMicros: 50}, "binary", WSFrameTag{FrameNumber: 7})
	if len(after) != 1 || !after[0].Handled || string(after[0].Messages[0].Payload) != "D:srv-bin-3" {
		t.Fatalf("after = %+v", after)
	}
	flushed, err := s.Close()
	if len(flushed) != 0 || err != nil || sess.closes != 1 {
		t.Fatalf("close flushed=%+v err=%v closes=%d", flushed, err, sess.closes)
	}
}

func TestWSDecoderServerOnlyFlushesOnClose(t *testing.T) {
	t.Run("unmatched prefix flushes raw", func(t *testing.T) {
		opens := 0
		installPipelineDecoder(t, maxWSDescriptor(), func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} })
		s := &WSDecoderState{Meta: decoders.ConnMeta{
			Transport: decoders.WS,
			Names:     []decoders.Name{{Value: "api.oneme.ru", Source: decoders.NameSourceSNI}},
			Path:      "/websocket",
		}}
		if res := s.Feed(decoders.Turn{Data: []byte("srv1"), TSUnixMicros: 10}, "binary", WSFrameTag{FrameNumber: 1}); len(res) != 0 {
			t.Fatalf("expected buffered, got %+v", res)
		}
		if res := s.Feed(decoders.Turn{Data: []byte("srv2"), TSUnixMicros: 20}, "binary", WSFrameTag{FrameNumber: 2}); len(res) != 0 {
			t.Fatalf("expected buffered, got %+v", res)
		}
		flushed, err := s.Close()
		if err != nil || opens != 0 || len(flushed) != 2 {
			t.Fatalf("close flushed=%+v err=%v opens=%d", flushed, err, opens)
		}
		if flushed[0].Handled || string(flushed[0].Turn.Data) != "srv1" || flushed[1].Handled || string(flushed[1].Turn.Data) != "srv2" {
			t.Fatalf("raw flush lost data: %+v", flushed)
		}
		if again, err := s.Close(); len(again) != 0 || err != nil {
			t.Fatalf("second close returned %+v err=%v", again, err)
		}
	})

	t.Run("rpc matcher evaluates on close and decodes buffered", func(t *testing.T) {
		rpcCalls := 0
		sess := &pipelineSession{}
		d := &trafficv1.DecoderDescriptor{
			Name:      "rpc-ws",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"rpc.test"}, NeedsRpc: true}},
		}
		if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
			Descriptor: d,
			MatchRPC:   func(decoders.ConnMeta) bool { rpcCalls++; return true },
			NewSession: func(decoders.ConnMeta) decoders.Session { return sess },
		}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { decoders.ReplaceRemote(nil) })

		s := &WSDecoderState{Meta: decoders.ConnMeta{Transport: decoders.WS, Names: []decoders.Name{{Value: "rpc.test", Source: decoders.NameSourceSNI}}}}
		if res := s.Feed(decoders.Turn{Data: []byte("srv1"), TSUnixMicros: 10}, "binary", WSFrameTag{}); len(res) != 0 || rpcCalls != 0 {
			t.Fatalf("rpc called prematurely: res=%+v calls=%d", res, rpcCalls)
		}
		flushed, err := s.Close()
		if err != nil || rpcCalls != 1 || sess.closes != 1 || len(flushed) != 1 || !flushed[0].Handled || string(flushed[0].Messages[0].Payload) != "D:srv1" {
			t.Fatalf("close flush rpc=%d closes=%d err=%v flushed=%+v", rpcCalls, sess.closes, err, flushed)
		}
	})

	t.Run("zero frames does not invoke rpc on close", func(t *testing.T) {
		rpcCalls := 0
		d := &trafficv1.DecoderDescriptor{
			Name:      "rpc-ws",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"rpc.test"}, NeedsRpc: true}},
		}
		if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
			Descriptor: d,
			MatchRPC:   func(decoders.ConnMeta) bool { rpcCalls++; return true },
			NewSession: func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} },
		}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { decoders.ReplaceRemote(nil) })
		s := &WSDecoderState{Meta: decoders.ConnMeta{Transport: decoders.WS, Names: []decoders.Name{{Value: "rpc.test", Source: decoders.NameSourceSNI}}}}
		if flushed, err := s.Close(); len(flushed) != 0 || err != nil || rpcCalls != 0 {
			t.Fatalf("empty close flushed=%+v err=%v rpc=%d", flushed, err, rpcCalls)
		}
	})
}

func TestWSDecoderPendingBoundsAndUnrelatedHost(t *testing.T) {
	installPipelineDecoder(t, maxWSDescriptor(), func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} })

	// Unrelated host decides immediately without buffering.
	other := &WSDecoderState{Meta: decoders.ConnMeta{
		Transport: decoders.WS,
		Names:     []decoders.Name{{Value: "other.example", Source: decoders.NameSourceSNI}},
		Path:      "/websocket",
	}}
	if res := other.Feed(decoders.Turn{Data: []byte("srv")}, "binary", WSFrameTag{}); len(res) != 1 || res[0].Handled || !other.decided {
		t.Fatalf("unrelated host buffered: res=%+v decided=%v", res, other.decided)
	}

	// Matching host respects pending byte limit and flushes without losing frames.
	oldBytes, oldFrames := wsPendingByteLimit, wsPendingFrameLimit
	wsPendingByteLimit, wsPendingFrameLimit = 10, 4
	t.Cleanup(func() { wsPendingByteLimit, wsPendingFrameLimit = oldBytes, oldFrames })

	s := &WSDecoderState{Meta: decoders.ConnMeta{
		Transport: decoders.WS,
		Names:     []decoders.Name{{Value: "api.oneme.ru", Source: decoders.NameSourceSNI}},
		Path:      "/websocket",
	}}
	if res := s.Feed(decoders.Turn{Data: []byte("123456")}, "binary", WSFrameTag{}); len(res) != 0 || s.decided {
		t.Fatalf("frame within bound not buffered: %+v", res)
	}
	res := s.Feed(decoders.Turn{Data: []byte("78901")}, "binary", WSFrameTag{})
	if !s.decided || len(res) != 2 || res[0].Handled || res[1].Handled || string(res[0].Turn.Data) != "123456" || string(res[1].Turn.Data) != "78901" || len(s.pending) != 0 {
		t.Fatalf("bound overflow did not flush raw: decided=%v res=%+v pending=%d", s.decided, res, len(s.pending))
	}
}

func TestStitchWSServerFirstAndServerOnly(t *testing.T) {
	sess := &pipelineSession{}
	installPipelineDecoder(t, maxWSDescriptor(), func(decoders.ConnMeta) decoders.Session { return sess })
	initBytes := []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06, 'i', 'n', 'i', 't'}

	ds := &Dataset{}
	st := newStitcher(ds, nil)
	st.add(layers{fTCPStream: {"1"}, fFrameNum: {"1"}, fFrameTime: {"100"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fIPDst: {"10.0.0.2"}, fTCPDstPort: {"443"}, fH1Method: {"GET"}, fH1Host: {"api.oneme.ru"}, fH1URI: {"/websocket"}})
	st.add(layers{fTCPStream: {"1"}, fFrameNum: {"2"}, fFrameTime: {"101"}, fIPSrc: {"10.0.0.2"}, fTCPSrcPort: {"443"}, fWSOpcode: {"2"}, fWSPayload: {hexOf("srv-first")}})
	st.add(layers{fTCPStream: {"1"}, fFrameNum: {"3"}, fFrameTime: {"102"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSOpcode: {"2"}, fWSPayload: {hexOf(string(initBytes))}})
	st.add(layers{fTCPStream: {"2"}, fFrameNum: {"4"}, fFrameTime: {"200"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1235"}, fIPDst: {"10.0.0.2"}, fTCPDstPort: {"443"}, fH1Method: {"GET"}, fH1Host: {"api.oneme.ru"}, fH1URI: {"/websocket"}})
	st.add(layers{fTCPStream: {"2"}, fFrameNum: {"5"}, fFrameTime: {"201"}, fIPSrc: {"10.0.0.2"}, fTCPSrcPort: {"443"}, fWSOpcode: {"2"}, fWSPayload: {hexOf("srv-only")}})
	st.finish()

	if len(ds.Messages) != 3 {
		t.Fatalf("got %d messages, want 3: %+v", len(ds.Messages), ds.Messages)
	}
	if ds.Messages[0].DecoderName != "max" || ds.Messages[0].FrameNumber != 2 || ds.Messages[0].FromClient || string(ds.Messages[0].Payload) != "D:srv-first" {
		t.Fatalf("msg[0] = %+v", ds.Messages[0])
	}
	if ds.Messages[1].DecoderName != "max" || ds.Messages[1].FrameNumber != 3 || !ds.Messages[1].FromClient || !bytes.Equal(ds.Messages[1].Payload, append([]byte("D:"), initBytes...)) {
		t.Fatalf("msg[1] = %+v", ds.Messages[1])
	}
	if ds.Messages[2].DecoderName != "" || ds.Messages[2].FrameNumber != 5 || ds.Messages[2].FromClient || string(ds.Messages[2].Payload) != "srv-only" {
		t.Fatalf("msg[2] = %+v", ds.Messages[2])
	}
	if string(ds.Flows[0].ResponseBody) != "srv-first" || !bytes.Equal(ds.Flows[0].RequestBody, initBytes) || sess.closes != 1 {
		t.Fatalf("flow[0] bodies/close = %+v closes=%d", ds.Flows[0], sess.closes)
	}
}

func TestWSDecoderReleasesFailedSessionBeforeTransportClose(t *testing.T) {
	sess := &pipelineSession{failAt: 1, closeErr: errors.New("secondary close error")}
	installPipelineDecoder(t, pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, 6), func(decoders.ConnMeta) decoders.Session {
		return sess
	})
	s := &WSDecoderState{Meta: decoders.ConnMeta{
		Transport: decoders.WS,
		Names:     []decoders.Name{{Value: "pipeline.test", Source: decoders.NameSourceSNI}},
	}}
	res := s.Feed(decoders.Turn{FromClient: true, Data: []byte("MAGIC\x00boom")}, "binary", WSFrameTag{})
	if len(res) != 1 || res[0].Err == nil {
		t.Fatalf("Feed res = %+v, want error", res)
	}
	if sess.closes != 1 {
		t.Fatalf("session closes immediately after Feed error = %d, want 1", sess.closes)
	}
	if s.Sess != nil {
		t.Fatal("WSDecoderState retained failed session handle")
	}
	origErr := s.Err
	// Subsequent frames and transport Close must not double-close or overwrite the original error.
	_ = s.Feed(decoders.Turn{Data: []byte("later")}, "binary", WSFrameTag{})
	if _, err := s.Close(); err != origErr {
		t.Fatalf("Close err = %v, want original %v", err, origErr)
	}
	if sess.closes != 1 {
		t.Fatalf("session closes after transport Close = %d, want 1", sess.closes)
	}
}

func TestStitchWSReassemblesFragmentedMessagesBeforeDecoder(t *testing.T) {
	t.Run("binary_prefix_split_across_fragments_with_interleaved_ping", func(t *testing.T) {
		sess := &pipelineSession{}
		var meta decoders.ConnMeta
		installPipelineDecoder(t, &trafficv1.DecoderDescriptor{
			Name:      "frag",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			WsFrames:  []string{"binary"},
			Match: []*trafficv1.DecoderMatchRules{{
				Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC!")}},
			}},
		}, func(m decoders.ConnMeta) decoders.Session { meta = m; return sess })

		ds := &Dataset{}
		st := newStitcher(ds, nil)
		st.add(layers{fTCPStream: {"1"}, fFrameNum: {"1"}, fFrameTime: {"100"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fIPDst: {"10.0.0.2"}, fTCPDstPort: {"443"}, fH1Method: {"GET"}, fH1Host: {"frag.test"}, fH1URI: {"/ws"}})
		// Opening binary fragment ("MA", fin=False) must not trigger a premature miss.
		st.add(layers{fTCPStream: {"1"}, fFrameNum: {"2"}, fFrameTime: {"101"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSFin: {"False"}, fWSOpcode: {"2"}, fWSPayload: {hexOf("MA")}})
		// Interleaved control frame passes through immediately without disturbing reassembly.
		st.add(layers{fTCPStream: {"1"}, fFrameNum: {"3"}, fFrameTime: {"102"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSFin: {"True"}, fWSOpcode: {"9"}, fWSPayload: {hexOf("hi")}})
		st.add(layers{fTCPStream: {"1"}, fFrameNum: {"4"}, fFrameTime: {"103"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSFin: {"True"}, fWSOpcode: {"0"}, fWSPayload: {hexOf("GIC!body")}})
		// Trailing incomplete fragment must flush as raw continuation on finish(), not feed the decoder.
		st.add(layers{fTCPStream: {"1"}, fFrameNum: {"5"}, fFrameTime: {"104"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSFin: {"False"}, fWSOpcode: {"2"}, fWSPayload: {hexOf("half")}})
		st.finish()

		if len(sess.turns) != 1 || string(sess.turns[0].Data) != "MAGIC!body" || string(meta.FirstClientBytes) != "MAGIC!body" {
			t.Fatalf("decoder turns = %+v meta.FirstClientBytes=%q, want single reassembled MAGIC!body", sess.turns, meta.FirstClientBytes)
		}
		if len(ds.Messages) != 3 {
			t.Fatalf("messages = %+v, want 3 (ping, decoded, trailing continuation)", ds.Messages)
		}
		if ds.Messages[0].Opcode != "ping" || string(ds.Messages[0].Payload) != "hi" || ds.Messages[0].DecoderName != "" {
			t.Fatalf("msg[0] = %+v, want raw ping", ds.Messages[0])
		}
		if ds.Messages[1].Opcode != "binary" || ds.Messages[1].DecoderName != "frag" || string(ds.Messages[1].Payload) != "D:MAGIC!body" || len(ds.Messages[1].Raw) != 0 {
			t.Fatalf("msg[1] = %+v, want decoded MAGIC!body with no unconditional raw", ds.Messages[1])
		}
		if ds.Messages[2].Opcode != "continuation" || ds.Messages[2].DecoderName != "" || string(ds.Messages[2].Payload) != "half" {
			t.Fatalf("msg[2] = %+v, want raw trailing continuation", ds.Messages[2])
		}
	})

	t.Run("text_fragments_with_tshark_reassembled_text_and_raw_payload", func(t *testing.T) {
		for _, withReassembledText := range []bool{true, false} {
			sess := &pipelineSession{}
			installPipelineDecoder(t, &trafficv1.DecoderDescriptor{
				Name:      "frag-text",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
				WsFrames:  []string{"text"},
				Match: []*trafficv1.DecoderMatchRules{{
					Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC!")}},
				}},
			}, func(decoders.ConnMeta) decoders.Session { return sess })

			ds := &Dataset{}
			st := newStitcher(ds, nil)
			st.add(layers{fTCPStream: {"2"}, fFrameNum: {"1"}, fFrameTime: {"100"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fIPDst: {"10.0.0.2"}, fTCPDstPort: {"443"}, fH1Method: {"GET"}, fH1Host: {"frag.test"}, fH1URI: {"/ws"}})
			st.add(layers{fTCPStream: {"2"}, fFrameNum: {"2"}, fFrameTime: {"101"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSFin: {"False"}, fWSOpcode: {"1"}, fWSPayload: {hexOf("MA")}})
			finFrame := layers{fTCPStream: {"2"}, fFrameNum: {"3"}, fFrameTime: {"102"}, fIPSrc: {"10.0.0.1"}, fTCPSrcPort: {"1234"}, fWSFin: {"True"}, fWSOpcode: {"0"}, fWSPayload: {hexOf("GIC!")}}
			if withReassembledText {
				finFrame[fWSPayloadText] = []string{"MAGIC!"}
			}
			st.add(finFrame)
			st.finish()

			if len(sess.turns) != 1 || string(sess.turns[0].Data) != "MAGIC!" {
				t.Fatalf("withReassembledText=%v: turns = %+v, want single MAGIC!", withReassembledText, sess.turns)
			}
			if len(ds.Messages) != 1 || ds.Messages[0].Opcode != "text" || ds.Messages[0].DecoderName != "frag-text" || string(ds.Messages[0].Payload) != "D:MAGIC!" {
				t.Fatalf("withReassembledText=%v: messages = %+v", withReassembledText, ds.Messages)
			}
		}
	})
}

func TestSetDecoderErrorPreservesExistingSourceError(t *testing.T) {
	f := &Flow{ID: "ws-1", Error: "connection reset by peer"}
	detail := SetDecoderError(f, "proto", errors.New("truncated frame\ntraceback"))
	if detail != "proto: truncated frame" {
		t.Fatalf("detail = %q, want %q", detail, "proto: truncated frame")
	}
	if want := "connection reset by peer; proto: truncated frame"; f.Error != want {
		t.Fatalf("flow.Error = %q, want %q", f.Error, want)
	}
	if f.DecoderError != detail {
		t.Fatalf("flow.DecoderError = %q, want %q", f.DecoderError, detail)
	}
}

func TestDatasetDecoderFailuresSeparatesTransportErrors(t *testing.T) {
	wsFlow := &Flow{ID: "ws-1", Error: "connection reset (TCP RST)"}
	SetDecoderError(wsFlow, "wsproto", errors.New("close failed"))
	tcpFlow := &Flow{ID: "tcp-1", ConnectionID: "tcp:1"}
	tcpUndec := DecoderFailure(tcpFlow, "tcpproto", errors.New("bad frame"))
	transportOnly := &Flow{ID: "http-1", Error: "connection reset (TCP RST)"}

	ds := &Dataset{
		Flows:     []*Flow{wsFlow, tcpFlow, transportOnly},
		Undecoded: []*UndecodedConn{tcpUndec, {ConnectionID: "other", Reason: UndecodedNoKey, Detail: "no key"}},
	}
	got := ds.DecoderFailures()
	want := []string{"tcpproto: bad frame", "wsproto: close failed"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DecoderFailures() = %v, want %v", got, want)
	}
}

func TestSessionOpeningStopsAfterFirstMatch(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		secondCalls := 0
		first := decoders.RemoteRegistration{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "alpha",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"win.test"}}},
			},
			NewSession: func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} },
		}
		second := decoders.RemoteRegistration{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "beta",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match:     []*trafficv1.DecoderMatchRules{{NeedsRpc: true}},
			},
			MatchRPC: func(decoders.ConnMeta) bool {
				secondCalls++
				return true
			},
			NewSession: func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} },
		}
		if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{first, second}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

		dec, sess, err := OpenTCPSession(decoders.ConnMeta{
			Transport: decoders.TCP,
			Names:     []decoders.Name{{Value: "win.test", Source: decoders.NameSourceSNI}},
		})
		if err != nil || dec == nil || dec.Name() != "alpha" || sess == nil {
			t.Fatalf("OpenTCPSession = (%v, %v, %v), want alpha session", dec, sess, err)
		}
		if secondCalls != 0 {
			t.Fatalf("second TCP matcher called %d times, want 0", secondCalls)
		}
	})

	t.Run("ws", func(t *testing.T) {
		secondCalls := 0
		first := decoders.RemoteRegistration{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "alpha",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
				Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"win.test"}}},
			},
			NewSession: func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} },
		}
		second := decoders.RemoteRegistration{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "beta",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
				Match:     []*trafficv1.DecoderMatchRules{{NeedsRpc: true}},
			},
			MatchRPC: func(decoders.ConnMeta) bool {
				secondCalls++
				return true
			},
			NewSession: func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} },
		}
		if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{first, second}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

		st := &WSDecoderState{Meta: decoders.ConnMeta{
			Transport: decoders.WS,
			Names:     []decoders.Name{{Value: "win.test", Source: decoders.NameSourceSNI}},
		}}
		res := st.Feed(decoders.Turn{FromClient: true, Data: []byte("hello")}, decoders.WSFrameBinary, WSFrameTag{})
		if len(res) != 1 || !res[0].Handled || st.Dec == nil || st.Dec.Name() != "alpha" {
			t.Fatalf("WS selection = (dec=%v, res=%+v), want alpha", st.Dec, res)
		}
		if secondCalls != 0 {
			t.Fatalf("second WS matcher called %d times, want 0", secondCalls)
		}
	})
}

func TestDecoderOptionalRawBytes(t *testing.T) {
	tcpWithRaw := DecodedTCPMessage("f1", "bin", decoders.Message{
		FromClient: true, Payload: []byte(`{"a":1}`), Raw: []byte{0xde, 0xad}, ContentType: "application/json",
	})
	if !bytes.Equal(tcpWithRaw.Raw, []byte{0xde, 0xad}) {
		t.Fatalf("TCP decoder-provided Raw = %x, want dead", tcpWithRaw.Raw)
	}
	tcpNoRaw := DecodedTCPMessage("f1", "bin", decoders.Message{
		FromClient: true, Payload: []byte(`{"a":1}`), ContentType: "application/json",
	})
	if len(tcpNoRaw.Raw) != 0 {
		t.Fatalf("TCP omitted Raw = %x, want empty", tcpNoRaw.Raw)
	}

	installPipelineDecoder(t, &trafficv1.DecoderDescriptor{
		Name:      "raw-opt",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"raw.test"}}},
	}, func(decoders.ConnMeta) decoders.Session {
		return rawOptSession{}
	})
	st := &WSDecoderState{Meta: decoders.ConnMeta{
		Transport: decoders.WS,
		Names:     []decoders.Name{{Value: "raw.test", Source: decoders.NameSourceSNI}},
	}}
	res := st.Feed(decoders.Turn{FromClient: true, Data: []byte("wire")}, decoders.WSFrameBinary, WSFrameTag{})
	var emitted []*Message
	f := &Flow{ID: "ws-1"}
	st.EmitResults(f, res, func(m *Message) { emitted = append(emitted, m) })
	if len(emitted) != 2 {
		t.Fatalf("emitted %d messages, want 2", len(emitted))
	}
	if string(emitted[0].Raw) != "slice-0" {
		t.Errorf("emitted[0].Raw = %q, want slice-0", emitted[0].Raw)
	}
	if len(emitted[1].Raw) != 0 {
		t.Errorf("emitted[1].Raw = %q, want empty", emitted[1].Raw)
	}
}

type rawOptSession struct{}

func (rawOptSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	return []decoders.Message{
		{FromClient: turn.FromClient, Payload: []byte("m0"), Raw: []byte("slice-0")},
		{FromClient: turn.FromClient, Payload: []byte("m1")},
	}, nil
}
func (rawOptSession) Close() error { return nil }
