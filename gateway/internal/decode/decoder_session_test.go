package decode

import (
	"bytes"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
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
		conn: tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil), httpFlows: new(atomic.Int32), plaintext: true, sniffed: true}
}

func TestDecoderConnMetaPreservesNamesAndEndpoints(t *testing.T) {
	m := tcpConnMeta("tls.test", "2001:db8::44", "8443", "[2001:db8::1]:1234")
	if m.Transport != decoders.TCP || m.ServerIP != "2001:db8::44" || m.ServerPort != 8443 || m.ClientAddr != "[2001:db8::1]:1234" || !reflect.DeepEqual(m.Names, []decoders.Name{{Name: "tls.test", Source: "sni"}}) {
		t.Fatalf("TCP metadata %+v", m)
	}
	m = wsConnMeta(&Flow{Authority: "upgrade.test:8443", Path: "/socket", SrcAddr: "client:1234", DstAddr: "[2001:db8::44]:8443"}, "tls.test")
	if m.Transport != decoders.WS || m.ServerIP != "2001:db8::44" || m.ServerPort != 8443 || m.Path != "/socket" || !reflect.DeepEqual(m.Names, []decoders.Name{{Name: "tls.test", Source: "sni"}, {Name: "upgrade.test:8443", Source: "authority"}}) {
		t.Fatalf("WS metadata %+v", m)
	}
	m = tcpConnMeta("", "tunnel.test", "443", "client:1234")
	if m.ServerIP != "" || decoderSNI(m) != "" || !reflect.DeepEqual(m.Names, []decoders.Name{{Name: "tunnel.test", Source: "host"}}) {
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
	if _, handled, err := s.Feed(decoders.Turn{FromClient: true, Data: []byte("MAGIC\x00")}, "binary"); !handled || err == nil {
		t.Fatalf("nil session handled=%v err=%v", handled, err)
	}
	s.Feed(decoders.Turn{Data: []byte("after")}, "binary")
	if s.Close() == nil || s.Close() == nil || opens != 1 {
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
			d := pipelineDescriptor(trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, maxDecoderPeek)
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
				payload := bytes.Repeat([]byte{0x80}, maxDecoderPeek*2+7)
				s.onApp(true, payload)
				if len(meta.FirstClientBytes) != maxDecoderPeek || s.preBytes != 0 || len(s.preBuf) != 0 || !bytes.Equal(s.flow.RequestBody, payload) {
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
	for _, parts := range [][]string{{"GE", "T / HTTP/1.1\r\nHost: pipeline.test\r\n\r\n"}, {"PRI ", "* HTTP/2.0\r\n\r\nSM\r\n\r\n"}} {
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

func TestCoalesceTurnsBoundsChronologyAndTimestamps(t *testing.T) {
	in := []decoders.Turn{{FromClient: true, Data: []byte("a"), TSUnixMicros: 1}, {FromClient: true, Data: []byte("b"), TSUnixMicros: 2}, {Data: []byte("c"), TSUnixMicros: 3}, {FromClient: true, Data: bytes.Repeat([]byte("d"), 5<<20), TSUnixMicros: 4}}
	out := CoalesceTurns(in)
	if string(out[0].Data) != "ab" || out[0].TSUnixMicros != 2 || out[1].FromClient || string(out[1].Data) != "c" {
		t.Fatalf("chronology %+v", out[:2])
	}
	var client []byte
	for _, turn := range out {
		if len(turn.Data) > maxDecoderPeek {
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
	if len(ds.Undecoded) != 1 || ds.Undecoded[0].Reason != UndecodedDecoderFailed || string(ds.Flows[0].RequestBody) != "MAGIC\x00text" || sess.closes != 1 {
		t.Fatalf("closure %+v", ds.Undecoded)
	}
}
