package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	"github.com/nklyshko/traffic-deck/gateway/decoders/remote"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
)

func closePushedDecoders(ctx context.Context, ing *Ingest, sid, aid string) error {
	tcpItems, wsItems := ing.detachPushedDecoders(sid)
	return ing.persistPushedItems(ctx, sid, aid, nil, tcpItems, wsItems)
}

func installPushedDecoder(t *testing.T, d *trafficv1.DecoderDescriptor, factory func(decoders.ConnMeta) decoders.Session) {
	t.Helper()
	installPushedRegistration(t, decoders.RemoteRegistration{Descriptor: d, NewSession: factory})
}

func installPushedRegistration(t *testing.T, registration decoders.RemoteRegistration) {
	t.Helper()
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{registration}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := decoders.ReplaceRemote(nil); err != nil {
			t.Error(err)
		}
	})
}

func installLineDecoder(t *testing.T) {
	t.Helper()
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{Name: "line",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}}, {IpPrefix: []string{"198.51.100.9"}}}},
		func(decoders.ConnMeta) decoders.Session { return &lineSession{bufs: map[bool][]byte{}} })
}

type lineSession struct{ bufs map[bool][]byte }

func (s *lineSession) Close() error { return nil }
func (s *lineSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	fromClient := turn.FromClient
	buf := append(s.bufs[fromClient], turn.Data...)
	var out []decoders.Message
	for {
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			break
		}
		out = append(out, decoders.Message{FromClient: fromClient, Payload: buf[:i]})
		buf = buf[i+1:]
	}
	s.bufs[fromClient] = buf
	return out, nil
}

type pushedPipelineSession struct {
	turns    []decoders.Turn
	frames   []string
	closed   int
	failAt   int
	closeErr error
	buffer   bool
}

func (s *pushedPipelineSession) Feed(turn decoders.Turn, frame string) ([]decoders.Message, error) {
	turn.Data = append([]byte(nil), turn.Data...)
	s.turns = append(s.turns, turn)
	s.frames = append(s.frames, frame)
	if len(s.turns) == s.failAt {
		return nil, errors.New("feed failed\nstack")
	}
	if s.buffer {
		return nil, nil
	}
	return []decoders.Message{{FromClient: turn.FromClient, TSUnixMicros: turn.TSUnixMicros, Payload: append([]byte("D:"), turn.Data...), Fields: map[string]string{"pipeline.field": "kept"}}}, nil
}
func (s *pushedPipelineSession) Close() error { s.closed++; return s.closeErr }

func installPushedPipeline(t *testing.T, transport trafficv1.DecoderTransport, sess *pushedPipelineSession, meta *decoders.ConnMeta, text bool) {
	t.Helper()
	d := &trafficv1.DecoderDescriptor{Name: "pushed-pipeline", Transport: transport, Match: []*trafficv1.DecoderMatchRules{{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC!")}}}}}
	if text {
		d.WsFrames = []string{"text"}
	}
	installPushedDecoder(t, d, func(m decoders.ConnMeta) decoders.Session { *meta = m; return sess })
}
func pushPipelineMessage(id, opcode, payload string, ts int64, fromClient bool) *trafficv1.Message {
	return &trafficv1.Message{FlowId: id, Opcode: opcode, TsUnixMicros: ts, FromClient: fromClient,
		Payload: &trafficv1.Body{Content: &trafficv1.Body_Inline{Inline: []byte(payload)}, Size: uint64(len(payload))}}
}

func TestPushedConnMetaPreservesProvenanceAndEndpoint(t *testing.T) {
	pf := pushedTCP("meta", "resolved.test:8443", "[2001:db8::44]:8443", map[string]string{tlsSNIKey: "tls.test", hostnameSourceKey: "dns"})
	pf.SrcAddr = "[2001:db8::1]:1234"
	m := pushedConnMeta(pf, decoders.TCP)
	if m.Transport != decoders.TCP || m.ServerIP != "2001:db8::44" || m.ServerPort != 8443 || m.ClientAddr != pf.SrcAddr || !reflect.DeepEqual(m.Names, []decoders.Name{{Value: "tls.test", Source: decoders.NameSourceSNI}, {Value: "resolved.test", Source: "dns"}}) {
		t.Fatalf("metadata %+v", m)
	}
	ws := &trafficv1.Flow{
		Id:          "ws-meta",
		Protocol:    "HTTP/1.1",
		Authority:   "ws.example.test",
		Path:        "/socket",
		SrcAddr:     "[2001:db8::1]:51234",
		DstAddr:     "[2001:db8::44]:443",
		HasMessages: true,
		Metadata:    map[string]string{hostnameSourceKey: "host"},
	}
	wm := pushedConnMeta(ws, decoders.WS)
	if wm.Transport != decoders.WS || wm.ServerIP != "2001:db8::44" || wm.ServerPort != 443 || wm.Path != "/socket" || wm.ClientAddr != ws.SrcAddr {
		t.Fatalf("ws ipv6 metadata %+v", wm)
	}
	pf.DstAddr, pf.Authority = "unresolved.test:443", "192.0.2.44:443"
	pf.Metadata = map[string]string{hostnameSourceKey: "ip"}
	m = pushedConnMeta(pf, decoders.TCP)
	if m.ServerIP != "" || len(m.Names) != 0 || m.SNI() != "" || m.ServerPort != 443 {
		t.Fatalf("hostname became IP or IP became name: %+v", m)
	}
}

func TestPushedIPv6CIDRAndPortMatching(t *testing.T) {
	tcpSess := &pushedPipelineSession{}
	wsSess := &pushedPipelineSession{}
	var regs []decoders.RemoteRegistration
	for transport, sess := range map[trafficv1.DecoderTransport]*pushedPipelineSession{
		trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP: tcpSess,
		trafficv1.DecoderTransport_DECODER_TRANSPORT_WS:  wsSess,
	} {
		d := &trafficv1.DecoderDescriptor{
			Name:      "ipv6-cidr",
			Transport: transport,
			Match: []*trafficv1.DecoderMatchRules{{
				IpPrefix: []string{"2001:db8::/32"},
				Port:     []uint32{443},
			}},
		}
		if sess == wsSess {
			d.WsFrames = []string{"binary"}
		}
		regs = append(regs, decoders.RemoteRegistration{
			Descriptor: d,
			NewSession: func(decoders.ConnMeta) decoders.Session { return sess },
		})
	}
	if err := decoders.ReplaceRemote(regs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ing := NewIngest(st, obj, "", newLiveHub(), true, false)

	tcpFlow := pushedTCP("v6-tcp", "[2001:db8::1]:443", "[2001:db8::1]:443", map[string]string{hostnameSourceKey: "ip"})
	wsFlow := &trafficv1.Flow{
		Id:          "v6-ws",
		Protocol:    "HTTP/1.1",
		Authority:   "ws.example.test",
		Path:        "/socket",
		SrcAddr:     "[2001:db8::20]:51235",
		DstAddr:     "[2001:db8::1]:443",
		HasMessages: true,
		Metadata:    map[string]string{hostnameSourceKey: "host"},
	}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{tcpFlow, wsFlow}},
		{SessionId: sid, Messages: []*trafficv1.Message{
			pushPipelineMessage(tcpFlow.Id, "binary", "hello-tcp", 10, true),
			pushPipelineMessage(wsFlow.Id, "binary", "hello-ws", 20, true),
		}},
		{SessionId: sid, ClosedFlowIds: []string{tcpFlow.Id, wsFlow.Id}},
	}}); err != nil {
		t.Fatalf("PushFlows: %v", err)
	}
	if len(tcpSess.turns) != 1 || string(tcpSess.turns[0].Data) != "hello-tcp" {
		t.Fatalf("tcp turns = %+v, want hello-tcp", tcpSess.turns)
	}
	if len(wsSess.turns) != 1 || string(wsSess.turns[0].Data) != "hello-ws" {
		t.Fatalf("ws turns = %+v, want hello-ws", wsSess.turns)
	}
}

func TestPushFlowsTCPRPCRejectionKeepsRaw(t *testing.T) {
	var peeks []string
	opens := 0
	installPushedRegistration(t, decoders.RemoteRegistration{
		Descriptor: &trafficv1.DecoderDescriptor{Name: "rpc-reject",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"rpc.test"}, NeedsRpc: true, PeekBytes: 6}}},
		// An empty provisional peek can claim a connection that its real bytes reject.
		MatchRPC: func(m decoders.ConnMeta) bool {
			peeks = append(peeks, string(m.FirstClientBytes))
			return len(m.FirstClientBytes) == 0
		},
		NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pushedPipelineSession{} },
	})
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}
	pf := pushedTCP("rpc-flow", "rpc.test", "192.0.2.44:443", map[string]string{tlsSNIKey: "rpc.test", connOutcomeKey: "tcp_passthrough"})
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "MA", 10, true)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "GIC!", 20, true)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "reply", 30, false)}},
		{SessionId: sid, Flows: []*trafficv1.Flow{pushedTCP(pf.Id, "rpc.test", pf.DstAddr, map[string]string{connOutcomeKey: "tcp_passthrough"})}, ClosedFlowIds: []string{pf.Id}},
	}}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(peeks, []string{"MAGIC!"}) || opens != 0 {
		t.Fatalf("match peeks=%q sessions=%d, want one final peek and no session", peeks, opens)
	}
	flow, err := st.GetFlow(ctx, sid, pf.Id)
	if err != nil || flow.Protocol != "TCP" || flow.Metadata[connOutcomeKey] != "tcp_passthrough" {
		t.Fatalf("rejected flow %+v err=%v", flow, err)
	}
	msgs, err := st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 3 {
		t.Fatalf("raw messages %+v err=%v", msgs, err)
	}
	for n, want := range []string{"MA", "GIC!", "reply"} {
		if string(msgs[n].Payload.GetInline()) != want || msgs[n].TsUnixMicros != int64((n+1)*10) || msgs[n].FromClient != (n < 2) || msgs[n].Opcode != "binary" {
			t.Errorf("message %d = %+v, want raw %q with original timestamp/direction", n, msgs[n], want)
		}
	}
	up, _, err := st.GetBodyBytes(ctx, sid, pf.Id, false)
	if err != nil || string(up) != "MAGIC!" {
		t.Fatalf("raw client bytes %q err=%v", up, err)
	}
	down, _, err := st.GetBodyBytes(ctx, sid, pf.Id, true)
	if err != nil || string(down) != "reply" {
		t.Fatalf("raw server bytes %q err=%v", down, err)
	}
	failures, err := st.ListUndecoded(ctx, sid)
	if err != nil || len(failures) != 0 {
		t.Fatalf("rejection became a decoder failure: %+v err=%v", failures, err)
	}
}

func TestPushedTCPNilSessionKeepsRawAndPersistsFailure(t *testing.T) {
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{Name: "nil-session",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"nil.test"}}}},
		func(decoders.ConnMeta) decoders.Session { return nil })
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	i := &Ingest{st: st}
	pf := pushedTCP("nil-flow", "nil.test", "192.0.2.44:443", map[string]string{tlsSNIKey: "nil.test"})
	i.claimPushedTCP(pf, sid)
	raw := &decode.Message{FlowID: pf.Id, FromClient: true, Payload: []byte("payload")}
	if msgs := i.decodePushedMessage(sid, raw); len(msgs) != 1 || msgs[0] != raw {
		t.Fatal("nil session lost raw message")
	}
	gate := i.acquirePushGate(sid, false)
	defer i.releasePushGate(sid, gate)
	aid, _, err := i.pushAnalysis(ctx, sid, gate)
	if err != nil {
		t.Fatal(err)
	}
	if err := closePushedDecoders(ctx, i, sid, aid); err != nil {
		t.Fatal(err)
	}
	failures, err := st.ListUndecoded(ctx, sid)
	if err != nil || len(failures) != 1 || failures[0].Reason != decode.UndecodedDecoderFailed || failures[0].SNI != "nil.test" {
		t.Fatalf("nil session failure %+v err=%v", failures, err)
	}
}

func TestPushedTCPPrefixReplayTimestampsAndFailurePersistence(t *testing.T) {
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}
	sess := &pushedPipelineSession{failAt: 3}
	var meta decoders.ConnMeta
	installPushedPipeline(t, trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, sess, &meta, false)
	pf := pushedTCP("prefix-flow", "192.0.2.44:443", "192.0.2.44:443", map[string]string{hostnameSourceKey: "ip", connOutcomeKey: "tcp_passthrough"})
	pf.ConnectionId = "conn-prefix"
	pf.SrcAddr = "192.0.2.1:1234"
	for idx, batch := range []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "MA", 10, true)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "GIC!", 20, true)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "bad", 30, false)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "after", 40, true)}},
	} {
		if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
			t.Fatal(err)
		}
		if idx == 2 && sess.closed != 0 {
			t.Fatal("healthy decoder closed at end of one-frame push RPC")
		}
		if idx == 3 && sess.closed != 1 {
			t.Fatalf("failed decoder closed = %d immediately after Feed error, want 1", sess.closed)
		}
	}
	if sess.closed != 1 {
		t.Fatalf("failed decoder closed = %d before transport close, want 1", sess.closed)
	}
	if string(meta.FirstClientBytes) != "MAGIC!" || len(meta.Names) != 0 || len(sess.turns) != 3 || sess.turns[0].TSUnixMicros != 10 || sess.turns[1].TSUnixMicros != 20 {
		t.Fatalf("metadata/replay %+v %+v", meta, sess.turns)
	}
	if err := closePushedDecoders(ctx, ing, sid, ing.pushAnalyses[sid]); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(ctx, sid, pf.Id)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 4 || string(msgs[0].Payload.GetInline()) != "D:MA" || msgs[0].TsUnixMicros != 10 || string(msgs[2].Payload.GetInline()) != "bad" || string(msgs[3].Payload.GetInline()) != "after" {
		t.Fatalf("messages %+v", msgs)
	}
	failures, err := st.ListUndecoded(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if len(failures) != 1 || failures[0].Reason != decode.UndecodedDecoderFailed || failures[0].Detail != "pushed-pipeline: feed failed" || failures[0].BytesUp != 11 || failures[0].BytesDown != 3 {
		t.Fatalf("failure %+v", failures)
	}
	up, _, err := st.GetBodyBytes(ctx, sid, pf.Id, false)
	if err != nil || string(up) != "MAGIC!after" {
		t.Fatalf("raw %q %v", up, err)
	}
	flow, err := st.GetFlow(ctx, sid, pf.Id)
	if err != nil || flow.Protocol != "PUSHED-PIPELINE" || flow.Metadata[connOutcomeKey] != "" {
		t.Fatalf("flow %+v %v", flow, err)
	}
	if sess.closed != 1 || len(ing.tcpStates) != 0 || len(ing.wsStates) != 0 {
		t.Fatalf("teardown closed=%d states=%d/%d", sess.closed, len(ing.tcpStates), len(ing.wsStates))
	}
}

func TestPushedWSTextPrefixCloseFailurePreservesBufferedRaw(t *testing.T) {
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}
	sess := &pushedPipelineSession{buffer: true, closeErr: errors.New("close failed\nstack")}
	var meta decoders.ConnMeta
	installPushedPipeline(t, trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, sess, &meta, true)
	pf := &trafficv1.Flow{Id: "ws-prefix", ConnectionId: "ws-conn", Protocol: "HTTP/1.1", Authority: "unrelated.test", Path: "/socket", HasMessages: true, SrcAddr: "192.0.2.1:1234", DstAddr: "192.0.2.44:443"}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "ping", "control", 1, true), pushPipelineMessage(pf.Id, "text", "MAGIC!partial", 2, true)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if len(sess.turns) != 1 || sess.frames[0] != "text" || string(meta.FirstClientBytes) != "MAGIC!partial" || len(meta.Names) != 1 || meta.Names[0].Source == "sni" || sess.closed != 0 {
		t.Fatalf("WS match/feed %+v %+v", meta, sess)
	}
	if err := closePushedDecoders(ctx, ing, sid, ing.pushAnalyses[sid]); err != nil {
		t.Fatal(err)
	}
	failures, err := st.ListUndecoded(ctx, sid)
	if err != nil || len(failures) != 0 {
		t.Fatalf("WS decoder failure should stay on flow, not undecoded: %+v %v", failures, err)
	}
	flow, err := st.GetFlow(ctx, sid, pf.Id)
	if err != nil || flow.Error != "pushed-pipeline: close failed" {
		t.Fatalf("flow.Error=%q err=%v", flow.GetError(), err)
	}
	up, _, err := st.GetBodyBytes(ctx, sid, pf.Id, false)
	if err != nil || string(up) != "MAGIC!partial" || sess.closed != 1 {
		t.Fatalf("buffered raw %q close=%d %v", up, sess.closed, err)
	}
}

func TestPushedWSServerFirstBuffersAndDecodesOnClientInit(t *testing.T) {
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}
	sess := &pushedPipelineSession{}
	var meta decoders.ConnMeta
	initBytes := []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06, 'i', 'n', 'i', 't'}
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{
		Name:      "max",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match: []*trafficv1.DecoderMatchRules{{
			Combine:    trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
			Host:       []string{"oneme.ru"},
			PathPrefix: []string{"/websocket"},
			Prefix:     []*trafficv1.DecoderPrefix{{Magic: []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06}}},
		}},
	}, func(m decoders.ConnMeta) decoders.Session { meta = m; return sess })

	pf := &trafficv1.Flow{Id: "ws-max", ConnectionId: "ws-conn", Protocol: "HTTP/1.1", Authority: "api.oneme.ru", Path: "/websocket", HasMessages: true, SrcAddr: "192.0.2.1:1234", DstAddr: "192.0.2.44:443"}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "srv-first", 10, false)}},
	}}); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("server-first message should wait for client bytes: msgs=%+v err=%v", msgs, err)
	}

	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", string(initBytes), 20, true)}},
	}}); err != nil {
		t.Fatal(err)
	}
	msgs, err = st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("got %d messages, want 2: %+v err=%v", len(msgs), msgs, err)
	}
	if string(msgs[0].Payload.GetInline()) != "D:srv-first" || msgs[0].FromClient || msgs[0].GetRaw() != nil {
		t.Fatalf("decoded server-first msg = %+v", msgs[0])
	}
	if !bytes.Equal(msgs[1].Payload.GetInline(), append([]byte("D:"), initBytes...)) || !msgs[1].FromClient || msgs[1].GetRaw() != nil {
		t.Fatalf("decoded client init msg = %+v", msgs[1])
	}
	if !bytes.Equal(meta.FirstClientBytes, initBytes) {
		t.Fatalf("FirstClientBytes=%x, want %x", meta.FirstClientBytes, initBytes)
	}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, ClosedFlowIds: []string{pf.Id}},
	}}); err != nil {
		t.Fatal(err)
	}
	up, _, err := st.GetBodyBytes(ctx, sid, pf.Id, false)
	if err != nil || !bytes.Equal(up, initBytes) {
		t.Fatalf("up=%x err=%v", up, err)
	}
	down, _, err := st.GetBodyBytes(ctx, sid, pf.Id, true)
	if err != nil || string(down) != "srv-first" {
		t.Fatalf("down=%q err=%v", down, err)
	}
}

func TestPushedWSServerOnlyFlushesRawOnClose(t *testing.T) {
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}
	opens := 0
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{
		Name:      "max",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match: []*trafficv1.DecoderMatchRules{{
			Combine:    trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
			Host:       []string{"oneme.ru"},
			PathPrefix: []string{"/websocket"},
			Prefix:     []*trafficv1.DecoderPrefix{{Magic: []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06}}},
		}},
	}, func(decoders.ConnMeta) decoders.Session { opens++; return &pushedPipelineSession{} })

	pf := &trafficv1.Flow{Id: "ws-srv-only", ConnectionId: "ws-conn", Protocol: "HTTP/1.1", Authority: "api.oneme.ru", Path: "/websocket", HasMessages: true, SrcAddr: "192.0.2.1:1234", DstAddr: "192.0.2.44:443"}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "srv-only", 10, false)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := closePushedDecoders(ctx, ing, sid, ing.pushAnalyses[sid]); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 1 || string(msgs[0].Payload.GetInline()) != "srv-only" || len(msgs[0].Raw.GetInline()) != 0 || opens != 0 {
		t.Fatalf("server-only close flush: msgs=%+v opens=%d err=%v", msgs, opens, err)
	}
}

func TestPushedTCPServerFirstBuffersAndDecodesOnClientInit(t *testing.T) {
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}
	sess := &pushedPipelineSession{}
	var meta decoders.ConnMeta
	initBytes := []byte{0x0a, 0x00, 0x00, 0x01, 0x00, 0x06, 'i', 'n', 'i', 't'}
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{
		Name:      "max",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
		Match: []*trafficv1.DecoderMatchRules{{
			Combine: trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
			Host:    []string{"oneme.ru"},
			Prefix:  []*trafficv1.DecoderPrefix{{Magic: []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06}, Mask: []byte{0xff, 0xff, 0x00, 0x00, 0xff, 0xff}}},
		}},
	}, func(m decoders.ConnMeta) decoders.Session { meta = m; return sess })

	pf := pushedTCP("tcp-max", "api.oneme.ru", "203.0.113.10:443",
		map[string]string{tlsSNIKey: "api.oneme.ru", hostnameSourceKey: "sni", connOutcomeKey: "tcp_passthrough"})
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "tcp", "srv-first", 10, false)}},
	}}); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("server-first pushed TCP should wait for client bytes: msgs=%+v err=%v", msgs, err)
	}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Messages: []*trafficv1.Message{
			pushPipelineMessage(pf.Id, "tcp", string(initBytes[:3]), 15, true),
			pushPipelineMessage(pf.Id, "tcp", string(initBytes[3:]), 20, true),
		}},
	}}); err != nil {
		t.Fatal(err)
	}
	flow, err := st.GetFlow(ctx, sid, pf.Id)
	if err != nil || flow.Protocol != "MAX" || flow.Metadata[connOutcomeKey] != "" {
		t.Fatalf("flow not claimed as MAX: %+v err=%v", flow, err)
	}
	msgs, err = st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 3 {
		t.Fatalf("got %d messages, want 3: %+v err=%v", len(msgs), msgs, err)
	}
	if string(msgs[0].Payload.GetInline()) != "D:srv-first" || msgs[0].FromClient {
		t.Fatalf("decoded server-first msg = %+v", msgs[0])
	}
	if !bytes.Equal(meta.FirstClientBytes, initBytes) {
		t.Fatalf("FirstClientBytes=%x, want %x", meta.FirstClientBytes, initBytes)
	}
}

func TestPushedTCPServerOnlyFlushesRawOnClose(t *testing.T) {
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}
	opens := 0
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{
		Name:      "max",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
		Match: []*trafficv1.DecoderMatchRules{{
			Combine: trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
			Host:    []string{"oneme.ru"},
			Prefix:  []*trafficv1.DecoderPrefix{{Magic: []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06}, Mask: []byte{0xff, 0xff, 0x00, 0x00, 0xff, 0xff}}},
		}},
	}, func(decoders.ConnMeta) decoders.Session { opens++; return &pushedPipelineSession{} })

	pf := pushedTCP("tcp-srv-only", "api.oneme.ru", "203.0.113.10:443",
		map[string]string{tlsSNIKey: "api.oneme.ru", hostnameSourceKey: "sni", connOutcomeKey: "tcp_passthrough"})
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "tcp", "srv-only", 10, false)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := closePushedDecoders(ctx, ing, sid, ing.pushAnalyses[sid]); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 1 || string(msgs[0].Payload.GetInline()) != "srv-only" || opens != 0 {
		t.Fatalf("server-only TCP close flush: msgs=%+v opens=%d err=%v", msgs, opens, err)
	}
}

func pushedTCP(id, authority, dst string, meta map[string]string) *trafficv1.Flow {
	return &trafficv1.Flow{Id: id, Protocol: "TCP", HasMessages: true, Authority: authority,
		DstAddr: dst, Metadata: meta}
}

func TestPushedTCPIsClaimedByEveryNameItCarries(t *testing.T) {
	installLineDecoder(t)
	for _, tc := range []struct {
		name string
		pf   *trafficv1.Flow
	}{
		{"sni", pushedTCP("a", "fake.test", "203.0.113.1:443",
			map[string]string{tlsSNIKey: "fake.test", hostnameSourceKey: "sni", connOutcomeKey: "tcp_passthrough"})},
		{"dns-inferred host", pushedTCP("b", "fake.test:443", "203.0.113.1:443",
			map[string]string{hostnameSourceKey: "dns", connOutcomeKey: "tcp_passthrough"})},
		{"address", pushedTCP("c", "198.51.100.9:443", "198.51.100.9:443",
			map[string]string{hostnameSourceKey: "ip", connOutcomeKey: "tcp_passthrough"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, sid := queryTestStore(t)
			defer st.Close()
			ing := &Ingest{st: st, hub: newLiveHub()}
			push := func(batch *trafficv1.FlowBatch) {
				t.Helper()
				batch.SessionId = sid
				if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
					t.Fatal(err)
				}
			}
			push(&trafficv1.FlowBatch{Flows: []*trafficv1.Flow{tc.pf}})
			flow, err := st.GetFlow(ctx, sid, tc.pf.Id)
			// A name is only a prefilter: an RPC matcher still needs its final byte peek.
			if err != nil || flow.Protocol != "TCP" || flow.Metadata[connOutcomeKey] != "tcp_passthrough" {
				t.Fatalf("undecided flow %+v err=%v", flow, err)
			}
			push(&trafficv1.FlowBatch{Messages: []*trafficv1.Message{pushPipelineMessage(tc.pf.Id, "binary", "hello\n", 10, true)}})
			flow, err = st.GetFlow(ctx, sid, tc.pf.Id)
			if err != nil || flow.Protocol != "LINE" || flow.Metadata[connOutcomeKey] != "" {
				t.Fatalf("decided flow %+v err=%v", flow, err)
			}
			again := pushedTCP(tc.pf.Id, tc.pf.Authority, tc.pf.DstAddr,
				map[string]string{connOutcomeKey: "tcp_passthrough"})
			again.DurationMicros = 123
			push(&trafficv1.FlowBatch{Flows: []*trafficv1.Flow{again}, ClosedFlowIds: []string{tc.pf.Id}})
			flow, err = st.GetFlow(ctx, sid, tc.pf.Id)
			if err != nil || flow.Protocol != "LINE" || flow.Metadata[connOutcomeKey] != "" || flow.DurationMicros != 123 {
				t.Fatalf("re-pushed flow %+v err=%v", flow, err)
			}
			up, _, err := st.GetBodyBytes(ctx, sid, tc.pf.Id, false)
			if err != nil || string(up) != "hello\n" {
				t.Fatalf("re-pushed raw bytes %q err=%v", up, err)
			}
		})
	}
}

// Chunks are framed per direction across pushes, as mitmproxy delivers a stream in
// arbitrary pieces; an unclaimed connection is left to store its chunks raw.
func TestPushedTCPChunksAreReframedPerDirection(t *testing.T) {
	installLineDecoder(t)
	i := &Ingest{}
	i.claimPushedTCP(pushedTCP("a", "fake.test", "203.0.113.1:443", map[string]string{tlsSNIKey: "fake.test"}), "")
	if msgs := i.decodePushedMessage("", &decode.Message{FlowID: "a", FromClient: true, Payload: []byte("hel")}); len(msgs) != 0 {
		t.Fatalf("a partial record produced %d messages", len(msgs))
	}
	if msgs := i.decodePushedMessage("", &decode.Message{FlowID: "a", Payload: []byte("pong\n")}); len(msgs) != 1 || string(msgs[0].Payload) != "pong" {
		t.Fatalf("server record = %+v", msgs)
	}
	msgs := i.decodePushedMessage("", &decode.Message{FlowID: "a", FromClient: true, Payload: []byte("lo\nworld\n")})
	if len(msgs) != 2 || msgs[0].Opcode != "line" || string(msgs[0].Payload) != "hello" || string(msgs[1].Payload) != "world" {
		t.Fatalf("client records = %+v", msgs)
	}

	other := pushedTCP("z", "mtalk.google.com", "142.250.1.1:5228", map[string]string{tlsSNIKey: "mtalk.google.com"})
	i.claimPushedTCP(other, "")
	if other.Protocol != "TCP" {
		t.Fatalf("unclaimed flow became %q", other.Protocol)
	}
	raw := &decode.Message{FlowID: "z", FromClient: true, Payload: []byte("x\n")}
	if msgs := i.decodePushedMessage("", raw); len(msgs) != 1 || msgs[0] != raw {
		t.Fatal("an unclaimed connection's chunk was decoded")
	}
}

func TestPushFlowsAfterCloseSessionDoesNotOverwriteDecodedProtocol(t *testing.T) {
	installLineDecoder(t)
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ing := NewIngest(st, obj, "", newLiveHub(), true, false)

	pf := pushedTCP("race-flow", "fake.test", "203.0.113.1:443", map[string]string{
		tlsSNIKey: "fake.test", connOutcomeKey: "tcp_passthrough",
	})
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "hello\n", 10, true)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
		t.Fatal(err)
	}

	late := pushedTCP(pf.Id, "fake.test", "203.0.113.1:443", map[string]string{
		tlsSNIKey: "fake.test", connOutcomeKey: "tcp_passthrough",
	})
	late.DurationMicros = 5000
	err = ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{late}},
	}})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("late PushFlows error = %v, want FailedPrecondition", err)
	}

	got, err := st.GetFlow(ctx, sid, pf.Id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Protocol != "LINE" {
		t.Fatalf("flow protocol = %q, want LINE (must not revert to TCP)", got.Protocol)
	}
	if _, ok := got.Metadata[connOutcomeKey]; ok {
		t.Fatalf("conn.outcome reappeared on decoded flow: %+v", got.Metadata)
	}
}

func TestPushFlowsRejectsCatalogFinalizedSessionOnFreshIngest(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		status trafficv1.SessionStatus
	}{
		{"closed_before_restart", trafficv1.SessionStatus_SESSION_STATUS_CLOSED},
		{"errored_session", trafficv1.SessionStatus_SESSION_STATUS_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, sid := queryTestStore(t)
			defer st.Close()
			if err := st.FinishSession(ctx, sid, tc.status, 0); err != nil {
				t.Fatal(err)
			}
			// Fresh Ingest has an empty closedPush map (gateway restart / ForceCloseSession fallback / onFlushError).
			hub := newLiveHub()
			ing := &Ingest{st: st, hub: hub}
			pf := pushedTCP("late-flow", "fake.test", "203.0.113.1:443", nil)
			for attempt := 0; attempt < 2; attempt++ {
				err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
				}})
				if status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("attempt %d: error = %v, want FailedPrecondition", attempt, err)
				}
			}
			if !ing.closedPush[sid] {
				t.Fatal("closedPush did not cache finalized session from catalog")
			}
			if _, ok := ing.pushGates[sid]; ok {
				t.Fatal("pushGates retained entry for finalized session")
			}
			if n, err := st.CountFlows(ctx, sid); err != nil || n != 0 {
				t.Fatalf("flow count = %d err=%v, want 0", n, err)
			}
			if ls := hub.stop(sid); ls != nil {
				t.Fatal("rejected push should not start a passive live session")
			}
		})
	}
}

type cappedSession struct {
	active *atomic.Int64
	closed atomic.Bool
	err    error
}

func (s *cappedSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	if s.err != nil {
		return nil, s.err
	}
	return []decoders.Message{{FromClient: turn.FromClient, Payload: bytes.TrimSpace(turn.Data), TSUnixMicros: turn.TSUnixMicros}}, nil
}

func (s *cappedSession) Close() error {
	if s.err != nil {
		return nil
	}
	if s.closed.CompareAndSwap(false, true) {
		s.active.Add(-1)
	}
	return nil
}

func TestPushFlowsClosesSequentialConnectionsPastSessionLimit(t *testing.T) {
	var active, peak atomic.Int64
	newCapped := func(decoders.ConnMeta) decoders.Session {
		cur := active.Add(1)
		if cur > int64(remote.MaxSessions) {
			active.Add(-1)
			return &cappedSession{err: fmt.Errorf("decoder session limit %d reached", remote.MaxSessions)}
		}
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		return &cappedSession{active: &active}
	}
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{
		{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "capped",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}}},
			},
			NewSession: newCapped,
		},
		{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "capped",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
				WsFrames:  []string{"binary"},
				Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}}},
			},
			NewSession: newCapped,
		},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ing := NewIngest(st, obj, "", newLiveHub(), true, false)

	const total = remote.MaxSessions + 8
	const batchSize = 64
	// Exercise multi-batch open -> frame -> close first, then chunked batches so the
	// >1024 regression stays fast under -race.
	for n := 0; n < 3; n++ {
		tcpID := fmt.Sprintf("tcp-%d", n)
		tcpFlow := pushedTCP(tcpID, "fake.test", "203.0.113.1:443", map[string]string{tlsSNIKey: "fake.test"})
		if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
			{SessionId: sid, Flows: []*trafficv1.Flow{tcpFlow}},
			{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(tcpID, "binary", "ok\n", int64(n+1), true)}},
			{SessionId: sid, Flows: []*trafficv1.Flow{tcpFlow}, ClosedFlowIds: []string{tcpID}},
		}}); err != nil {
			t.Fatalf("tcp %d PushFlows: %v", n, err)
		}

		wsID := fmt.Sprintf("ws-%d", n)
		wsFlow := &trafficv1.Flow{
			Id: wsID, Protocol: "HTTP/1.1", Authority: "fake.test", Path: "/ws",
			DstAddr: "203.0.113.1:443", HasMessages: true,
			Metadata: map[string]string{tlsSNIKey: "fake.test"},
		}
		if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
			{SessionId: sid, Flows: []*trafficv1.Flow{wsFlow}},
			{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(wsID, "binary", "ok", int64(n+1), true)}},
			{SessionId: sid, Flows: []*trafficv1.Flow{wsFlow}, ClosedFlowIds: []string{wsID}},
		}}); err != nil {
			t.Fatalf("ws %d PushFlows: %v", n, err)
		}
	}
	for base := 3; base < total; base += batchSize {
		end := min(base+batchSize, total)
		batch := &trafficv1.FlowBatch{SessionId: sid}
		for n := base; n < end; n++ {
			tcpID := fmt.Sprintf("tcp-%d", n)
			wsID := fmt.Sprintf("ws-%d", n)
			batch.Flows = append(batch.Flows,
				pushedTCP(tcpID, "fake.test", "203.0.113.1:443", map[string]string{tlsSNIKey: "fake.test"}),
				&trafficv1.Flow{
					Id: wsID, Protocol: "HTTP/1.1", Authority: "fake.test", Path: "/ws",
					DstAddr: "203.0.113.1:443", HasMessages: true,
					Metadata: map[string]string{tlsSNIKey: "fake.test"},
				},
			)
			batch.Messages = append(batch.Messages,
				pushPipelineMessage(tcpID, "binary", "ok\n", int64(n+1), true),
				pushPipelineMessage(wsID, "binary", "ok", int64(n+1), true),
			)
			batch.ClosedFlowIds = append(batch.ClosedFlowIds, tcpID, wsID)
		}
		if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
			t.Fatalf("batch %d..%d PushFlows: %v", base, end, err)
		}
	}

	if got := active.Load(); got != 0 {
		t.Fatalf("active decoder sessions before CloseSession = %d, want 0", got)
	}
	if got := peak.Load(); got > int64(2*batchSize) {
		t.Fatalf("peak concurrent decoder sessions = %d, want <= %d", got, 2*batchSize)
	}
	ing.tcpDecMu.Lock()
	tcpRemaining := len(ing.tcpStates)
	ing.tcpDecMu.Unlock()
	ing.wsDecMu.Lock()
	wsRemaining := len(ing.wsStates)
	ing.wsDecMu.Unlock()
	if tcpRemaining != 0 || wsRemaining != 0 {
		t.Fatalf("remaining pushed states before CloseSession: tcp=%d ws=%d, want 0/0", tcpRemaining, wsRemaining)
	}
	undecoded, err := st.ListUndecoded(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if len(undecoded) != 0 {
		t.Fatalf("unexpected undecoded failures: %+v", undecoded)
	}
	lastTCP, err := st.GetFlow(ctx, sid, fmt.Sprintf("tcp-%d", total-1))
	if err != nil || lastTCP.Protocol != "CAPPED" {
		t.Fatalf("last tcp flow = %+v err=%v, want protocol CAPPED", lastTCP, err)
	}
}

func TestPushFlowsFlushesBufferedServerFirstOnClose(t *testing.T) {
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{
		{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "prefixed",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match: []*trafficv1.DecoderMatchRules{{
					Combine: trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
					Host:    []string{"fake.test"},
					Prefix:  []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC")}},
				}},
			},
			NewSession: func(decoders.ConnMeta) decoders.Session { return &lineSession{bufs: map[bool][]byte{}} },
		},
		{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "prefixed",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
				WsFrames:  []string{"binary"},
				Match: []*trafficv1.DecoderMatchRules{{
					Combine: trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
					Host:    []string{"fake.test"},
					Prefix:  []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC")}},
				}},
			},
			NewSession: func(decoders.ConnMeta) decoders.Session { return &lineSession{bufs: map[bool][]byte{}} },
		},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ing := NewIngest(st, obj, "", newLiveHub(), true, false)

	tcpFlow := pushedTCP("srv-tcp", "fake.test", "203.0.113.1:443", map[string]string{tlsSNIKey: "fake.test"})
	wsFlow := &trafficv1.Flow{
		Id: "srv-ws", Protocol: "HTTP/1.1", Authority: "fake.test", Path: "/ws",
		DstAddr: "203.0.113.1:443", HasMessages: true,
		Metadata: map[string]string{tlsSNIKey: "fake.test"},
	}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{tcpFlow, wsFlow}},
		{SessionId: sid, Messages: []*trafficv1.Message{
			pushPipelineMessage("srv-tcp", "binary", "server-hello\n", 10, false),
			pushPipelineMessage("srv-ws", "binary", "server-ws\n", 11, false),
		}},
	}}); err != nil {
		t.Fatal(err)
	}
	// While open, server-first frames wait for client bytes so they are not persisted yet.
	for _, id := range []string{"srv-tcp", "srv-ws"} {
		msgs, err := st.ListMessages(ctx, sid, id)
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) != 0 {
			t.Fatalf("%s messages before close = %d, want 0", id, len(msgs))
		}
	}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{tcpFlow, wsFlow}, ClosedFlowIds: []string{"srv-tcp", "srv-ws"}},
	}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, want string
	}{
		{"srv-tcp", "server-hello\n"},
		{"srv-ws", "server-ws\n"},
	} {
		msgs, err := st.ListMessages(ctx, sid, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) != 1 || string(msgs[0].Payload.GetInline()) != tc.want {
			t.Fatalf("%s messages after close = %+v, want 1 message %q", tc.id, msgs, tc.want)
		}
	}
}

func TestHiddenOutcomeTCPFlowsNeverMatchDecoders(t *testing.T) {
	calls, opens := 0, 0
	installPushedRegistration(t, decoders.RemoteRegistration{
		Descriptor: &trafficv1.DecoderDescriptor{
			Name:      "hostmatch",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}, NeedsRpc: true}},
		},
		MatchRPC:   func(decoders.ConnMeta) bool { calls++; return true },
		NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &lineSession{bufs: map[bool][]byte{}} },
	})

	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ing := NewIngest(st, obj, "", newLiveHub(), true, false)

	cases := []struct {
		id         string
		outcome    string
		errMsg     string
		closeBatch bool
	}{
		{"conn-tls-rejected", "tls_rejected", "client rejected the TLS handshake (certificate pinned?): alert", false},
		{"conn-upstream-tls", "upstream_tls_failed", "upstream TLS handshake failed: self-signed cert", true},
		{"conn-no-request", "no_request", "connection closed before any request", false},
	}

	for _, tc := range cases {
		pf := &trafficv1.Flow{
			Id:       tc.id,
			Protocol: "TCP",
			Authority: "fake.test",
			DstAddr:  "203.0.113.1:443",
			Error:    tc.errMsg,
			Metadata: map[string]string{
				tlsSNIKey:         "fake.test",
				hostnameSourceKey: "sni",
				connOutcomeKey:    tc.outcome,
			},
		}
		batch := &trafficv1.FlowBatch{SessionId: sid, Flows: []*trafficv1.Flow{pf}}
		if tc.closeBatch {
			batch.ClosedFlowIds = []string{tc.id}
		}
		if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
			t.Fatalf("%s PushFlows: %v", tc.id, err)
		}
	}

	// Hidden-outcome flows should not be enrolled in tcpStates at all.
	ing.tcpDecMu.Lock()
	enrolled := len(ing.tcpStates)
	ing.tcpDecMu.Unlock()
	if enrolled != 0 {
		t.Fatalf("tcpStates count after hidden-outcome pushes = %d, want 0", enrolled)
	}

	started := pushedTCP("conn-start-then-fail", "fake.test", "203.0.113.1:443", map[string]string{
		tlsSNIKey:         "fake.test",
		hostnameSourceKey: "sni",
		connOutcomeKey:    "tcp_passthrough",
	})
	failed := pushedTCP("conn-start-then-fail", "fake.test", "203.0.113.1:443", map[string]string{
		tlsSNIKey:         "fake.test",
		hostnameSourceKey: "sni",
		connOutcomeKey:    "upstream_tls_failed",
	})
	failed.Error = "upstream TLS handshake failed: bad cert"
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{started}},
		{SessionId: sid, Flows: []*trafficv1.Flow{failed}, ClosedFlowIds: []string{failed.Id}},
	}}); err != nil {
		t.Fatalf("start-then-fail PushFlows: %v", err)
	}

	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}

	if calls != 0 || opens != 0 {
		t.Fatalf("hidden-outcome flows triggered decoder: match calls=%d session opens=%d", calls, opens)
	}

	checks := append(cases, struct {
		id         string
		outcome    string
		errMsg     string
		closeBatch bool
	}{failed.Id, "upstream_tls_failed", failed.Error, true})

	for _, tc := range checks {
		got, err := st.GetFlow(ctx, sid, tc.id)
		if err != nil {
			t.Fatalf("GetFlow(%s): %v", tc.id, err)
		}
		if got.GetProtocol() != "TCP" {
			t.Errorf("%s protocol = %q, want TCP", tc.id, got.GetProtocol())
		}
		if got.GetMetadata()[connOutcomeKey] != tc.outcome {
			t.Errorf("%s conn.outcome = %q, want %q", tc.id, got.GetMetadata()[connOutcomeKey], tc.outcome)
		}
		if got.GetHiddenReason() != tc.outcome {
			t.Errorf("%s hidden_reason = %q, want %q", tc.id, got.GetHiddenReason(), tc.outcome)
		}
		if got.GetError() != tc.errMsg {
			t.Errorf("%s error = %q, want %q", tc.id, got.GetError(), tc.errMsg)
		}
	}
}

func TestPushedTCPBodiesPersistOnlyOnClose(t *testing.T) {
	for _, tc := range []struct {
		name         string
		closeViaFlow bool
	}{
		{"closed_flow_ids", true},
		{"close_session", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, sid := queryTestStore(t)
			defer st.Close()
			obj, err := objstore.NewFSStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			ing := NewIngest(st, obj, "", newLiveHub(), true, false)

			const flowID = "tcp-stream-prefixes"
			flow := pushedTCP(flowID, "raw.test", "203.0.113.10:9000", map[string]string{
				connOutcomeKey: "tcp_passthrough",
			})
			if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
				{SessionId: sid, Flows: []*trafficv1.Flow{flow}},
			}}); err != nil {
				t.Fatalf("open PushFlows: %v", err)
			}

			for n, chunk := range []string{"c1!", "c2!", "c3!", "c4!", "c5!"} {
				if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(flowID, "binary", chunk, int64(100+n), true)}},
				}}); err != nil {
					t.Fatalf("client push %d: %v", n, err)
				}
			}
			for n, chunk := range []string{"s1", "s2", "s3"} {
				if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(flowID, "binary", chunk, int64(200+n), false)}},
				}}); err != nil {
					t.Fatalf("server push %d: %v", n, err)
				}
			}

			const nonMessageBlobsSQL = `SELECT size FROM blobs
				WHERE sha256 NOT IN (SELECT payload_ref FROM messages WHERE payload_ref IS NOT NULL)
				  AND sha256 NOT IN (SELECT raw_ref FROM messages WHERE raw_ref IS NOT NULL)
				ORDER BY size`

			openBlobs, err := st.QuerySQL(ctx, sid, nonMessageBlobsSQL, nil, 0)
			if err != nil {
				t.Fatalf("QuerySQL blobs while open: %v", err)
			}
			if len(openBlobs.RowsJSON) != 0 {
				t.Fatalf("flow body blobs written while TCP flow still open = %v, want none", openBlobs.RowsJSON)
			}
			if _, _, err := st.GetBodyBytes(ctx, sid, flowID, false); err == nil {
				t.Fatalf("expected request body ref to stay pending while open")
			}

			if tc.closeViaFlow {
				closedFlow := pushedTCP(flowID, "raw.test", "203.0.113.10:9000", map[string]string{
					connOutcomeKey: "tcp_passthrough",
				})
				if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Flows: []*trafficv1.Flow{closedFlow}, ClosedFlowIds: []string{flowID}},
				}}); err != nil {
					t.Fatalf("close PushFlows: %v", err)
				}
			} else {
				if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
					t.Fatalf("CloseSession: %v", err)
				}
			}

			finalBlobs, err := st.QuerySQL(ctx, sid, nonMessageBlobsSQL, nil, 0)
			if err != nil {
				t.Fatalf("QuerySQL blobs after close: %v", err)
			}
			wantBlobs := []string{`{"size":6}`, `{"size":15}`}
			if !reflect.DeepEqual(finalBlobs.RowsJSON, wantBlobs) {
				t.Fatalf("flow body blob sizes after close = %v, want %v (intermediate prefixes leaked)", finalBlobs.RowsJSON, wantBlobs)
			}

			reqBody, _, err := st.GetBodyBytes(ctx, sid, flowID, false)
			if err != nil {
				t.Fatalf("GetBodyBytes request: %v", err)
			}
			if string(reqBody) != "c1!c2!c3!c4!c5!" {
				t.Fatalf("request body = %q, want %q", reqBody, "c1!c2!c3!c4!c5!")
			}
			respBody, _, err := st.GetBodyBytes(ctx, sid, flowID, true)
			if err != nil {
				t.Fatalf("GetBodyBytes response: %v", err)
			}
			if string(respBody) != "s1s2s3" {
				t.Fatalf("response body = %q, want %q", respBody, "s1s2s3")
			}
		})
	}
}

func TestPushedDecoderStateIsolatedAcrossSessions(t *testing.T) {
	var tcpSessions, wsSessions []*pushedPipelineSession
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{
		{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "iso",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}}},
			},
			NewSession: func(decoders.ConnMeta) decoders.Session {
				s := &pushedPipelineSession{}
				tcpSessions = append(tcpSessions, s)
				return s
			},
		},
		{
			Descriptor: &trafficv1.DecoderDescriptor{
				Name:      "iso",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
				WsFrames:  []string{"binary"},
				Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}}},
			},
			NewSession: func(decoders.ConnMeta) decoders.Session {
				s := &pushedPipelineSession{}
				wsSessions = append(wsSessions, s)
				return s
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	ctx := context.Background()
	st, _ := queryTestStore(t)
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ing := NewIngest(st, obj, "", newLiveHub(), true, false)

	hA, err := ing.OpenSession(ctx, &trafficv1.OpenSessionRequest{Label: "A", Source: "mitmproxy", Shape: trafficv1.SourceShape_SOURCE_SHAPE_FLOWS})
	if err != nil {
		t.Fatal(err)
	}
	hB, err := ing.OpenSession(ctx, &trafficv1.OpenSessionRequest{Label: "B", Source: "mitmproxy", Shape: trafficv1.SourceShape_SOURCE_SHAPE_FLOWS})
	if err != nil {
		t.Fatal(err)
	}
	sidA, sidB := hA.GetSessionId(), hB.GetSessionId()

	const tcpID, wsID = "shared-tcp", "shared-ws"
	newTCP := func() *trafficv1.Flow {
		return pushedTCP(tcpID, "fake.test", "203.0.113.1:443", map[string]string{tlsSNIKey: "fake.test"})
	}
	newWS := func() *trafficv1.Flow {
		return &trafficv1.Flow{
			Id: wsID, Protocol: "HTTP/1.1", Authority: "fake.test", Path: "/ws",
			DstAddr: "203.0.113.1:443", HasMessages: true,
			Metadata: map[string]string{tlsSNIKey: "fake.test"},
		}
	}
	push := func(batch *trafficv1.FlowBatch) {
		t.Helper()
		if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
			t.Fatalf("PushFlows(%s): %v", batch.GetSessionId(), err)
		}
	}

	push(&trafficv1.FlowBatch{SessionId: sidA, Flows: []*trafficv1.Flow{newTCP(), newWS()}})
	push(&trafficv1.FlowBatch{SessionId: sidB, Flows: []*trafficv1.Flow{newTCP(), newWS()}})
	push(&trafficv1.FlowBatch{SessionId: sidA, Messages: []*trafficv1.Message{
		pushPipelineMessage(tcpID, "binary", "A1", 10, true),
		pushPipelineMessage(wsID, "binary", "WA1", 11, true),
	}})
	push(&trafficv1.FlowBatch{SessionId: sidB, Messages: []*trafficv1.Message{
		pushPipelineMessage(tcpID, "binary", "B1", 20, true),
		pushPipelineMessage(wsID, "binary", "WB1", 21, true),
	}})

	if len(tcpSessions) != 2 || len(wsSessions) != 2 {
		t.Fatalf("opened sessions tcp=%d ws=%d, want 2/2", len(tcpSessions), len(wsSessions))
	}

	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sidA}); err != nil {
		t.Fatalf("CloseSession(A): %v", err)
	}
	if tcpSessions[0].closed != 1 || wsSessions[0].closed != 1 {
		t.Fatalf("session A decoder closes tcp=%d ws=%d, want 1/1", tcpSessions[0].closed, wsSessions[0].closed)
	}
	if tcpSessions[1].closed != 0 || wsSessions[1].closed != 0 {
		t.Fatalf("session B decoder closed prematurely: tcp=%d ws=%d", tcpSessions[1].closed, wsSessions[1].closed)
	}

	push(&trafficv1.FlowBatch{SessionId: sidB, Messages: []*trafficv1.Message{
		pushPipelineMessage(tcpID, "binary", "B2", 30, true),
		pushPipelineMessage(wsID, "binary", "WB2", 31, true),
	}})
	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sidB}); err != nil {
		t.Fatalf("CloseSession(B): %v", err)
	}
	if tcpSessions[1].closed != 1 || wsSessions[1].closed != 1 {
		t.Fatalf("session B decoder closes tcp=%d ws=%d, want 1/1", tcpSessions[1].closed, wsSessions[1].closed)
	}
	if len(ing.tcpStates) != 0 || len(ing.wsStates) != 0 {
		t.Fatalf("remaining states tcp=%d ws=%d, want 0/0", len(ing.tcpStates), len(ing.wsStates))
	}

	check := func(sid, flowID, wantBody string, wantMsgs []string) {
		t.Helper()
		body, _, err := st.GetBodyBytes(ctx, sid, flowID, false)
		if err != nil || string(body) != wantBody {
			t.Fatalf("session %s flow %s body = %q (err=%v), want %q", sid, flowID, body, err, wantBody)
		}
		msgs, err := st.ListMessages(ctx, sid, flowID)
		if err != nil {
			t.Fatalf("ListMessages(%s, %s): %v", sid, flowID, err)
		}
		var got []string
		for _, m := range msgs {
			got = append(got, string(m.GetPayload().GetInline()))
		}
		if !reflect.DeepEqual(got, wantMsgs) {
			t.Fatalf("session %s flow %s msgs = %q, want %q", sid, flowID, got, wantMsgs)
		}
	}
	check(sidA, tcpID, "A1", []string{"D:A1"})
	check(sidB, tcpID, "B1B2", []string{"D:B1", "D:B2"})
	check(sidA, wsID, "WA1", []string{"D:WA1"})
	check(sidB, wsID, "WB1WB2", []string{"D:WB1", "D:WB2"})
}

func TestPushedUDPFlowsDoNotReachWebSocketDecoders(t *testing.T) {
	sess := &pushedPipelineSession{}
	var meta decoders.ConnMeta
	installPushedPipeline(t, trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, sess, &meta, false)

	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ing := NewIngest(st, obj, "", newLiveHub(), true, false)

	udpFlow := &trafficv1.Flow{
		Id:          "udp-1",
		Protocol:    "UDP",
		Authority:   "198.51.100.20:3478",
		SrcAddr:     "192.0.2.1:5000",
		DstAddr:     "198.51.100.20:3478",
		HasMessages: true,
		Metadata:    map[string]string{connOutcomeKey: "udp_undecoded"},
	}
	wsFlow := &trafficv1.Flow{
		Id:          "ws-1",
		Protocol:    "HTTP/1.1",
		Authority:   "ws.example.test",
		Path:        "/socket",
		Status:      101,
		SrcAddr:     "192.0.2.1:5001",
		DstAddr:     "198.51.100.20:443",
		HasMessages: true,
	}

	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{udpFlow, wsFlow}},
		{SessionId: sid, Messages: []*trafficv1.Message{
			pushPipelineMessage(udpFlow.Id, "binary", "MAGIC!udp", 10, true),
			pushPipelineMessage(wsFlow.Id, "binary", "MAGIC!ws", 20, true),
		}},
		{SessionId: sid, ClosedFlowIds: []string{udpFlow.Id, wsFlow.Id}},
	}}); err != nil {
		t.Fatalf("PushFlows: %v", err)
	}

	if len(sess.turns) != 1 || string(sess.turns[0].Data) != "MAGIC!ws" {
		t.Fatalf("WS decoder turns = %+v, want only the upgraded WS payload", sess.turns)
	}

	udpMsgs, err := st.ListMessages(ctx, sid, udpFlow.Id)
	if err != nil {
		t.Fatalf("ListMessages(udp): %v", err)
	}
	if len(udpMsgs) != 1 || string(udpMsgs[0].GetPayload().GetInline()) != "MAGIC!udp" || udpMsgs[0].GetMetadata()["pipeline.field"] != "" {
		t.Fatalf("UDP messages = %+v, want raw undecoded payload", udpMsgs)
	}

	wsMsgs, err := st.ListMessages(ctx, sid, wsFlow.Id)
	if err != nil {
		t.Fatalf("ListMessages(ws): %v", err)
	}
	if len(wsMsgs) != 1 || string(wsMsgs[0].GetPayload().GetInline()) != "D:MAGIC!ws" || wsMsgs[0].GetMetadata()["pipeline.field"] != "kept" {
		t.Fatalf("Messages on the WebSocket Flow = %+v, want decoded payload", wsMsgs)
	}
}

func TestPushedWSBodiesPersistOnlyOnClose(t *testing.T) {
	for _, tc := range []struct {
		name         string
		closeViaFlow bool
	}{
		{"closed_flow_ids", true},
		{"close_session", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &pushedPipelineSession{}
			var meta decoders.ConnMeta
			installPushedPipeline(t, trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, sess, &meta, false)

			ctx := context.Background()
			st, sid := queryTestStore(t)
			defer st.Close()
			obj, err := objstore.NewFSStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			ing := NewIngest(st, obj, "", newLiveHub(), true, false)

			const flowID = "ws-stream-prefixes"
			flow := &trafficv1.Flow{
				Id:          flowID,
				Protocol:    "HTTP/1.1",
				Authority:   "ws.example.test",
				Path:        "/socket",
				Status:      101,
				SrcAddr:     "192.0.2.1:5000",
				DstAddr:     "203.0.113.10:443",
				HasMessages: true,
			}
			if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
				{SessionId: sid, Flows: []*trafficv1.Flow{flow}},
			}}); err != nil {
				t.Fatalf("open PushFlows: %v", err)
			}

			clientFrames := []string{"MAGIC!c1", "c2!", "c3!", "c4!"}
			for n, chunk := range clientFrames {
				if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(flowID, "binary", chunk, int64(100+n), true)}},
				}}); err != nil {
					t.Fatalf("client push %d: %v", n, err)
				}
			}
			serverFrames := []string{"s1", "s2", "s3"}
			for n, chunk := range serverFrames {
				if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(flowID, "binary", chunk, int64(200+n), false)}},
				}}); err != nil {
					t.Fatalf("server push %d: %v", n, err)
				}
			}

			const nonMessageBlobsSQL = `SELECT size FROM blobs
				WHERE sha256 NOT IN (SELECT payload_ref FROM messages WHERE payload_ref IS NOT NULL)
				  AND sha256 NOT IN (SELECT raw_ref FROM messages WHERE raw_ref IS NOT NULL)
				ORDER BY size`

			openBlobs, err := st.QuerySQL(ctx, sid, nonMessageBlobsSQL, nil, 0)
			if err != nil {
				t.Fatalf("QuerySQL blobs while open: %v", err)
			}
			if len(openBlobs.RowsJSON) != 0 {
				t.Fatalf("flow body blobs written while WS flow still open = %v, want none", openBlobs.RowsJSON)
			}
			if _, _, err := st.GetBodyBytes(ctx, sid, flowID, false); err == nil {
				t.Fatalf("expected WS request body ref to stay pending while open")
			}

			if tc.closeViaFlow {
				closedFlow := &trafficv1.Flow{
					Id:          flowID,
					Protocol:    "HTTP/1.1",
					Authority:   "ws.example.test",
					Path:        "/socket",
					Status:      101,
					SrcAddr:     "192.0.2.1:5000",
					DstAddr:     "203.0.113.10:443",
					HasMessages: true,
				}
				if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Flows: []*trafficv1.Flow{closedFlow}, ClosedFlowIds: []string{flowID}},
				}}); err != nil {
					t.Fatalf("close PushFlows: %v", err)
				}
			} else {
				if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
					t.Fatalf("CloseSession: %v", err)
				}
			}

			finalBlobs, err := st.QuerySQL(ctx, sid, nonMessageBlobsSQL, nil, 0)
			if err != nil {
				t.Fatalf("QuerySQL blobs after close: %v", err)
			}
			wantBlobs := []string{`{"size":6}`, `{"size":17}`}
			if !reflect.DeepEqual(finalBlobs.RowsJSON, wantBlobs) {
				t.Fatalf("flow body blob sizes after close = %v, want %v (intermediate prefixes leaked)", finalBlobs.RowsJSON, wantBlobs)
			}

			reqBody, _, err := st.GetBodyBytes(ctx, sid, flowID, false)
			if err != nil {
				t.Fatalf("GetBodyBytes request: %v", err)
			}
			if string(reqBody) != "MAGIC!c1c2!c3!c4!" {
				t.Fatalf("request body = %q, want %q", reqBody, "MAGIC!c1c2!c3!c4!")
			}
			respBody, _, err := st.GetBodyBytes(ctx, sid, flowID, true)
			if err != nil {
				t.Fatalf("GetBodyBytes response: %v", err)
			}
			if string(respBody) != "s1s2s3" {
				t.Fatalf("response body = %q, want %q", respBody, "s1s2s3")
			}
		})
	}
}

func TestPushedWSSourceErrorAndDecoderFailurePreservedOnce(t *testing.T) {
	t.Run("source_error_then_decoder_close_error", func(t *testing.T) {
		ctx := context.Background()
		st, sid := queryTestStore(t)
		defer st.Close()
		ing := &Ingest{st: st, hub: newLiveHub()}
		sess := &pushedPipelineSession{closeErr: errors.New("close failed\nstack")}
		var meta decoders.ConnMeta
		installPushedPipeline(t, trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, sess, &meta, true)

		pf := &trafficv1.Flow{
			Id: "ws-src-close", Protocol: "HTTP/1.1", Authority: "ws.test", Path: "/socket",
			HasMessages: true, Error: "connection reset by peer",
		}
		for _, batch := range []*trafficv1.FlowBatch{
			{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
			{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "text", "MAGIC!ok", 1, true)}},
			{SessionId: sid, Flows: []*trafficv1.Flow{pf}, ClosedFlowIds: []string{pf.Id}},
		} {
			if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
				t.Fatal(err)
			}
		}

		flow, err := st.GetFlow(ctx, sid, pf.Id)
		if err != nil {
			t.Fatal(err)
		}
		const want = "connection reset by peer; pushed-pipeline: close failed"
		if flow.GetError() != want {
			t.Fatalf("flow.Error = %q, want %q", flow.GetError(), want)
		}
		failures, err := st.ListUndecoded(ctx, sid)
		if err != nil || len(failures) != 0 {
			t.Fatalf("ListUndecoded = %+v, err=%v; want none for WS", failures, err)
		}
	})

	t.Run("decoder_feed_error_then_source_error_on_close", func(t *testing.T) {
		ctx := context.Background()
		st, sid := queryTestStore(t)
		defer st.Close()
		ing := &Ingest{st: st, hub: newLiveHub()}
		sess := &pushedPipelineSession{failAt: 1}
		var meta decoders.ConnMeta
		installPushedPipeline(t, trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, sess, &meta, true)

		openFlow := &trafficv1.Flow{
			Id: "ws-feed-src", Protocol: "HTTP/1.1", Authority: "ws.test", Path: "/socket",
			HasMessages: true,
		}
		closedFlow := &trafficv1.Flow{
			Id: "ws-feed-src", Protocol: "HTTP/1.1", Authority: "ws.test", Path: "/socket",
			HasMessages: true, Error: "peer reset",
		}
		for _, batch := range []*trafficv1.FlowBatch{
			{SessionId: sid, Flows: []*trafficv1.Flow{openFlow}},
			{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(openFlow.Id, "text", "MAGIC!bad", 1, true)}},
			{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(openFlow.Id, "text", "after", 2, true)}},
			{SessionId: sid, Flows: []*trafficv1.Flow{closedFlow}, ClosedFlowIds: []string{openFlow.Id}},
		} {
			if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
				t.Fatal(err)
			}
		}

		flow, err := st.GetFlow(ctx, sid, openFlow.Id)
		if err != nil {
			t.Fatal(err)
		}
		const want = "peer reset; pushed-pipeline: feed failed"
		if flow.GetError() != want {
			t.Fatalf("flow.Error = %q, want %q", flow.GetError(), want)
		}
	})
}

func TestPersistPushedDecodersTargetsOnlyTouchedFlowsUntilFinalize(t *testing.T) {
	ctx := context.Background()
	st, sid := queryTestStore(t)
	defer st.Close()
	ing := &Ingest{st: st, hub: newLiveHub()}

	tcpIdle := pushedTCP("tcp-idle", "idle.test", "192.0.2.10:443", nil)
	tcpActive := pushedTCP("tcp-active", "active.test", "192.0.2.11:443", nil)
	wsIdle := &trafficv1.Flow{Id: "ws-idle", Protocol: "HTTP/1.1", Authority: "idle.test", Path: "/ws", HasMessages: true}
	wsActive := &trafficv1.Flow{Id: "ws-active", Protocol: "HTTP/1.1", Authority: "active.test", Path: "/ws", HasMessages: true}

	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{tcpIdle, tcpActive, wsIdle, wsActive}},
	}}); err != nil {
		t.Fatal(err)
	}

	// Mark idle flows dirty manually; a batch touching only tcpActive/wsActive must not
	// scan or clear unrelated idle states.
	ing.tcpDecMu.Lock()
	ing.tcpStates[pushFlowKey{sid: sid, flowID: tcpIdle.Id}].dirty = true
	ing.tcpDecMu.Unlock()
	ing.wsDecMu.Lock()
	ing.wsStates[pushFlowKey{sid: sid, flowID: wsIdle.Id}].dirty = true
	ing.wsDecMu.Unlock()

	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{
			SessionId: sid,
			Messages: []*trafficv1.Message{
				pushPipelineMessage(tcpActive.Id, "binary", "ping", 10, true),
				pushPipelineMessage(wsActive.Id, "text", "hello", 20, true),
			},
			ClosedFlowIds: []string{tcpActive.Id, wsActive.Id},
		},
	}}); err != nil {
		t.Fatal(err)
	}

	ing.tcpDecMu.Lock()
	_, activeTCPOk := ing.tcpStates[pushFlowKey{sid: sid, flowID: tcpActive.Id}]
	idleTCPDirty := ing.tcpStates[pushFlowKey{sid: sid, flowID: tcpIdle.Id}].dirty
	ing.tcpDecMu.Unlock()
	ing.wsDecMu.Lock()
	_, activeWSOk := ing.wsStates[pushFlowKey{sid: sid, flowID: wsActive.Id}]
	idleWSDirty := ing.wsStates[pushFlowKey{sid: sid, flowID: wsIdle.Id}].dirty
	ing.wsDecMu.Unlock()

	if activeTCPOk || activeWSOk {
		t.Fatalf("closed flows still present in maps: tcp=%v ws=%v", activeTCPOk, activeWSOk)
	}
	if !idleTCPDirty || !idleWSDirty {
		t.Fatalf("batch scanned unrelated idle flows: tcpDirty=%v wsDirty=%v", idleTCPDirty, idleWSDirty)
	}

	// Session finalization detaches and closes remaining idle flows.
	if err := closePushedDecoders(ctx, ing, sid, ing.pushAnalyses[sid]); err != nil {
		t.Fatal(err)
	}
	ing.tcpDecMu.Lock()
	tcpLeft := len(ing.tcpStates)
	ing.tcpDecMu.Unlock()
	ing.wsDecMu.Lock()
	wsLeft := len(ing.wsStates)
	ing.wsDecMu.Unlock()
	if tcpLeft != 0 || wsLeft != 0 {
		t.Fatalf("finalize left states behind: tcp=%d ws=%d", tcpLeft, wsLeft)
	}
}

type signalingBlockingSession struct {
	feedStarted  chan struct{}
	feedRelease  chan struct{}
	closeStarted chan struct{}
	closeRelease chan struct{}
}

func (s *signalingBlockingSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	if s.feedStarted != nil {
		select {
		case s.feedStarted <- struct{}{}:
		default:
		}
	}
	if s.feedRelease != nil {
		<-s.feedRelease
	}
	return []decoders.Message{{FromClient: turn.FromClient, Payload: append([]byte("D:"), turn.Data...), TSUnixMicros: turn.TSUnixMicros}}, nil
}

func (s *signalingBlockingSession) Close() error {
	if s.closeStarted != nil {
		select {
		case s.closeStarted <- struct{}{}:
		default:
		}
	}
	if s.closeRelease != nil {
		<-s.closeRelease
	}
	return nil
}

func TestSlowDecoderDoesNotBlockUnrelatedSession(t *testing.T) {
	transports := []struct {
		name      string
		transport trafficv1.DecoderTransport
		makeFlow  func(id, host string) *trafficv1.Flow
	}{
		{
			name:      "tcp",
			transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			makeFlow: func(id, host string) *trafficv1.Flow {
				return pushedTCP(id, host, "192.0.2.44:443", map[string]string{tlsSNIKey: host})
			},
		},
		{
			name:      "ws",
			transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			makeFlow: func(id, host string) *trafficv1.Flow {
				return &trafficv1.Flow{Id: id, Protocol: "HTTP/1.1", Authority: host, Path: "/ws", HasMessages: true}
			},
		},
	}
	for _, tc := range transports {
		for _, mode := range []string{"feed", "close"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				ctx := context.Background()
				env := newPushErrorTestEnv(t, "sess-slow", "sess-raw")
				ing, st := env.ing, env.st

				started := make(chan struct{}, 1)
				releaseCh := make(chan struct{})
				var releaseOnce sync.Once
				release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
				t.Cleanup(release)

				blocker := &signalingBlockingSession{}
				if mode == "feed" {
					blocker.feedStarted, blocker.feedRelease = started, releaseCh
				} else {
					blocker.closeStarted, blocker.closeRelease = started, releaseCh
				}
				desc := &trafficv1.DecoderDescriptor{
					Name:      "slow",
					Transport: tc.transport,
					Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"slow.test"}}},
				}
				if tc.transport == trafficv1.DecoderTransport_DECODER_TRANSPORT_WS {
					desc.WsFrames = []string{"binary"}
				}
				installPushedDecoder(t, desc, func(decoders.ConnMeta) decoders.Session { return blocker })

				slowFlow := tc.makeFlow("slow-flow", "slow.test")
				rawFlow := tc.makeFlow("raw-flow", "raw.test")
				slowBatches := []*trafficv1.FlowBatch{
					{SessionId: "sess-slow", Flows: []*trafficv1.Flow{slowFlow}},
					{SessionId: "sess-slow", Messages: []*trafficv1.Message{pushPipelineMessage(slowFlow.Id, "binary", "slow-msg", 10, true)}},
				}

				blockedDone := make(chan error, 1)
				if mode == "feed" {
					go func() {
						blockedDone <- ing.PushFlows(&fakePushStream{ctx: ctx, batches: slowBatches})
					}()
				} else {
					if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: slowBatches}); err != nil {
						t.Fatalf("push slow session: %v", err)
					}
					go func() {
						_, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: "sess-slow"})
						blockedDone <- err
					}()
				}

				select {
				case <-started:
				case <-time.After(3 * time.Second):
					t.Fatalf("slow decoder never entered %s", mode)
				}

				if mode == "close" {
					lateErr := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
						{SessionId: "sess-slow", Messages: []*trafficv1.Message{pushPipelineMessage(slowFlow.Id, "binary", "late", 15, true)}},
					}})
					if status.Code(lateErr) != codes.FailedPrecondition {
						t.Fatalf("late push during CloseSession = %v, want FailedPrecondition", lateErr)
					}
				}

				rawDone := make(chan error, 1)
				go func() {
					if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
						{SessionId: "sess-raw", Flows: []*trafficv1.Flow{rawFlow}},
						{SessionId: "sess-raw", Messages: []*trafficv1.Message{pushPipelineMessage(rawFlow.Id, "binary", "fast-raw", 20, true)}, ClosedFlowIds: []string{rawFlow.Id}},
					}}); err != nil {
						rawDone <- err
						return
					}
					_, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: "sess-raw"})
					rawDone <- err
				}()

				select {
				case err := <-rawDone:
					if err != nil {
						t.Fatalf("unrelated raw session failed while slow decoder blocked in %s: %v", mode, err)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("unrelated raw session blocked behind slow %s", mode)
				}

				msgs, err := st.ListMessages(ctx, "sess-raw", rawFlow.Id)
				if err != nil || len(msgs) != 1 || string(msgs[0].GetPayload().GetInline()) != "fast-raw" {
					t.Fatalf("raw session messages = %+v, err=%v", msgs, err)
				}

				release()
				select {
				case err := <-blockedDone:
					if err != nil {
						t.Fatalf("slow %s failed after unblock: %v", mode, err)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("slow %s did not finish after unblock", mode)
				}
			})
		}
	}
}

type cancelOnCloseSession struct {
	onClose func()
}

func (s *cancelOnCloseSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	return []decoders.Message{{FromClient: turn.FromClient, Payload: append([]byte("D:"), turn.Data...), TSUnixMicros: turn.TSUnixMicros}}, nil
}

func (s *cancelOnCloseSession) Close() error {
	if s.onClose != nil {
		s.onClose()
	}
	return nil
}

func TestCloseSessionCancelDuringDecoderCloseStillFinalizes(t *testing.T) {
	for _, tc := range []struct {
		name            string
		transport       trafficv1.DecoderTransport
		makeFlow        func() *trafficv1.Flow
		payload         string
		wantBeforeClose int
		wantPayload     string
	}{
		{
			name:      "tcp",
			transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			makeFlow: func() *trafficv1.Flow {
				return pushedTCP("cancel-tcp", "cancel.test", "192.0.2.44:443", map[string]string{tlsSNIKey: "cancel.test"})
			},
			payload:         "hi",
			wantBeforeClose: 0, // buffered until CloseSession because PeekBytes() == 6
			wantPayload:     "D:hi",
		},
		{
			name:      "ws",
			transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			makeFlow: func() *trafficv1.Flow {
				return &trafficv1.Flow{Id: "cancel-ws", Protocol: "HTTP/1.1", Authority: "cancel.test", Path: "/ws", HasMessages: true}
			},
			payload:         "ws-final",
			wantBeforeClose: 1,
			wantPayload:     "D:ws-final",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bg := context.Background()
			env := newPushErrorTestEnv(t, "sess-cancel")
			ing, st := env.ing, env.st

			closeCtx, cancelClose := context.WithCancel(bg)
			defer cancelClose()
			var canceled atomic.Bool

			desc := &trafficv1.DecoderDescriptor{
				Name:      "cancel-close",
				Transport: tc.transport,
				Match: []*trafficv1.DecoderMatchRules{
					{Host: []string{"cancel.test"}},
					// Second prefix rule raises PeekBytes() so TCP holds the 2-byte frame until CloseSession.
					{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("123456")}}},
				},
			}
			if tc.transport == trafficv1.DecoderTransport_DECODER_TRANSPORT_WS {
				desc.WsFrames = []string{"binary"}
			}
			installPushedDecoder(t, desc, func(decoders.ConnMeta) decoders.Session {
				return &cancelOnCloseSession{
					onClose: func() {
						canceled.Store(true)
						cancelClose()
					},
				}
			})

			flow := tc.makeFlow()
			if err := ing.PushFlows(&fakePushStream{ctx: bg, batches: []*trafficv1.FlowBatch{
				{SessionId: "sess-cancel", Flows: []*trafficv1.Flow{flow}},
				{SessionId: "sess-cancel", Messages: []*trafficv1.Message{pushPipelineMessage(flow.Id, "binary", tc.payload, 10, true)}},
			}}); err != nil {
				t.Fatalf("push: %v", err)
			}

			beforeMsgs, err := st.ListMessages(bg, "sess-cancel", flow.Id)
			if err != nil || len(beforeMsgs) != tc.wantBeforeClose {
				t.Fatalf("messages before close = %d (%+v), err=%v; want %d", len(beforeMsgs), beforeMsgs, err, tc.wantBeforeClose)
			}

			summary, err := ing.CloseSession(closeCtx, &trafficv1.CloseSessionRequest{SessionId: "sess-cancel"})
			if err != nil {
				t.Fatalf("CloseSession with cancel during Close(): %v", err)
			}
			if !canceled.Load() {
				t.Fatal("decoder Close() did not run and cancel closeCtx")
			}
			if summary.GetSession().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
				t.Fatalf("returned status = %s, want CLOSED", summary.GetSession().GetStatus())
			}

			sess, err := st.GetSession(bg, "sess-cancel")
			if err != nil {
				t.Fatalf("GetSession: %v", err)
			}
			if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
				t.Fatalf("stored status = %s, want CLOSED", sess.GetStatus())
			}
			if sess.GetFlowCount() != 1 {
				t.Fatalf("stored flow_count = %d, want 1", sess.GetFlowCount())
			}
			msgs, err := st.ListMessages(bg, "sess-cancel", flow.Id)
			if err != nil || len(msgs) != 1 || string(msgs[0].GetPayload().GetInline()) != tc.wantPayload {
				t.Fatalf("stored messages = %+v, err=%v; want [%q]", msgs, err, tc.wantPayload)
			}
		})
	}
}

func TestCloseSessionCanceledBeforeLookupPreservesStatus(t *testing.T) {
	for _, tc := range []struct {
		name      string
		initial   trafficv1.SessionStatus
		markFirst bool
	}{
		{name: "errored", initial: trafficv1.SessionStatus_SESSION_STATUS_ERROR, markFirst: true},
		{name: "open", initial: trafficv1.SessionStatus_SESSION_STATUS_OPEN, markFirst: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bg := context.Background()
			env := newPushErrorTestEnv(t)
			ing, st := env.ing, env.st
			handle, err := ing.OpenSession(bg, &trafficv1.OpenSessionRequest{
				Label:  "precanceled",
				Source: "mitmproxy",
				Shape:  trafficv1.SourceShape_SOURCE_SHAPE_FLOWS,
			})
			if err != nil {
				t.Fatal(err)
			}
			sid := handle.GetSessionId()
			if tc.markFirst {
				if err := st.FinishSession(bg, sid, tc.initial, 0); err != nil {
					t.Fatal(err)
				}
			}

			canceledCtx, cancel := context.WithCancel(bg)
			cancel()

			_, err = ing.CloseSession(canceledCtx, &trafficv1.CloseSessionRequest{SessionId: sid})
			if status.Code(err) != codes.Canceled {
				t.Fatalf("CloseSession with canceled ctx = %v (code %s), want Canceled", err, status.Code(err))
			}

			sess, err := st.GetSession(bg, sid)
			if err != nil {
				t.Fatalf("GetSession: %v", err)
			}
			if sess.GetStatus() != tc.initial {
				t.Fatalf("stored status = %s, want %s", sess.GetStatus(), tc.initial)
			}
		})
	}
}

func TestWSMsgToProtoPreservesTypedEmptyPayload(t *testing.T) {
	typed := wsMsgToProto(&decode.Message{
		ID:          "m-typed",
		FlowID:      "f1",
		FromClient:  true,
		Opcode:      "frame",
		ContentType: "application/json",
		Payload:     []byte{},
	})
	if typed.GetPayload() == nil {
		t.Fatal("typed empty message got nil Payload")
	}
	if typed.GetPayload().GetContentType() != "application/json" || typed.GetPayload().GetSize() != 0 || len(typed.GetPayload().GetInline()) != 0 {
		t.Fatalf("typed empty Payload = %+v, want size=0 content_type=application/json", typed.GetPayload())
	}

	untyped := wsMsgToProto(&decode.Message{
		ID:         "m-untyped",
		FlowID:     "f1",
		FromClient: true,
		Opcode:     "binary",
		Payload:    nil,
	})
	if untyped.GetPayload() != nil {
		t.Fatalf("untyped empty Payload = %+v, want nil", untyped.GetPayload())
	}
}
