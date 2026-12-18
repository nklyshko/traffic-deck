package server

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
)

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
	m := pushedConnMeta(pf)
	if m.Transport != decoders.TCP || m.ServerIP != "2001:db8::44" || m.ServerPort != 8443 || m.ClientAddr != pf.SrcAddr || !reflect.DeepEqual(m.Names, []decoders.Name{{Name: "tls.test", Source: "sni"}, {Name: "resolved.test", Source: "dns"}}) {
		t.Fatalf("metadata %+v", m)
	}
	pf.DstAddr, pf.Authority = "unresolved.test:443", "192.0.2.44:443"
	pf.Metadata = map[string]string{hostnameSourceKey: "ip"}
	m = pushedConnMeta(pf)
	if m.ServerIP != "" || len(m.Names) != 0 || m.SNI() != "" || m.ServerPort != 443 {
		t.Fatalf("hostname became IP or IP became name: %+v", m)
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
		{SessionId: sid, Flows: []*trafficv1.Flow{pushedTCP(pf.Id, "rpc.test", pf.DstAddr, map[string]string{connOutcomeKey: "tcp_passthrough"})}},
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
	if msgs := i.decodePushedMessage(raw); len(msgs) != 1 || msgs[0] != raw {
		t.Fatal("nil session lost raw message")
	}
	aid, err := i.pushAnalysis(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if err := i.persistPushedDecoders(ctx, sid, aid, nil, true); err != nil {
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
	for _, batch := range []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "MA", 10, true)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "GIC!", 20, true)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "bad", 30, false)}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "after", 40, true)}},
	} {
		if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{batch}}); err != nil {
			t.Fatal(err)
		}
	}
	if sess.closed != 0 {
		t.Fatal("decoder closed at end of one-frame push RPC")
	}
	if string(meta.FirstClientBytes) != "MAGIC!" || len(meta.Names) != 0 || len(sess.turns) != 3 || sess.turns[0].TSUnixMicros != 10 || sess.turns[1].TSUnixMicros != 20 {
		t.Fatalf("metadata/replay %+v %+v", meta, sess.turns)
	}
	if err := ing.persistPushedDecoders(ctx, sid, ing.pushAnalyses[sid], nil, true); err != nil {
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
	pf := &trafficv1.Flow{Id: "ws-prefix", ConnectionId: "ws-conn", Protocol: "HTTP/1.1", Authority: "unrelated.test", Path: "/socket", Websocket: true, SrcAddr: "192.0.2.1:1234", DstAddr: "192.0.2.44:443"}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "ping", "control", 1, true), pushPipelineMessage(pf.Id, "text", "MAGIC!partial", 2, true)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if len(sess.turns) != 1 || sess.frames[0] != "text" || string(meta.FirstClientBytes) != "MAGIC!partial" || len(meta.Names) != 1 || meta.Names[0].Source == "sni" || sess.closed != 0 {
		t.Fatalf("WS match/feed %+v %+v", meta, sess)
	}
	if err := ing.persistPushedDecoders(ctx, sid, ing.pushAnalyses[sid], nil, true); err != nil {
		t.Fatal(err)
	}
	failures, err := st.ListUndecoded(ctx, sid)
	if err != nil || len(failures) != 1 || failures[0].Detail != "pushed-pipeline: close failed" {
		t.Fatalf("failure %+v %v", failures, err)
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

	pf := &trafficv1.Flow{Id: "ws-max", ConnectionId: "ws-conn", Protocol: "HTTP/1.1", Authority: "api.oneme.ru", Path: "/websocket", Websocket: true, SrcAddr: "192.0.2.1:1234", DstAddr: "192.0.2.44:443"}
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
	if string(msgs[0].Payload.GetInline()) != "D:srv-first" || msgs[0].FromClient || string(msgs[0].Raw.GetInline()) != "srv-first" {
		t.Fatalf("decoded server-first msg = %+v", msgs[0])
	}
	if !bytes.Equal(msgs[1].Payload.GetInline(), append([]byte("D:"), initBytes...)) || !msgs[1].FromClient || !bytes.Equal(msgs[1].Raw.GetInline(), initBytes) {
		t.Fatalf("decoded client init msg = %+v", msgs[1])
	}
	if !bytes.Equal(meta.FirstClientBytes, initBytes) {
		t.Fatalf("FirstClientBytes=%x, want %x", meta.FirstClientBytes, initBytes)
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

	pf := &trafficv1.Flow{Id: "ws-srv-only", ConnectionId: "ws-conn", Protocol: "HTTP/1.1", Authority: "api.oneme.ru", Path: "/websocket", Websocket: true, SrcAddr: "192.0.2.1:1234", DstAddr: "192.0.2.44:443"}
	if err := ing.PushFlows(&fakePushStream{ctx: ctx, batches: []*trafficv1.FlowBatch{
		{SessionId: sid, Flows: []*trafficv1.Flow{pf}},
		{SessionId: sid, Messages: []*trafficv1.Message{pushPipelineMessage(pf.Id, "binary", "srv-only", 10, false)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := ing.persistPushedDecoders(ctx, sid, ing.pushAnalyses[sid], nil, true); err != nil {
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
	// Client prefix arrives split across two chunks.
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
	if err := ing.persistPushedDecoders(ctx, sid, ing.pushAnalyses[sid], nil, true); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(ctx, sid, pf.Id)
	if err != nil || len(msgs) != 1 || string(msgs[0].Payload.GetInline()) != "srv-only" || opens != 0 {
		t.Fatalf("server-only TCP close flush: msgs=%+v opens=%d err=%v", msgs, opens, err)
	}
}

func pushedTCP(id, authority, dst string, meta map[string]string) *trafficv1.Flow {
	return &trafficv1.Flow{Id: id, Protocol: "TCP", Websocket: true, Authority: authority,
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
			push(&trafficv1.FlowBatch{Flows: []*trafficv1.Flow{again}})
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
	if msgs := i.decodePushedMessage(&decode.Message{FlowID: "a", FromClient: true, Payload: []byte("hel")}); len(msgs) != 0 {
		t.Fatalf("a partial record produced %d messages", len(msgs))
	}
	if msgs := i.decodePushedMessage(&decode.Message{FlowID: "a", Payload: []byte("pong\n")}); len(msgs) != 1 || string(msgs[0].Payload) != "pong" {
		t.Fatalf("server record = %+v", msgs)
	}
	msgs := i.decodePushedMessage(&decode.Message{FlowID: "a", FromClient: true, Payload: []byte("lo\nworld\n")})
	if len(msgs) != 2 || msgs[0].Opcode != "line" || string(msgs[0].Payload) != "hello" || string(msgs[1].Payload) != "world" {
		t.Fatalf("client records = %+v", msgs)
	}

	other := pushedTCP("z", "mtalk.google.com", "142.250.1.1:5228", map[string]string{tlsSNIKey: "mtalk.google.com"})
	i.claimPushedTCP(other, "")
	if other.Protocol != "TCP" {
		t.Fatalf("unclaimed flow became %q", other.Protocol)
	}
	raw := &decode.Message{FlowID: "z", FromClient: true, Payload: []byte("x\n")}
	if msgs := i.decodePushedMessage(raw); len(msgs) != 1 || msgs[0] != raw {
		t.Fatal("an unclaimed connection's chunk was decoded")
	}
}
