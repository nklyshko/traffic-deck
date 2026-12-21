package server

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

type pushWSSession struct{}

func (pushWSSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	return []decoders.Message{{
		FromClient: turn.FromClient,
		Payload:    append([]byte("D:"), turn.Data...),
		Raw:        append([]byte("raw:"), turn.Data...),
		Fields:     map[string]string{"pushws.op": "decoded"},
	}}, nil
}
func (pushWSSession) Close() error { return nil }

func openPushed(t *testing.T, ing *Ingest) string {
	t.Helper()
	s, err := ing.openCapture(context.Background(), flowsBeginFrame().GetBegin())
	if err != nil {
		t.Fatal(err)
	}
	return s.id
}

func sendBatch(ctx context.Context, ing *Ingest, sid string, batch *trafficv1.FlowBatch) error {
	rt := ing.hub.runtime(sid)
	if rt == nil {
		return errCaptureClosed
	}
	return rt.accept(ctx, &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Batch{Batch: batch}})
}

func sendBatches(ctx context.Context, ing *Ingest, sid string, batches []*trafficv1.FlowBatch) error {
	for _, batch := range batches {
		if err := sendBatch(ctx, ing, sid, batch); err != nil {
			return err
		}
	}
	return nil
}

// TestPushedWithMessages checks the mitmproxy push path persists WebSocket/raw-TCP
// messages carried alongside their parent flow (all connection types).
func TestPushedWithMessages(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	ing, st := env.ing, env.st
	sid := openPushed(t, ing)
	fid := uuid.NewString()
	if err := sendBatches(ctx, ing, sid, []*trafficv1.FlowBatch{
		// Batch 1: the WebSocket upgrade flow.
		{Flows: []*trafficv1.Flow{
			{Id: fid, Protocol: "HTTP/1.1", Authority: "ws.example.com", HasMessages: true},
		}},
		// Batch 2: two frames on that flow (client binary, server binary).
		{Messages: []*trafficv1.Message{
			{Id: uuid.NewString(), FlowId: fid, FromClient: true, Opcode: "binary",
				Payload: &trafficv1.Body{Size: 3, Content: &trafficv1.Body_Inline{Inline: []byte("req")}}},
			{Id: uuid.NewString(), FlowId: fid, FromClient: false, Opcode: "binary",
				Payload: &trafficv1.Body{Size: 4, Content: &trafficv1.Body_Inline{Inline: []byte("resp")}}},
		}},
	}); err != nil {
		t.Fatalf("sendBatch: %v", err)
	}
	if n, err := st.CountFlows(ctx, sid); err != nil || n != 1 {
		t.Fatalf("flow count = %d, err=%v, want 1", n, err)
	}

	msgs, err := st.ListMessages(ctx, sid, fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("persisted %d messages, want 2", len(msgs))
	}
	if string(msgs[0].GetPayload().GetInline()) != "req" || !msgs[0].GetFromClient() {
		t.Errorf("msg0 = %+v", msgs[0])
	}
	if string(msgs[1].GetPayload().GetInline()) != "resp" || msgs[1].GetFromClient() {
		t.Errorf("msg1 = %+v", msgs[1])
	}
}

func TestPushedCustomWSDecode(t *testing.T) {
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{Name: "pushws-test",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"ws.custom.test"}}}},
		func(decoders.ConnMeta) decoders.Session { return pushWSSession{} })
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	ing, st := env.ing, env.st
	sid := openPushed(t, ing)
	fid := uuid.NewString()
	if err := sendBatches(ctx, ing, sid, []*trafficv1.FlowBatch{
		{Flows: []*trafficv1.Flow{
			{Id: fid, Protocol: "HTTP/1.1", Authority: "ws.custom.test", HasMessages: true},
		}},
		{Messages: []*trafficv1.Message{
			{Id: uuid.NewString(), FlowId: fid, FromClient: true, Opcode: "binary",
				Payload: &trafficv1.Body{Size: 5, Content: &trafficv1.Body_Inline{Inline: []byte("hello")}}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	msgs, err := st.ListMessages(ctx, sid, fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1 (decoded): %+v", len(msgs), msgs)
	}
	if msgs[0].GetOpcode() != "binary" || string(msgs[0].GetPayload().GetInline()) != "D:hello" {
		t.Errorf("decoded message = %+v", msgs[0])
	}
	if got := msgs[0].GetMetadata()["pushws.op"]; got != "decoded" {
		t.Errorf("decoder field on a pushed frame = %q, want %q", got, "decoded")
	}
	if string(msgs[0].GetRaw().GetInline()) != "raw:hello" {
		t.Errorf("raw original bytes = %q, want raw:hello", msgs[0].GetRaw().GetInline())
	}
}

// TestPushedUpsertsOnRepush covers the request-then-response push: a flow pushed
// request-first (in-flight, no status) and again on response must upsert to one flow at
// its final state, not duplicate or conflict.
func TestPushedUpsertsOnRepush(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	ing, st := env.ing, env.st
	sid := openPushed(t, ing)
	fid := uuid.NewString()
	if err := sendBatches(ctx, ing, sid, []*trafficv1.FlowBatch{
		// Request seen: in-flight, no status yet.
		{Flows: []*trafficv1.Flow{{
			Id: fid, Method: "GET", Authority: "ex.com", Path: "/x", Protocol: "HTTP/1.1",
			RequestHeaders: []*trafficv1.Header{{Name: "a", Value: "1"}},
		}}},
		// Response arrives: same id, now with status + duration.
		{Flows: []*trafficv1.Flow{{
			Id: fid, Method: "GET", Authority: "ex.com", Path: "/x", Protocol: "HTTP/1.1",
			Status: 200, DurationMicros: 5000,
			RequestHeaders:  []*trafficv1.Header{{Name: "a", Value: "1"}},
			ResponseHeaders: []*trafficv1.Header{{Name: "b", Value: "2"}},
		}}},
	}); err != nil {
		t.Fatalf("sendBatch: %v", err)
	}

	flows, err := st.ListFlows(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1 (upsert, not duplicate)", len(flows))
	}
	if flows[0].GetStatus() != 200 || flows[0].GetDurationMicros() != 5000 {
		t.Errorf("final flow: status=%d dur=%d, want 200/5000", flows[0].GetStatus(), flows[0].GetDurationMicros())
	}
	full, err := st.GetFlow(ctx, sid, fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(full.GetRequestHeaders()) != 1 || len(full.GetResponseHeaders()) != 1 {
		t.Errorf("headers duplicated across pushes: req=%d resp=%d",
			len(full.GetRequestHeaders()), len(full.GetResponseHeaders()))
	}
}
