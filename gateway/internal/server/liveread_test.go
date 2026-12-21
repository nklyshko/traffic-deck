package server

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

// fakeBodyStream is a minimal grpc.ServerStreamingServer[BodyChunk] accumulating payloads.
type fakeBodyStream struct {
	ctx  context.Context
	data []byte
}

func (f *fakeBodyStream) Send(c *trafficv1.BodyChunk) error {
	f.data = append(f.data, c.GetPayload()...)
	return nil
}
func (f *fakeBodyStream) Context() context.Context     { return f.ctx }
func (f *fakeBodyStream) SetHeader(metadata.MD) error  { return nil }
func (f *fakeBodyStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeBodyStream) SetTrailer(metadata.MD)       {}
func (f *fakeBodyStream) SendMsg(any) error            { return nil }
func (f *fakeBodyStream) RecvMsg(any) error            { return nil }

// liveFixture opens a store with one OPEN session registered in a live hub.
func liveFixture(t *testing.T) (*store.Store, *liveHub, *liveSession, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	sid := uuid.NewString()
	if err := st.CreateSession(ctx, store.NewSession{
		ID: sid, Label: "live", Source: "import",
		Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN, PcapBytes: 1,
	}); err != nil {
		t.Fatal(err)
	}

	hub := newLiveHub()
	ls := &liveSession{
		flows:   map[string]*trafficv1.Flow{},
		dflows:  map[string]*decode.Flow{},
		subs:    map[int]*flowSub{},
		msgSubs: map[int]chan *trafficv1.Message{},
	}
	hub.attach(sid, ls)
	return st, hub, ls, sid
}

func liveMessageFixture(t *testing.T) (*store.Store, *liveHub, *liveSession, string) {
	t.Helper()
	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	hub, sid := newLiveHub(), uuid.NewString()
	ls := newFlushSession(t, st, sid)
	hub.attach(sid, ls)
	return st, hub, ls, sid
}

type messageCommitHook struct {
	flushSink
	afterCommit func()
}

func (s messageCommitHook) InsertMessages(ctx context.Context, sid string, msgs []*decode.Message) (int, error) {
	n, err := s.flushSink.InsertMessages(ctx, sid, msgs)
	if err == nil {
		s.afterCommit()
	}
	return n, err
}

func TestListMessagesAcrossFlush(t *testing.T) {
	st, hub, ls, sid := liveMessageFixture(t)
	v := NewViewer(st, hub)
	ls.onMessage(&decode.Message{ID: "stored", FlowID: "f", TSUnixMicros: 2, FrameNumber: 2, Payload: []byte("hello")})
	check := func() {
		t.Helper()
		for filter, want := range map[string][]string{
			"":              {"early", "tie", "stored", "late"},
			"~b bye":        {"late"},
			"~comment look": {"tie"},
		} {
			if got := listIDs(t, v, sid, "f", filter); !equalStrings(got, want) {
				t.Errorf("filter %q: got %v, want %v", filter, got, want)
			}
		}
	}
	// A committed batch remains in the hub until the flusher reacquires its lock.
	ls.sink = messageCommitHook{st, func() {
		ls.onMessage(&decode.Message{ID: "late", FlowID: "f", TSUnixMicros: 3, Payload: []byte("bye")})
		ls.onMessage(&decode.Message{ID: "tie", FlowID: "f", TSUnixMicros: 2, FrameNumber: 1})
		ls.onMessage(&decode.Message{ID: "early", FlowID: "f", TSUnixMicros: 1})
		if _, err := st.AddComment(t.Context(), sid, "tie", "look here"); err != nil {
			t.Fatal(err)
		}
		check()
	}}
	if err := ls.flush(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	check()
	ls.sink = st
	if err := ls.flush(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestListMessagesLive(t *testing.T) {
	ctx := context.Background()
	st, hub, ls, sid := liveMessageFixture(t)

	fid, other := uuid.NewString(), uuid.NewString()
	mid := uuid.NewString()
	ls.publish(&trafficv1.Flow{Id: fid, Authority: "ws.example.com", HasMessages: true}, true)
	ls.publishMessage(&trafficv1.Message{
		Id: mid, FlowId: fid, Opcode: "text",
		Payload: &trafficv1.Body{Size: 2, Content: &trafficv1.Body_Inline{Inline: []byte("hi")}},
	})
	ls.publishMessage(&trafficv1.Message{Id: uuid.NewString(), FlowId: other, Opcode: "text"})
	if _, err := st.AddComment(ctx, sid, mid, "look here"); err != nil {
		t.Fatal(err)
	}

	resp, err := NewViewer(st, hub).ListMessages(ctx, &trafficv1.ListMessagesRequest{SessionId: sid, FlowId: fid})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	msgs := resp.GetMessages()
	if len(msgs) != 1 || msgs[0].GetId() != mid {
		t.Fatalf("live messages = %+v, want only flow %s's frame", msgs, fid)
	}
	if len(msgs[0].GetComments()) != 1 || msgs[0].GetComments()[0].GetBody() != "look here" {
		t.Errorf("live message comments = %+v, want one 'look here'", msgs[0].GetComments())
	}
}

// TestGetBodyLive covers the live-body outcomes: a body the hub retained is served
// whole; a flow that carries none of its body, and one with no body at all, are NotFound.
func TestGetBodyLive(t *testing.T) {
	ctx := context.Background()
	st, hub, ls, sid := liveFixture(t)

	// The hub retains the full decode flow, so even a body past the inline cap is
	// served whole.
	big := bytes.Repeat([]byte("A"), 2<<20)
	recorded := uuid.NewString()
	ls.onFlow(&decode.Flow{ID: recorded, Authority: "example.com", Method: "GET", ResponseBody: big}, true)

	// A flow that knows its body's size but carries none of the bytes: there is nothing
	// to serve, and an empty stream would read as a body that is empty.
	none := uuid.NewString()
	ls.publish(&trafficv1.Flow{
		Id: none, Authority: "example.com", Method: "GET",
		ResponseBody: &trafficv1.Body{Size: 900 << 10},
	}, true)

	// A flow with no response body at all.
	empty := uuid.NewString()
	ls.publish(&trafficv1.Flow{Id: empty, Authority: "example.com", Method: "GET"}, true)

	v := NewViewer(st, hub)
	get := func(fid string) (*fakeBodyStream, error) {
		srv := &fakeBodyStream{ctx: ctx}
		return srv, v.GetBody(&trafficv1.GetBodyRequest{SessionId: sid, FlowId: fid, Response: true}, srv)
	}

	srv, err := get(recorded)
	if err != nil {
		t.Fatalf("GetBody (live, retained): %v", err)
	}
	if !bytes.Equal(srv.data, big) {
		t.Fatalf("retained body = %d bytes, want %d whole", len(srv.data), len(big))
	}

	if _, err := get(none); status.Code(err) != codes.NotFound {
		t.Fatalf("GetBody (live, no bytes held) = %v, want NotFound", err)
	}

	if _, err := get(empty); status.Code(err) != codes.NotFound {
		t.Fatalf("GetBody (live, body-less) = %v, want NotFound", err)
	}
}

// TestGetMessageBodyLive checks that a live frame's payload and its original undecoded
// bytes are both readable before the session closes.
func TestGetMessageBodyLive(t *testing.T) {
	ctx := context.Background()
	st, hub, ls, sid := liveFixture(t)

	mid := uuid.NewString()
	ls.publishMessage(&trafficv1.Message{
		Id: mid, FlowId: uuid.NewString(), Opcode: "text",
		Payload: &trafficv1.Body{Size: 7, Content: &trafficv1.Body_Inline{Inline: []byte("decoded")}},
		Raw:     &trafficv1.Body{Size: 3, Content: &trafficv1.Body_Inline{Inline: []byte("raw")}},
	})

	v := NewViewer(st, hub)
	for _, tc := range []struct {
		name string
		raw  bool
		want string
	}{
		{"payload", false, "decoded"},
		{"raw", true, "raw"},
	} {
		srv := &fakeBodyStream{ctx: ctx}
		if err := v.GetMessageBody(&trafficv1.GetMessageBodyRequest{
			SessionId: sid, MessageId: mid, Raw: tc.raw,
		}, srv); err != nil {
			t.Fatalf("GetMessageBody (%s): %v", tc.name, err)
		}
		if string(srv.data) != tc.want {
			t.Errorf("GetMessageBody (%s) = %q, want %q", tc.name, srv.data, tc.want)
		}
	}

	err := v.GetMessageBody(&trafficv1.GetMessageBodyRequest{
		SessionId: sid, MessageId: uuid.NewString(),
	}, &fakeBodyStream{ctx: ctx})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("GetMessageBody (unknown id) = %v, want NotFound", err)
	}
}

func TestGetMessageBodyTypedEmptyPayloadAfterClose(t *testing.T) {
	ctx := context.Background()
	st, hub, ls, sid := liveFixture(t)
	aid := uuid.NewString()
	if err := st.CreateAnalysis(ctx, store.NewAnalysis{ID: aid, SessionID: sid, Engine: "live"}); err != nil {
		t.Fatal(err)
	}
	fid := uuid.NewString()
	if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{
		{ID: fid, Protocol: "TEST", HasMessages: true},
	}); err != nil {
		t.Fatal(err)
	}

	typedID, untypedID := uuid.NewString(), uuid.NewString()
	msgs := []*decode.Message{
		{ID: typedID, FlowID: fid, TSUnixMicros: 100, FromClient: true, Opcode: "frame", ContentType: "application/json", Payload: []byte{}},
		{ID: untypedID, FlowID: fid, TSUnixMicros: 200, FromClient: true, Opcode: "binary"},
	}
	for _, m := range msgs {
		ls.publishMessage(wsMsgToProto(m))
	}
	if _, err := st.InsertMessages(ctx, sid, msgs); err != nil {
		t.Fatal(err)
	}

	v := NewViewer(st, hub)
	check := func(phase string) {
		t.Helper()
		srv := &fakeBodyStream{ctx: ctx}
		if err := v.GetMessageBody(&trafficv1.GetMessageBodyRequest{
			SessionId: sid, MessageId: typedID,
		}, srv); err != nil {
			t.Fatalf("%s: GetMessageBody(typed) = %v, want nil", phase, err)
		}
		if len(srv.data) != 0 {
			t.Fatalf("%s: GetMessageBody(typed) len = %d, want 0", phase, len(srv.data))
		}
		if err := v.GetMessageBody(&trafficv1.GetMessageBodyRequest{
			SessionId: sid, MessageId: typedID, Raw: true,
		}, &fakeBodyStream{ctx: ctx}); status.Code(err) != codes.NotFound {
			t.Fatalf("%s: GetMessageBody(typed, raw) = %v, want NotFound", phase, err)
		}
		if err := v.GetMessageBody(&trafficv1.GetMessageBodyRequest{
			SessionId: sid, MessageId: untypedID,
		}, &fakeBodyStream{ctx: ctx}); status.Code(err) != codes.NotFound {
			t.Fatalf("%s: GetMessageBody(untyped) = %v, want NotFound", phase, err)
		}
	}

	check("live")
	hub.stop(sid)
	check("closed")
}

func TestQueryAndGetFlowOverlayLiveMessagesAndBodiesAfterFlush(t *testing.T) {
	ctx := context.Background()
	st, hub, ls, sid := liveMessageFixture(t)
	v := NewViewer(st, hub)

	bipID := uuid.NewString()
	bip := &decode.Flow{
		ID:           bipID,
		TSUnixMicros: 100,
		Protocol:     "BIP",
		Authority:    "176.235.29.11",
		HasMessages:  true,
		RequestBody:  []byte("<stream:stream/>"),
		ResponseBody: []byte("<stream:features/>"),
	}
	ls.onFlow(bip, true)
	bip.MessageCount++
	ls.onMessage(&decode.Message{ID: uuid.NewString(), FlowID: bipID, TSUnixMicros: 101, FromClient: true, Opcode: "bip", Payload: []byte("m1")})
	ls.onFlow(bip, false)

	// A flow flushed before its first message has zero rows in the bundle's messages table.
	wsID := uuid.NewString()
	ws := &decode.Flow{
		ID:           wsID,
		TSUnixMicros: 200,
		Protocol:     "HTTP/1.1",
		Authority:    "ws.example.test",
		Status:       101,
		HasMessages:  true,
	}
	ls.onFlow(ws, true)

	if err := ls.flush(ctx, false); err != nil {
		t.Fatalf("flush: %v", err)
	}

	// New messages and raw bytes arrive after the flush, before the next flush cycle.
	bip.RequestBody = append(bip.RequestBody, []byte("<iq/>")...)
	bip.MessageCount++
	ls.onMessage(&decode.Message{ID: uuid.NewString(), FlowID: bipID, TSUnixMicros: 102, FromClient: true, Opcode: "bip", Payload: []byte("m2")})
	ls.onFlow(bip, false)

	ws.MessageCount++
	ls.onMessage(&decode.Message{ID: uuid.NewString(), FlowID: wsID, TSUnixMicros: 201, FromClient: false, Opcode: "text", Payload: []byte("hi")})
	ls.onFlow(ws, false)

	page, err := v.QueryFlows(ctx, &trafficv1.QueryFlowsRequest{SessionId: sid, Limit: 10})
	if err != nil {
		t.Fatalf("QueryFlows: %v", err)
	}
	byID := map[string]*trafficv1.Flow{}
	for _, f := range page.GetFlows() {
		byID[f.GetId()] = f
	}
	if got := byID[bipID]; got == nil || !got.GetHasMessages() || got.GetMessageCount() != 2 {
		t.Fatalf("QueryFlows(bip) = %v, want has_messages=true count=2", got)
	}
	if got := byID[wsID]; got == nil || !got.GetHasMessages() || got.GetMessageCount() != 1 {
		t.Fatalf("QueryFlows(ws) = %v, want has_messages=true count=1", got)
	}

	gotBip, err := v.GetFlow(ctx, &trafficv1.GetFlowRequest{SessionId: sid, FlowId: bipID})
	if err != nil {
		t.Fatalf("GetFlow(bip): %v", err)
	}
	if !gotBip.GetHasMessages() || gotBip.GetMessageCount() != 2 {
		t.Fatalf("GetFlow(bip) messages = (%v, %d), want (true, 2)", gotBip.GetHasMessages(), gotBip.GetMessageCount())
	}
	if string(gotBip.GetRequestBody().GetInline()) != "<stream:stream/><iq/>" {
		t.Fatalf("GetFlow(bip) request body = %q, want live pending bytes", gotBip.GetRequestBody().GetInline())
	}
	if string(gotBip.GetResponseBody().GetInline()) != "<stream:features/>" {
		t.Fatalf("GetFlow(bip) response body = %q, want live pending bytes", gotBip.GetResponseBody().GetInline())
	}

	gotWS, err := v.GetFlow(ctx, &trafficv1.GetFlowRequest{SessionId: sid, FlowId: wsID})
	if err != nil {
		t.Fatalf("GetFlow(ws): %v", err)
	}
	if !gotWS.GetHasMessages() || gotWS.GetMessageCount() != 1 {
		t.Fatalf("GetFlow(ws) messages = (%v, %d), want (true, 1)", gotWS.GetHasMessages(), gotWS.GetMessageCount())
	}
}
