package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

// collectMsgStream captures what a StreamMessages call sends, guarded because the
// assertions read it while the stream writes from its own goroutine.
type collectMsgStream struct {
	grpc.ServerStream
	ctx    context.Context
	mu     sync.Mutex
	events []*trafficv1.MessageEvent
}

func (c *collectMsgStream) Context() context.Context { return c.ctx }
func (c *collectMsgStream) Send(ev *trafficv1.MessageEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
	return nil
}

func (c *collectMsgStream) added() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, ev := range c.events {
		if m := ev.GetMessageAdded(); m != nil {
			out = append(out, m.GetId())
		}
	}
	return out
}

func (c *collectMsgStream) hints() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ev := range c.events {
		if h := ev.GetFilterHints(); h != nil {
			return h.GetHints()
		}
	}
	return nil
}

// msgFixture stores one flow's frames in a closed session's bundle: a text frame each way
// and a binary one, with distinguishable payloads.
func msgFixture(t *testing.T) (*store.Store, string, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	sid, fid := uuid.NewString(), uuid.NewString()
	if err := st.CreateSession(ctx, store.NewSession{ID: sid}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertMessages(ctx, sid, []*decode.Message{
		{ID: "m1", FlowID: fid, FrameNumber: 1, TSUnixMicros: 1, FromClient: true,
			Opcode: "text", Payload: []byte(`{"op":"subscribe","channel":"trades"}`)},
		{ID: "m2", FlowID: fid, FrameNumber: 2, TSUnixMicros: 2, FromClient: false,
			Opcode: "text", Payload: []byte(`{"op":"ack","channel":"trades"}`)},
		{ID: "m3", FlowID: fid, FrameNumber: 3, TSUnixMicros: 3, FromClient: false,
			Opcode: "binary", Payload: []byte{0x01, 0x02}},
	}); err != nil {
		t.Fatal(err)
	}
	return st, sid, fid
}

func listIDs(t *testing.T, v *Viewer, sid, fid, expr string) []string {
	t.Helper()
	resp, err := v.ListMessages(context.Background(), &trafficv1.ListMessagesRequest{
		SessionId: sid, FlowId: fid, Filter: expr})
	if err != nil {
		t.Fatalf("ListMessages %q: %v", expr, err)
	}
	var out []string
	for _, m := range resp.GetMessages() {
		out = append(out, m.GetId())
	}
	return out
}

// A chatty WebSocket flow is tens of thousands of frames, and until now the only way to
// find one was to scroll. The frames a filter keeps are the gateway's answer, so every
// viewer gets the same one.
func TestListMessagesFilters(t *testing.T) {
	st, sid, fid := msgFixture(t)
	v := NewViewer(st, newLiveHub())

	for _, c := range []struct {
		expr string
		want []string
	}{
		{"", []string{"m1", "m2", "m3"}},
		{"~op text", []string{"m1", "m2"}},
		{"~op binary", []string{"m3"}},
		{"~from client", []string{"m1"}},
		{"~from server", []string{"m2", "m3"}},
		{"~b subscribe", []string{"m1"}},
		{"trades", []string{"m1", "m2"}}, // a bare regex matches the payload
		{"~op text ~from server", []string{"m2"}},
		{"!~op binary ~b ack", []string{"m2"}},
	} {
		if got := listIDs(t, v, sid, fid, c.expr); !equalStrings(got, c.want) {
			t.Errorf("filter %q: got %v, want %v", c.expr, got, c.want)
		}
	}
}

// A payload past the inline cap is spilled to a file and comes back as an object_ref with
// no bytes. Matching the proto's inline copy alone would silently never match exactly the
// frames big enough to be worth searching for.
func TestListMessagesMatchesASpilledPayload(t *testing.T) {
	ctx := context.Background()
	st, sid, fid := msgFixture(t)
	big := append(bytes.Repeat([]byte("A"), store.InlineBlobMax+1), []byte("needle")...)
	if _, err := st.InsertMessages(ctx, sid, []*decode.Message{
		{ID: "big", FlowID: fid, FrameNumber: 4, TSUnixMicros: 4, Opcode: "text", Payload: big},
	}); err != nil {
		t.Fatal(err)
	}
	v := NewViewer(st, newLiveHub())

	if got := listIDs(t, v, sid, fid, "~b needle"); !equalStrings(got, []string{"big"}) {
		t.Fatalf("~b needle over a spilled payload = %v, want [big]", got)
	}
}

// An annotation is filterable on a message for the same reason it is on a flow: they are
// the same record, and the message screen can annotate.
func TestListMessagesFiltersOnAnnotations(t *testing.T) {
	ctx := context.Background()
	st, sid, fid := msgFixture(t)
	if _, err := st.AddComment(ctx, sid, "m2", "look here"); err != nil {
		t.Fatal(err)
	}
	v := NewViewer(st, newLiveHub())

	if got := listIDs(t, v, sid, fid, "~comment 'look here'"); len(got) != 0 {
		t.Errorf("quotes match literally, so this should find nothing; got %v", got)
	}
	if got := listIDs(t, v, sid, fid, "~comment look"); !equalStrings(got, []string{"m2"}) {
		t.Errorf("~comment look = %v, want [m2]", got)
	}
}

// A flow term typed into the message filter is refused by name. The alternative — letting
// it fall through to a payload regex — is the quietly-wrong result the language exists to
// avoid: `~m GET` would match nothing and look like an empty timeline.
func TestMessageFilterRejectsFlowTerms(t *testing.T) {
	st, sid, fid := msgFixture(t)
	v := NewViewer(st, newLiveHub())

	_, err := v.ListMessages(context.Background(), &trafficv1.ListMessagesRequest{
		SessionId: sid, FlowId: fid, Filter: "~m GET"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ListMessages with a flow term: err = %v, want InvalidArgument", err)
	}
	if !strings.Contains(err.Error(), "~m") {
		t.Errorf("the error should name the offending term, got %v", err)
	}

	s := &collectMsgStream{ctx: context.Background()}
	err = v.StreamMessages(&trafficv1.StreamMessagesRequest{
		SessionId: sid, FlowId: fid, Filter: "~b ("}, s)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("StreamMessages with a bad regex: err = %v, want InvalidArgument", err)
	}
}

func TestListMessagesReturnsHints(t *testing.T) {
	st, sid, fid := msgFixture(t)
	v := NewViewer(st, newLiveHub())

	resp, err := v.ListMessages(context.Background(), &trafficv1.ListMessagesRequest{
		SessionId: sid, FlowId: fid, Filter: "~op text & ~from client"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetHints()) == 0 ||
		!strings.Contains(resp.GetHints()[0], "not an operator") {
		t.Fatalf("hints = %v, want a stray-operator warning", resp.GetHints())
	}
}

type backfillHookStream struct {
	*collectMsgStream
	onFrame func(string)
}

func (s *backfillHookStream) Send(ev *trafficv1.MessageEvent) error {
	if m := ev.GetMessageAdded(); m != nil {
		s.onFrame(m.GetId())
	}
	return s.collectMsgStream.Send(ev)
}

func TestStreamMessagesOverflow(t *testing.T) {
	for _, tc := range []struct {
		name         string
		other, flush bool
	}{
		{name: "unrelated", other: true},
		{name: "quiet"},
		{name: "flushAndClose", flush: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, hub, ls, sid := liveMessageFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ls.onMessage(&decode.Message{ID: "initial", FlowID: "a", Opcode: "text"})
			want := []string{"initial"}
			stream := &backfillHookStream{collectMsgStream: &collectMsgStream{ctx: ctx}}
			stream.onFrame = func(id string) {
				// A quiet flow must recover without a new publication or close waking the reader.
				if id == "wanted" && !tc.other && !tc.flush {
					ls.finish(sid, trafficv1.SessionStatus_SESSION_STATUS_CLOSED)
				}
				if id != "initial" {
					return
				}
				flow := "a"
				if tc.other {
					flow = "b"
				}
				for i := 1; i <= liveEventBuffer; i++ {
					id := fmt.Sprint(i)
					ls.onMessage(&decode.Message{ID: id, FlowID: flow, TSUnixMicros: int64(i), Opcode: "text"})
					if !tc.other {
						want = append(want, id)
					}
				}
				if tc.other {
					for _, sub := range ls.msgSubs {
						if len(sub.ch) != 0 {
							t.Fatal("unrelated frames entered the subscriber queue")
						}
					}
				}
				ls.onMessage(&decode.Message{ID: "wanted", FlowID: "a", TSUnixMicros: liveEventBuffer + 1, Opcode: "text"})
				want = append(want, "wanted")
				if tc.flush {
					ls.sink = messageCommitHook{st, func() {
						ls.onMessage(&decode.Message{ID: "skip", FlowID: "a", Opcode: "ping", TSUnixMicros: liveEventBuffer + 2})
						ls.onMessage(&decode.Message{ID: "tail", FlowID: "a", Opcode: "text", TSUnixMicros: liveEventBuffer + 3})
						want = append(want, "tail")
					}}
					if err := ls.flush(ctx, true); err != nil {
						t.Fatal(err)
					}
				}
				if tc.other || tc.flush {
					ls.finish(sid, trafficv1.SessionStatus_SESSION_STATUS_CLOSED)
					hub.remove(hub.runtime(sid))
				}
			}
			if err := NewViewer(st, hub).StreamMessages(&trafficv1.StreamMessagesRequest{SessionId: sid, FlowId: "a", Follow: true, Filter: "~op text"}, stream); err != nil {
				t.Fatal(err)
			}
			if got := stream.added(); !equalStrings(got, want) {
				t.Fatalf("got %d frames, want %d ending in %q", len(got), len(want), want[len(want)-1])
			}
			if len(stream.events) != len(want)+1 || stream.events[len(want)].GetSessionEvent().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
				t.Fatal("expected exactly one terminal event after all frames")
			}
		})
	}
}

// Backfill and live arrivals go through one predicate, so a filtered timeline stays
// filtered as it grows — otherwise a filter would hold only until the next frame.
func TestStreamMessagesFiltersBackfillAndLiveFrames(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, hub, ls, sid := liveFixture(t)
	fid := uuid.NewString()

	// One stored frame each way, already flushed to the bundle.
	if _, err := st.InsertMessages(ctx, sid, []*decode.Message{
		{ID: "stored-text", FlowID: fid, FrameNumber: 1, TSUnixMicros: 1,
			Opcode: "text", Payload: []byte("hello trades")},
		{ID: "stored-ping", FlowID: fid, FrameNumber: 2, TSUnixMicros: 2, Opcode: "ping"},
	}); err != nil {
		t.Fatal(err)
	}

	v := NewViewer(st, hub)
	s := &collectMsgStream{ctx: ctx}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = v.StreamMessages(&trafficv1.StreamMessagesRequest{
			SessionId: sid, FlowId: fid, Follow: true, Filter: "~op text"}, s)
	}()

	waitFor(t, func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return len(ls.msgSubs) > 0
	})

	ls.publishMessage(&trafficv1.Message{
		Id: "live-text", FlowId: fid, Opcode: "text",
		Payload: &trafficv1.Body{Size: 2, Content: &trafficv1.Body_Inline{Inline: []byte("xy")}}})
	ls.publishMessage(&trafficv1.Message{Id: "live-pong", FlowId: fid, Opcode: "pong"})

	waitFor(t, func() bool { return len(s.added()) == 2 })
	if got := s.added(); !equalStrings(got, []string{"stored-text", "live-text"}) {
		t.Fatalf("frames = %v, want the stored and live text frames only", got)
	}

	cancel()
	<-done
}

// A stream has no page to carry hints on, so they come as their own event — before any
// frame, since they describe the subscription a viewer is starting to draw.
func TestStreamMessagesSendsHintsFirst(t *testing.T) {
	st, sid, fid := msgFixture(t)
	v := NewViewer(st, newLiveHub())

	s := &collectMsgStream{ctx: context.Background()}
	if err := v.StreamMessages(&trafficv1.StreamMessagesRequest{
		SessionId: sid, FlowId: fid, Filter: "~op text & trades"}, s); err != nil {
		t.Fatal(err)
	}
	if h := s.hints(); len(h) == 0 || !strings.Contains(h[0], "not an operator") {
		t.Fatalf("hints = %v, want a stray-operator warning", h)
	}
	if s.events[0].GetFilterHints() == nil {
		t.Error("hints should be the first event, ahead of the frames")
	}
	// ...and the stray `&` really was matched as a payload regex, as the hint says.
	if got := s.added(); len(got) != 0 {
		t.Errorf("frames = %v, want none: no payload holds a literal `&`", got)
	}
}

func TestStreamMessagesDeliversAuthoritativeTerminalStatus(t *testing.T) {
	for _, want := range []trafficv1.SessionStatus{
		trafficv1.SessionStatus_SESSION_STATUS_CLOSED,
		trafficv1.SessionStatus_SESSION_STATUS_ERROR,
	} {
		t.Run(want.String(), func(t *testing.T) {
			env := newPushErrorTestEnv(t)
			sid := openPushed(t, env.ing)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := sendBatch(ctx, env.ing, sid, &trafficv1.FlowBatch{
				Flows: []*trafficv1.Flow{{Id: "f", Protocol: "HTTP/1.1", HasMessages: true}},
			}); err != nil {
				t.Fatal(err)
			}
			ls := env.hub.get(sid)
			s := &collectMsgStream{ctx: ctx}
			done := make(chan error, 1)
			go func() {
				done <- NewViewer(env.st, env.hub).StreamMessages(&trafficv1.StreamMessagesRequest{
					SessionId: sid, FlowId: "f", Follow: true}, s)
			}()
			waitFor(t, func() bool {
				ls.mu.Lock()
				defer ls.mu.Unlock()
				return len(ls.msgSubs) > 0
			})
			owner := env.hub.runtime(sid)
			if want == trafficv1.SessionStatus_SESSION_STATUS_ERROR {
				owner.op.Lock()
				owner.writeErr = errors.New("required write failed")
				owner.op.Unlock()
			}
			_, err := env.ing.finish(owner)
			if want == trafficv1.SessionStatus_SESSION_STATUS_ERROR {
				if status.Code(err) != codes.Internal {
					t.Fatalf("finish = %v, want Internal", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if ctx.Err() != nil {
				t.Fatal("StreamMessages waited for caller cancellation after finalization")
			}
			sess, err := env.st.GetSession(ctx, sid)
			if err != nil || sess.GetStatus() != want {
				t.Fatalf("catalog = %v, err = %v, want %v", sess, err, want)
			}
			if len(s.events) != 1 || s.events[0].GetSessionEvent().GetSessionId() != sid ||
				s.events[0].GetSessionEvent().GetStatus() != sess.GetStatus() {
				t.Fatalf("events = %v, want one terminal event matching catalog %v", s.events, sess.GetStatus())
			}
		})
	}
}

func TestStreamMessagesAfterUnregister(t *testing.T) {
	for _, want := range []trafficv1.SessionStatus{
		trafficv1.SessionStatus_SESSION_STATUS_CLOSED,
		trafficv1.SessionStatus_SESSION_STATUS_ERROR,
	} {
		t.Run(want.String(), func(t *testing.T) {
			st, sid, fid := msgFixture(t)
			hub := newLiveHub()
			hub.startPassive(sid)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := st.FinishSession(ctx, sid, want, 1); err != nil {
				t.Fatal(err)
			}
			hub.stopWithStatus(sid, want)
			for _, follow := range []bool{false, true} {
				s := &collectMsgStream{ctx: ctx}
				if err := NewViewer(st, hub).StreamMessages(&trafficv1.StreamMessagesRequest{
					SessionId: sid, FlowId: fid, Follow: follow}, s); err != nil {
					t.Fatal(err)
				}
				if got := s.added(); !equalStrings(got, []string{"m1", "m2", "m3"}) {
					t.Fatalf("follow=%v: backfill = %v", follow, got)
				}
				if !follow && len(s.events) != 3 {
					t.Fatalf("expected backfill only, got %v", s.events)
				}
				if follow && (len(s.events) != 4 || s.events[3].GetSessionEvent().GetSessionId() != sid ||
					s.events[3].GetSessionEvent().GetStatus() != want) {
					t.Fatalf("expected backfill then one terminal %v, got %v", want, s.events)
				}
			}
		})
	}
}

func TestStreamMessagesFinishedLiveInstanceBackfillsAndCompletes(t *testing.T) {
	for _, want := range []trafficv1.SessionStatus{
		trafficv1.SessionStatus_SESSION_STATUS_CLOSED,
		trafficv1.SessionStatus_SESSION_STATUS_ERROR,
	} {
		t.Run(want.String(), func(t *testing.T) {
			st, sid, fid := msgFixture(t)
			hub := newLiveHub()
			ls := hub.startPassive(sid)
			if err := st.FinishSession(context.Background(), sid, want, 0); err != nil {
				t.Fatal(err)
			}
			// A Viewer can retain the live instance between terminal publication and unregister.
			ls.finish(sid, want)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			s := &collectMsgStream{ctx: ctx}
			if err := NewViewer(st, hub).StreamMessages(&trafficv1.StreamMessagesRequest{
				SessionId: sid, FlowId: fid, Follow: true}, s); err != nil {
				t.Fatal(err)
			}
			if ctx.Err() != nil {
				t.Fatal("StreamMessages waited for caller cancellation on a finished live instance")
			}
			if got := s.added(); !equalStrings(got, []string{"m1", "m2", "m3"}) {
				t.Fatalf("backfill = %v, want [m1 m2 m3]", got)
			}
			if len(s.events) != 4 || s.events[3].GetSessionEvent().GetSessionId() != sid ||
				s.events[3].GetSessionEvent().GetStatus() != want {
				t.Fatalf("events = %v, want backfill then one terminal %v", s.events, want)
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A decoder's header fields survive the round trip through the bundle and are filterable
// by ~meta — the message-side twin of a flow's source metadata.
func TestMessageMetadataRoundTripsAndFilters(t *testing.T) {
	ctx := context.Background()
	st, sid, fid := msgFixture(t)
	if _, err := st.InsertMessages(ctx, sid, []*decode.Message{
		{ID: "d1", FlowID: fid, FrameNumber: 5, TSUnixMicros: 5, FromClient: true,
			Opcode: "Auth", Payload: []byte("{}"),
			Metadata: map[string]string{"max.cmd": "Request(0)", "max.seq": "17"}},
		{ID: "d2", FlowID: fid, FrameNumber: 6, TSUnixMicros: 6, Opcode: "Auth",
			Payload:  []byte("{}"),
			Metadata: map[string]string{"max.cmd": "Response(1)", "max.seq": "17"}},
	}); err != nil {
		t.Fatal(err)
	}
	v := NewViewer(st, newLiveHub())

	resp, err := v.ListMessages(ctx, &trafficv1.ListMessagesRequest{
		SessionId: sid, FlowId: fid, Filter: "~meta max.seq=^17$"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetMessages()) != 2 {
		t.Fatalf("~meta max.seq=^17$ matched %d frames, want 2", len(resp.GetMessages()))
	}
	if got := resp.GetMessages()[0].GetMetadata()["max.cmd"]; got != "Request(0)" {
		t.Errorf("metadata did not round-trip through the bundle: %v",
			resp.GetMessages()[0].GetMetadata())
	}
	if got := listIDs(t, v, sid, fid, "~meta max.cmd=Response"); !equalStrings(got, []string{"d2"}) {
		t.Errorf("~meta max.cmd=Response = %v, want [d2]", got)
	}
	// The fixture's own frames carry no fields at all, and must not match a key term.
	if got := listIDs(t, v, sid, fid, "~meta max.cmd"); !equalStrings(got, []string{"d1", "d2"}) {
		t.Errorf("~meta max.cmd (presence) = %v, want only the decoded frames", got)
	}
}
