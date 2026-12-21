package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

// newFlushSession builds a live session wired to st, as hub.start does for a live-decoded
// capture, but without a decode goroutine — the tests drive onFlow directly.
func newFlushSession(t *testing.T, st *store.Store, sid string) *liveSession {
	t.Helper()
	ctx := context.Background()
	if err := st.CreateSession(ctx, store.NewSession{ID: sid, Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := st.CreateAnalysis(ctx, store.NewAnalysis{ID: "a1", SessionID: sid, Engine: "live"}); err != nil {
		t.Fatalf("create analysis: %v", err)
	}
	return &liveSession{
		flows:     map[string]*trafficv1.Flow{},
		dflows:    map[string]*decode.Flow{},
		subs:      map[int]*flowSub{},
		msgSubs:   map[int]chan *trafficv1.Message{},
		sessionID: sid, analysisID: "a1", sink: st,
		dirty: map[string]struct{}{}, pending: map[string]struct{}{},
		stored:    map[string]storedBody{},
		wake:      make(chan struct{}, 1),
		stopFlush: make(chan struct{}), flushDone: make(chan struct{}),
	}
}

// TestFlushDefersBodyUntilFinal is ADR-0011 §3b: a flow written while its body is still
// arriving must land with a NULL body ref, so no blob is content-addressed from a prefix.
// The body appears only once the flow has settled.
func TestFlushDefersBodyUntilFinal(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	// Request seen, response still arriving: no status yet.
	f := &decode.Flow{ID: "f1", Method: "POST", Authority: "example.com", Path: "/upload",
		RequestBody: []byte("partial")}
	ls.onFlow(f, true)
	if err := ls.flush(ctx, false); err != nil {
		t.Fatalf("flush 1: %v", err)
	}

	if _, _, err := st.GetBodyBytes(ctx, "s1", "f1", false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("body ref should still be NULL while the body streams, got err=%v", err)
	}
	if got, err := st.GetFlow(ctx, "s1", "f1"); err != nil || got.GetMethod() != "POST" {
		t.Fatalf("row should be written even without its body: %+v err=%v", got, err)
	}

	// Body completes and the response arrives; a quiet cycle then settles it.
	f.RequestBody = []byte("partial-then-complete")
	f.Status, f.BodyDone = 200, true
	ls.onFlow(f, false)
	if err := ls.flush(ctx, false); err != nil { // writes the row, still pending
		t.Fatalf("flush 2: %v", err)
	}
	if err := ls.flush(ctx, false); err != nil { // untouched since: settles
		t.Fatalf("flush 3: %v", err)
	}

	body, _, err := st.GetBodyBytes(ctx, "s1", "f1", false)
	if err != nil {
		t.Fatalf("body after settling: %v", err)
	}
	if string(body) != "partial-then-complete" {
		t.Fatalf("stored body = %q, want the final bytes", body)
	}
}

// TestFlushReleasesBodies checks that a settled flow's bytes leave memory while the proto
// keeps size and content-type — the invariant the viewers' view/save affordance rests on.
func TestFlushReleasesBodies(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	f := &decode.Flow{ID: "f1", Method: "GET", Authority: "example.com", Path: "/x",
		Status: 200, ResponseBody: []byte("hello world"), BodyDone: true,
		ResponseHeaders: []decode.Header{{Name: "content-type", Value: "text/plain"}}}
	ls.onFlow(f, true)
	for range 2 {
		if err := ls.flush(ctx, false); err != nil {
			t.Fatalf("flush: %v", err)
		}
	}

	// The hub's retained copy is what has to shed the bytes; the decoder's own Flow is
	// deliberately never touched, since it is mutated outside our lock.
	if got := ls.dflows["f1"].ResponseBody; got != nil {
		t.Fatalf("retained flow still holds %d body bytes after release", len(got))
	}
	if f.ResponseBody == nil {
		t.Fatal("the decoder's own Flow must not be mutated by the flusher")
	}
	pf := ls.flows["f1"]
	if got := pf.GetResponseBody().GetSize(); got != uint64(len("hello world")) {
		t.Fatalf("proto body size = %d, want it preserved so the viewer still offers the body", got)
	}
	if pf.GetResponseBody().GetContentType() != "text/plain" {
		t.Fatalf("proto content-type dropped: %q", pf.GetResponseBody().GetContentType())
	}
	if inline := pf.GetResponseBody().GetInline(); len(inline) != 0 {
		t.Fatalf("inline bytes should be cleared, got %d", len(inline))
	}
	// Still readable, now from the bundle.
	body, _, err := st.GetBodyBytes(ctx, "s1", "f1", true)
	if err != nil || string(body) != "hello world" {
		t.Fatalf("released body unreadable from store: %q err=%v", body, err)
	}
}

// TestFlushReleasedFlowSurvivesReflush guards the BodiesStored path: a flow dirtied again
// after its bytes were released must keep the refs it already wrote, not null them.
func TestFlushReleasedFlowSurvivesReflush(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	f := &decode.Flow{ID: "f1", Method: "GET", Authority: "example.com", Path: "/x",
		Status: 200, ResponseBody: []byte("payload"), BodyDone: true}
	ls.onFlow(f, true)
	for range 2 {
		if err := ls.flush(ctx, false); err != nil {
			t.Fatalf("flush: %v", err)
		}
	}
	if ls.dflows["f1"].ResponseBody != nil {
		t.Fatal("expected the retained body to be released")
	}

	// A late update (an annotation of the flow by the decoder, a trailing error) re-dirties
	// it. Its bytes are gone, so a naive rewrite would store "" and orphan the blob.
	f.Error = "connection reset (TCP RST)"
	ls.onFlow(f, false)
	if err := ls.flush(ctx, false); err != nil {
		t.Fatalf("re-flush: %v", err)
	}

	body, _, err := st.GetBodyBytes(ctx, "s1", "f1", true)
	if err != nil || string(body) != "payload" {
		t.Fatalf("body lost by re-flush: %q err=%v", body, err)
	}
	got, err := st.GetFlow(ctx, "s1", "f1")
	if err != nil || got.GetError() == "" {
		t.Fatalf("late update not persisted: %+v err=%v", got, err)
	}
}

type afterFlowCommit struct {
	*store.Store
	after func()
}

func (s afterFlowCommit) InsertFlowWrites(ctx context.Context, sid, aid string, writes []store.FlowWrite) (int, error) {
	n, err := s.Store.InsertFlowWrites(ctx, sid, aid, writes)
	if err == nil {
		s.after()
	}
	return n, err
}

func TestFlushAckPreservesNewerRequestBody(t *testing.T) {
	for _, before := range []bool{true, false} {
		t.Run(fmt.Sprintf("publishBeforeAck=%t", before), func(t *testing.T) {
			ctx := t.Context()
			env := newPushErrorTestEnv(t)
			ls := newFlushSession(t, env.st, "s")
			// HTTP/2 can finish the response before the last request DATA arrives.
			f := &decode.Flow{ID: "f", Protocol: "HTTP/2", Method: "POST", Status: 200, BodyDone: true, ResponseBody: []byte("reply")}
			ls.onFlow(f, true)
			if err := ls.flush(ctx, false); err != nil {
				t.Fatal(err)
			}
			ls.sink = afterFlowCommit{env.st, func() {
				f.RequestBody = []byte("late request")
				f.RequestBytes = uint64(len(f.RequestBody))
				if before {
					ls.onFlow(f, false)
					return
				}
				// Split onFlow at its unlock so the old flush acknowledges before publish marks it dirty.
				ls.mu.Lock()
				ls.dflows[f.ID] = copyFlow(f)
				ls.mu.Unlock()
			}}
			if err := ls.flush(ctx, false); err != nil {
				t.Fatal(err)
			}
			ls.sink = env.st
			if !before {
				ls.publish(flowToProto(f), false)
			}
			if err := env.ing.persistLive(ctx, "s", ls, nil); err != nil {
				t.Fatal(err)
			}
			out := &fakeBodyStream{ctx: ctx}
			err := NewViewer(env.st, env.hub).GetBody(&trafficv1.GetBodyRequest{SessionId: "s", FlowId: f.ID}, out)
			if err != nil || string(out.data) != "late request" {
				t.Fatalf("persisted request = %q, err = %v", out.data, err)
			}
		})
	}
}

// TestFlushWebSocketMessages is ADR-0011 §4: frames are written and dropped from the hub,
// leaving a bounded tail rather than the whole conversation.
func TestFlushWebSocketMessages(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	ls.onFlow(&decode.Flow{ID: "f1", Method: "GET", Authority: "ws.example.com",
		Path: "/socket", Status: 101, HasMessages: true}, true)
	for i := range 5 {
		ls.onMessage(&decode.Message{
			ID: string(rune('a' + i)), FlowID: "f1", Opcode: "text",
			FromClient: i%2 == 0, Payload: []byte(strings.Repeat("x", 10))})
	}
	if err := ls.flush(ctx, false); err != nil {
		t.Fatalf("flush: %v", err)
	}

	if len(ls.messages) != 0 {
		t.Fatalf("hub still holds %d frames after flush", len(ls.messages))
	}
	msgs, err := st.ListMessages(ctx, "s1", "f1")
	if err != nil {
		t.Fatalf("list messages: %v", err)
	}
	if len(msgs) != 5 {
		t.Fatalf("stored %d frames, want 5", len(msgs))
	}

	// A WebSocket flow never settles, so its handshake bodies stay in memory.
	if _, released := ls.stored["f1"]; released {
		t.Fatal("WebSocket flow should be exempt from body release")
	}
}

// failingSink fails every write, standing in for a full disk.
type failingSink struct{}

var errSinkFull = errors.New("disk full")

func (failingSink) InsertFlowWrites(context.Context, string, string, []store.FlowWrite) (int, error) {
	return 0, errSinkFull
}
func (failingSink) InsertMessages(context.Context, string, []*decode.Message) (int, error) {
	return 0, errSinkFull
}

// TestFlushFailureStopsSession is ADR-0011 §5: a failed write ends the session rather
// than retrying (unbounded memory) or dropping the batch (silent loss).
func TestFlushFailureStopsSession(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")
	ls.sink = failingSink{}

	var gotSession string
	var gotErr error
	ls.onFlushErr = func(sid string, err error) { gotSession, gotErr = sid, err }

	ls.onFlow(&decode.Flow{ID: "f1", Method: "GET", Authority: "example.com"}, true)
	err = ls.flush(ctx, false)
	if !errors.Is(err, errSinkFull) {
		t.Fatalf("flush error = %v, want the sink's", err)
	}
	ls.failFlush(err)

	if gotSession != "s1" || !errors.Is(gotErr, errSinkFull) {
		t.Fatalf("owner not notified: session=%q err=%v", gotSession, gotErr)
	}
	// The session is finished: further flushes report the original failure rather than
	// silently resuming.
	if err := ls.flush(ctx, false); !errors.Is(err, errSinkFull) {
		t.Fatalf("flush after failure = %v, want the recorded failure", err)
	}
}

// TestFinalFlushWritesEverything checks the close path: whatever never settled is still
// written, with its bodies, by the final flush.
func TestFinalFlushWritesEverything(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	// A request that never got a response — it can never settle on its own.
	ls.onFlow(&decode.Flow{ID: "f1", Method: "POST", Authority: "example.com",
		Path: "/pending", RequestBody: []byte("in flight")}, true)
	if err := ls.flush(ctx, false); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if _, _, err := st.GetBodyBytes(ctx, "s1", "f1", false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unsettled body should not be written yet, err=%v", err)
	}

	if err := ls.flush(ctx, true); err != nil {
		t.Fatalf("final flush: %v", err)
	}
	body, _, err := st.GetBodyBytes(ctx, "s1", "f1", false)
	if err != nil || string(body) != "in flight" {
		t.Fatalf("final flush did not write the body: %q err=%v", body, err)
	}
	n, err := st.CountFlows(ctx, "s1")
	if err != nil || n != 1 {
		t.Fatalf("CountFlows = %d err=%v, want 1", n, err)
	}
}

// TestFlusherConcurrentWithPublish runs the real flush loop against a decoder publishing
// concurrently — the arrangement the lock discipline in ADR-0011 §1 exists for (the
// store write must not happen under the mutex the decoder publishes through).
func TestFlusherConcurrentWithPublish(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")
	ls.startFlusher()

	const n = 500
	done := make(chan struct{})
	go func() { // a viewer reading the live session throughout
		defer close(done)
		for range 200 {
			ls.liveFlows()
			ls.flowCount()
		}
	}()
	for i := range n {
		id := fmt.Sprintf("f-%d", i)
		f := &decode.Flow{ID: id, Method: "GET", Authority: "example.com",
			Path: fmt.Sprintf("/r/%d", i), RequestBody: []byte("body")}
		ls.onFlow(f, true)
		f.Status, f.BodyDone = 200, true // response complete; the flow can now settle
		ls.onFlow(f, false)
	}
	<-done

	ls.stopFlusher()
	if err := ls.flush(ctx, true); err != nil {
		t.Fatalf("final flush: %v", err)
	}
	got, err := st.CountFlows(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if got != n {
		t.Fatalf("persisted %d flows, want %d", got, n)
	}
	// Every flow settled, so nothing should still be holding body bytes.
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for id, df := range ls.dflows {
		if df.RequestBody != nil {
			t.Fatalf("flow %s still holds body bytes after the final flush", id)
		}
	}
}

// A live capture's frames reach the bundle through a proto round trip — decode type to
// proto for the event stream, back to the decode type for the flusher's write — and the
// decoder's header fields have to survive it. They did not: a live MAX capture landed with
// named opcodes and not one max.cmd/max.seq/max.opcode beside them, while the batch path,
// which writes the decode type straight through, was fine. That asymmetry is the whole
// reason this test exists.
func TestFlushKeepsDecoderFields(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	ls.onFlow(&decode.Flow{ID: "f1", Protocol: "MAX", Authority: "api.oneme.ru"}, true)
	ls.onMessage(&decode.Message{
		ID: "m1", FlowID: "f1", TSUnixMicros: 1, FromClient: true,
		Opcode: "Auth", Payload: []byte(`{"token":"x"}`),
		Metadata: map[string]string{
			"max.cmd": "Request(0)", "max.seq": "17", "max.opcode": "Auth(19)"},
	})
	// The live event carries them — that side was already right, and must stay so. Checked
	// before the flush, which trims what it has written out of the hub.
	if live := ls.messagesForFlow("f1"); len(live) != 1 ||
		live[0].GetMetadata()["max.seq"] != "17" {
		t.Errorf("live event metadata = %v", live)
	}

	if err := ls.flush(ctx, true); err != nil {
		t.Fatalf("flush: %v", err)
	}

	msgs, err := st.ListMessages(ctx, "s1", "f1")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("stored %d frames, want 1", len(msgs))
	}
	want := map[string]string{"max.cmd": "Request(0)", "max.seq": "17", "max.opcode": "Auth(19)"}
	got := msgs[0].GetMetadata()
	for k, v := range want {
		if got[k] != v {
			t.Errorf("stored metadata[%q] = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}

}

// TestFlushWaitsForTheDecoderToFinishTheBody is the HTTP/2 shape that lost bodies: the
// decoder reports a flow when the response HEADERS arrive — status set, body empty — and
// not again until END_STREAM, however long the DATA frames take. A status is not the end
// of a body; only the decoder saying so is.
func TestFlushWaitsForTheDecoderToFinishTheBody(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	f := &decode.Flow{ID: "f1", Method: "GET", Authority: "example.com", Path: "/big", Status: 200}
	ls.onFlow(f, true)
	for range 3 { // quiet flush cycles while DATA frames stream in unreported
		if err := ls.flush(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, stored := ls.stored["f1"]; stored {
		t.Fatal("a body the decoder has not finished was written as final")
	}

	body := bytes.Repeat([]byte("x"), 3<<20)
	f.ResponseBody, f.BodyDone = body, true // END_STREAM
	ls.onFlow(f, false)
	for range 2 {
		if err := ls.flush(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	got, _, err := st.GetBodyBytes(ctx, "s1", "f1", true)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("stored body = %d bytes err=%v, want all %d", len(got), err, len(body))
	}
}

// TestFlushRewritesABodyThatChangedAfterItWasStored is the net under the rule above: if a
// body changes after it was written — a decoder that finished too early, a late re-decode
// — the store follows it rather than quoting the old refs forever.
func TestFlushRewritesABodyThatChangedAfterItWasStored(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := newFlushSession(t, st, "s1")

	f := &decode.Flow{ID: "f1", Method: "GET", Authority: "example.com", Path: "/x",
		Status: 200, ResponseBody: []byte("start"), BodyDone: true}
	ls.onFlow(f, true)
	for range 2 {
		if err := ls.flush(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, stored := ls.stored["f1"]; !stored {
		t.Fatal("setup: a finished body should be stored")
	}

	// Still growing: back to pending, so nothing reads the stale prefix as the body.
	f.ResponseBody, f.BodyDone = []byte("start, and more"), false
	ls.onFlow(f, false)
	if err := ls.flush(ctx, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetBodyBytes(ctx, "s1", "f1", true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a growing body should not be served from the store, got err=%v", err)
	}

	f.ResponseBody, f.BodyDone = []byte("start, and more, and the end"), true
	ls.onFlow(f, false)
	for range 2 {
		if err := ls.flush(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	got, _, err := st.GetBodyBytes(ctx, "s1", "f1", true)
	if err != nil || string(got) != "start, and more, and the end" {
		t.Fatalf("stored body = %q err=%v, want the final one", got, err)
	}
}

func assertTerminalErrorStream(t *testing.T, s *collectStream, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("StreamFlows returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for StreamFlows to terminate")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var terminal []trafficv1.SessionStatus
	for _, ev := range s.events {
		if se := ev.GetSessionEvent(); se != nil && se.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
			terminal = append(terminal, se.GetStatus())
		}
	}
	if len(terminal) != 1 || terminal[0] != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("terminal session events = %v, want [SESSION_STATUS_ERROR]", terminal)
	}
}

func TestPeriodicFlushFailureClosesSubscribersAndHub(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	obj, err := objstore.NewFSStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	const sid = "s-periodic-fail"
	hub := newLiveHub()
	stopping := make(chan string, 1)
	release := make(chan struct{})
	defer close(release)
	ing := &Ingest{
		st: st, obj: obj, hub: hub,
		stopCapture: func(ctx context.Context, id string) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("stopCapture has no deadline")
			}
			stopping <- id
			<-release
			return nil
		},
	}
	v := &Viewer{st: st, hub: hub}

	ls := newFlushSession(t, st, sid)
	ls.sink = failingSink{}
	ls.onFlushErr = ing.onFlushError
	hub.attach(sid, ls)
	ls.startFlusher()

	stream := &collectStream{ctx: ctx}
	done := make(chan error, 1)
	go func() {
		done <- v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, stream)
	}()
	waitForSubscriber(t, ls)

	ls.onFlow(&decode.Flow{ID: "f1", Method: "GET", Authority: "example.com"}, true)
	select {
	case ls.wake <- struct{}{}:
	default:
	}

	assertTerminalErrorStream(t, stream, done)
	sess, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("catalog status = %s, want SESSION_STATUS_ERROR", sess.GetStatus())
	}
	if !strings.Contains(sess.GetMetadata()[ingestErrorKey], errSinkFull.Error()) {
		t.Fatalf("ingest.error = %q, want %q", sess.GetMetadata()[ingestErrorKey], errSinkFull.Error())
	}
	if hub.get(sid) != nil {
		t.Fatal("session remained in hub after periodic flush failure")
	}
	select {
	case got := <-stopping:
		if got != sid {
			t.Fatalf("stopCapture(%q), want %q", got, sid)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stopCapture was not called")
	}
	waitFor(t, func() bool { return hub.runtime(sid) == nil })
}

type cancelOnLookupContext struct {
	context.Context
	onLookup func()
}

func (c cancelOnLookupContext) Done() <-chan struct{} {
	c.onLookup()
	return c.Context.Done()
}

func TestFlushFailureDuringCanceledCloseLookup(t *testing.T) {
	testFlushFailureDuringCloseLookup(t, false)
}

func TestFlushFailureDuringForceCloseLookup(t *testing.T) {
	testFlushFailureDuringCloseLookup(t, true)
}

func testFlushFailureDuringCloseLookup(t *testing.T, force bool) {
	t.Helper()
	const sid = "s-close-race"
	env := newPushErrorTestEnv(t)
	ls := newFlushSession(t, env.st, sid)
	env.hub.attach(sid, ls)
	ls.onFlushErr = env.ing.onFlushError
	var stops atomic.Int32
	env.ing.stopCapture = func(context.Context, string) error {
		stops.Add(1)
		return nil
	}
	ctx := context.Background()
	v := &Viewer{st: env.st, hub: env.hub}
	stream := &collectStream{ctx: ctx}
	done := make(chan error, 1)
	go func() {
		done <- v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, stream)
	}()
	waitForSubscriber(t, ls)

	// database/sql checks Done during the initial lookup, while close owns the guard.
	// Join the competing flush handler before the test store closes.
	synctest.Test(t, func(t *testing.T) {
		caller, cancel := context.WithCancel(ctx)
		defer cancel()
		lookup := cancelOnLookupContext{caller, sync.OnceFunc(func() {
			ls.failFlush(errSinkFull)
			close(ls.flushDone)
			if !force {
				cancel()
			}
		})}
		if force {
			if _, err := env.ing.ForceCloseSession(lookup, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != codes.Aborted && status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("force close = %v, want competing close", err)
			}
		} else if _, err := env.ing.finalizeSession(lookup, sid); status.Code(err) != codes.Canceled {
			t.Fatalf("close = %v, want Canceled", err)
		}
	})
	assertTerminalErrorStream(t, stream, done)
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("session = %v, err = %v, want ERROR", sess, err)
	}
	if env.hub.get(sid) != nil || stops.Load() != 1 {
		t.Fatalf("live session retained or unexpected stop count: %d", stops.Load())
	}
}

func TestFlushFailurePreservesCompetingTerminalResult(t *testing.T) {
	const sid = "s-close-won"
	env := newPushErrorTestEnv(t)
	ls := newFlushSession(t, env.st, sid)
	env.hub.attach(sid, ls)
	close(ls.flushDone)
	owner := env.hub.runtime(sid)
	owner.stop()
	env.ing.onFlushError(sid, errSinkFull)
	ls.stopDecode()
	ctx := context.Background()
	if err := env.st.FinishSession(ctx, sid, trafficv1.SessionStatus_SESSION_STATUS_CLOSED, 0); err != nil {
		t.Fatal(err)
	}
	env.ing.complete(owner)
	waitFor(t, func() bool { return env.hub.get(sid) == nil })
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("session = %v, err = %v, want CLOSED", sess, err)
	}
}

type cancelOnStatStore struct {
	objstore.Store
	cancel context.CancelFunc
}

func (s cancelOnStatStore) Stat(key string) (objstore.FileInfo, error) {
	s.cancel()
	return s.Store.Stat(key)
}

func TestLiveClosePersistsDirtyFlowAfterCallerCancellation(t *testing.T) {
	const sid = "s-live-cancel"
	env := newPushErrorTestEnv(t)
	ls := newFlushSession(t, env.st, sid)
	env.hub.attach(sid, ls)
	// No periodic writer: only the final flush can persist this flow.
	close(ls.flushDone)
	ls.onFlow(&decode.Flow{ID: "f1", Method: "GET", Authority: "example.com"}, true)
	if _, err := env.ing.obj.Put(pcapKey(sid), bytes.NewReader([]byte("pcap"))); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env.ing.obj = cancelOnStatStore{env.ing.obj, cancel}
	summary, err := env.ing.finalizeSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("caller was not canceled")
	}
	if sess := summary.GetSession(); sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || sess.GetFlowCount() != 1 {
		t.Fatalf("want CLOSED with one flow, got %v", sess)
	}
	if _, err := env.st.GetFlow(context.Background(), sid, "f1"); err != nil {
		t.Fatal(err)
	}
}

type slowLocalPathStore struct {
	objstore.Store
}

func (s slowLocalPathStore) LocalPath(string) (string, bool) {
	time.Sleep(persistenceTimeout + time.Second)
	return "", false
}

func TestLiveCloseExcludesSlowFileWorkFromPersistenceDeadline(t *testing.T) {
	for _, phase := range []string{"pruning", "verification"} {
		t.Run(phase, func(t *testing.T) {
			const sid = "slow-close"
			ctx := context.Background()
			env := newPushErrorTestEnv(t)
			ls := newFlushSession(t, env.st, sid)
			env.hub.attach(sid, ls)
			close(ls.flushDone)
			ls.onFlow(&decode.Flow{ID: "f1", Method: "GET", Authority: "example.com"}, true)
			if _, err := env.ing.obj.Put(pcapKey(sid), bytes.NewReader([]byte("pcap"))); err != nil {
				t.Fatal(err)
			}
			if phase == "pruning" {
				if err := env.st.SetSessionMetadata(ctx, sid, map[string]string{pidsCaptureKey: "42"}); err != nil {
					t.Fatal(err)
				}
			} else {
				env.ing.verifyTimeout = time.Minute
			}
			env.ing.obj = slowLocalPathStore{env.ing.obj}
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				summary, err := env.ing.finalizeSession(ctx, sid)
				if err != nil {
					t.Fatal(err)
				}
				if time.Since(start) <= persistenceTimeout {
					t.Fatalf("did not exercise slow %s", phase)
				}
				if sess := summary.GetSession(); sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || sess.GetFlowCount() != 1 {
					t.Fatalf("want CLOSED with one flow, got %v", sess)
				}
			})
			if _, err := env.st.GetFlow(ctx, sid, "f1"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFinalFlushFailureNotifiesErrorNotClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	obj, err := objstore.NewFSStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	const sid = "s-final-fail"
	hub := newLiveHub()
	ing := &Ingest{st: st, obj: obj, hub: hub}
	v := &Viewer{st: st, hub: hub}

	ls := newFlushSession(t, st, sid)
	ls.sink = failingSink{}
	ls.onFlushErr = ing.onFlushError
	hub.attach(sid, ls)
	ls.startFlusher()

	if _, err := obj.Put(pcapKey(sid), bytes.NewReader([]byte("non-empty-pcap"))); err != nil {
		t.Fatal(err)
	}

	stream := &collectStream{ctx: ctx}
	done := make(chan error, 1)
	go func() {
		done <- v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, stream)
	}()
	waitForSubscriber(t, ls)

	ls.onFlow(&decode.Flow{ID: "f1", Method: "GET", Authority: "example.com", Status: 200, BodyDone: true}, true)

	_, closeErr := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid})
	if closeErr == nil || !strings.Contains(closeErr.Error(), errSinkFull.Error()) {
		t.Fatalf("ForceCloseSession err = %v, want %q", closeErr, errSinkFull.Error())
	}

	assertTerminalErrorStream(t, stream, done)
	sess, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("catalog status = %s, want SESSION_STATUS_ERROR", sess.GetStatus())
	}
	if hub.get(sid) != nil {
		t.Fatal("session remained in hub after final flush failure")
	}
}

func TestStoppingOwnerIncludesLateFlusherFailure(t *testing.T) {
	env := newPushErrorTestEnv(t)
	const sid = "late-flusher"
	ls := newFlushSession(t, env.st, sid)
	ls.onFlushErr = env.ing.onFlushError
	env.hub.attach(sid, ls)
	owner := env.hub.runtime(sid)
	go func() { <-ls.stopFlush; ls.failFlush(errSinkFull); close(ls.flushDone) }()
	_, err := env.ing.finish(owner)
	if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), errSinkFull.Error()) || ls.finalStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("completion=%v status=%v", err, ls.finalStatus())
	}
}
