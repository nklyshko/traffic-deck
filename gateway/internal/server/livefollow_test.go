package server

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

// A following subscription is the only way a viewer hears about a live capture: its rows
// come from QueryFlows and its updates from here (ADR-0012 §4). So the ways this stream
// can end, and the events that say which happened, are what a live pane's correctness
// rests on — a stream that ends quietly reads as a capture with no traffic.

func TestStreamOwnership(t *testing.T) {
	ctx := context.Background()
	synctest.Test(t, func(t *testing.T) {
		env := newPushErrorTestEnv(t)
		resume := make(chan struct{})
		done := make(chan error, 1)
		owner := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE), captureEnd()}}
		go func() { done <- env.ing.Capture(&pausedUpload{owner, resume}) }()
		synctest.Wait()
		sid := owner.opened.GetSessionId()
		original := env.hub.get(sid)
		_, sub, cancel := original.subscribe()
		defer cancel()
		other := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE), captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE)}}
		if err := env.ing.Capture(other); status.Code(err) != codes.InvalidArgument || other.opened.GetSessionId() == sid || env.hub.get(sid) != original {
			t.Errorf("other stream = %v, sid = %s", err, other.opened.GetSessionId())
		}
		close(resume)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if owner.closed.GetSession().GetId() != sid || env.hub.get(sid) != nil {
			t.Fatalf("session not finalized: %v", owner.closed)
		}
		if ev := <-sub.ch; ev.GetSessionEvent().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
			t.Fatalf("terminal event = %v", ev)
		}
		if _, ok := <-sub.ch; ok {
			t.Fatal("extra event after close")
		}
	})
}

type pausedUpload struct {
	*fakeUploadStream
	resume chan struct{}
}

func (s *pausedUpload) Recv() (*trafficv1.CaptureRequest, error) {
	if s.pos == 1 {
		<-s.resume
	}
	return s.fakeUploadStream.Recv()
}

type pausedWriteStore struct {
	objstore.Store
	resume chan struct{}
}

func (s pausedWriteStore) WriteAt(key string, data []byte, offset int64) error {
	if len(data) > 0 {
		<-s.resume
	}
	return s.Store.WriteAt(key, data, offset)
}

func TestUploadCloseBarrier(t *testing.T) {
	for _, mode := range []trafficv1.CaptureMode{trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE, trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE} {
		for _, pause := range []string{"recv", "write"} {
			t.Run(mode.String()+"/"+pause, func(t *testing.T) {
				ctx := context.Background()
				synctest.Test(t, func(t *testing.T) {
					env := newPushErrorTestEnv(t)
					resume := make(chan struct{})
					stream := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{
						captureBegin(mode),
						{Msg: &trafficv1.CaptureRequest_Data{Data: &trafficv1.CaptureData{Kind: trafficv1.FileKind_FILE_KIND_KEYLOG, Payload: []byte("abc")}}},
						{Msg: &trafficv1.CaptureRequest_End{End: &trafficv1.CaptureEnd{}}},
					}}
					uploaded := make(chan error, 1)
					if pause == "recv" {
						go func() { uploaded <- env.ing.Capture(&pausedUpload{stream, resume}) }()
					} else {
						env.ing.obj = pausedWriteStore{env.ing.obj, resume}
						go func() { uploaded <- env.ing.Capture(stream) }()
					}
					synctest.Wait()
					closed := make(chan error, 1)
					go func() {
						_, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: stream.opened.GetSessionId()})
						closed <- err
					}()
					if pause == "write" {
						waitStopping(env.hub.runtime(stream.opened.SessionId))
					} else {
						synctest.Wait()
					}
					if (len(closed) != 0) != (pause == "recv") || len(uploaded) != len(closed) {
						t.Errorf("paused in %s: close completed=%v, upload completed=%v", pause, len(closed) != 0, len(uploaded) != 0)
					}
					close(resume)
					if err := <-closed; err != nil {
						t.Fatal(err)
					}
					want := int64(3)
					code := codes.FailedPrecondition
					if pause == "recv" {
						want = 0
					}
					if err := <-uploaded; status.Code(err) != code {
						t.Errorf("upload = %v, want %v", err, code)
					}
					sess, err := env.st.GetSession(ctx, stream.opened.GetSessionId())
					if err != nil || sess.GetKeylogBytes() != uint64(want) || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
						t.Errorf("session = %v, %v; want CLOSED with %d bytes", sess, err, want)
					}
					fi, err := env.ing.obj.Stat(keylogKey(stream.opened.GetSessionId()))
					if (err != nil && !errors.Is(err, fs.ErrNotExist)) || fi.Size != want {
						t.Errorf("file = %v, %v; want %d bytes", fi, err, want)
					}
				})
			})
		}
	}
}

type fullUploadStore struct {
	objstore.Store
	failAt int64
	resume chan struct{}
}

func (s fullUploadStore) WriteAt(key string, data []byte, offset int64) error {
	if offset == s.failAt {
		if s.resume != nil {
			<-s.resume
		}
		return errors.New("disk full")
	}
	return s.Store.WriteAt(key, data, offset)
}

func TestUploadStorageFailure(t *testing.T) {
	for _, scenario := range []string{"keylog creation", "first chunk", "later chunk", "force close"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			mode := trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE
			if scenario == "keylog creation" || scenario == "later chunk" {
				mode = trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE
			}
			synctest.Test(t, func(t *testing.T) {
				env := newPushErrorTestEnv(t)
				store := fullUploadStore{Store: env.ing.obj}
				if scenario == "later chunk" || scenario == "force close" {
					store.failAt = 3
				}
				if scenario == "force close" {
					store.resume = make(chan struct{})
				}
				env.ing.obj = store
				stream := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{
					captureBegin(mode),
				}}
				for range 2 {
					stream.chunks = append(stream.chunks, &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Data{Data: &trafficv1.CaptureData{Kind: trafficv1.FileKind_FILE_KIND_KEYLOG, Payload: []byte("abc")}}})
				}
				done := make(chan error, 1)
				go func() { done <- env.ing.Capture(stream) }()
				if store.resume != nil {
					synctest.Wait()
					closed := make(chan error, 1)
					go func() {
						_, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: stream.opened.GetSessionId()})
						closed <- err
					}()
					waitStopping(env.hub.runtime(stream.opened.SessionId))
					close(store.resume)
					if err := <-closed; status.Code(err) != codes.Internal {
						t.Errorf("force close = %v, want Internal", err)
					}
				}
				if err := <-done; status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "disk full") {
					t.Errorf("upload = %v, want disk full", err)
				}
				sessions, err := env.st.ListSessions(ctx, 2, 0)
				if err != nil || len(sessions) != 1 {
					t.Fatalf("sessions: %v %v", sessions, err)
				}
				sess := sessions[0]
				if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || !strings.Contains(sess.GetMetadata()[ingestErrorKey], "disk full") {
					t.Errorf("session = %v, %v; want ERROR with disk full", sess, err)
				}
				if store.failAt > 0 {
					f, err := store.Open(keylogKey(stream.opened.GetSessionId()))
					if err != nil {
						t.Fatal(err)
					}
					defer f.Close()
					if b, err := io.ReadAll(f); err != nil || string(b) != "abc" {
						t.Errorf("committed bytes = %q, %v", b, err)
					}
				}
			})
		})
	}
}

type brokenUpload struct {
	*fakeUploadStream
	disconnect chan struct{}
}

func (s *brokenUpload) Recv() (*trafficv1.CaptureRequest, error) {
	if s.pos < len(s.chunks) {
		return s.fakeUploadStream.Recv()
	}
	<-s.disconnect
	return nil, context.Canceled
}

func TestLiveUploadRecovery(t *testing.T) {
	for _, race := range []bool{false, true} {
		ctx := context.Background()
		synctest.Test(t, func(t *testing.T) {
			env := newPushErrorTestEnv(t)
			owner := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE)}}
			disconnect := make(chan struct{})
			done := make(chan error, 1)
			go func() { done <- env.ing.Capture(&brokenUpload{owner, disconnect}) }()
			synctest.Wait()
			sid := owner.opened.GetSessionId()
			if race {
				rt := env.hub.runtime(sid)
				lookup := cancelOnLookupContext{ctx, sync.OnceFunc(func() { close(disconnect); waitStopping(rt) })}
				if _, err := env.ing.finalizeSession(lookup, sid); status.Code(err) != codes.FailedPrecondition && status.Code(err) != codes.Aborted {
					t.Fatal(err)
				}
			} else {
				close(disconnect)
			}
			if err := <-done; err != context.Canceled {
				t.Fatalf("owner = %v", err)
			}
			sess, err := env.st.GetSession(ctx, sid)
			if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || env.hub.get(sid) != nil {
				t.Fatalf("session = %v, %v", sess, err)
			}
		})
	}
}

func TestFinishNotifiesOnlyDrainedInstance(t *testing.T) {
	const sid = "reused"
	hub := newLiveHub()
	original := hub.startPassive(sid)
	_, sub, cancel := original.subscribe()
	defer cancel()
	drained := hub.runtime(sid)
	original.stopDecode()
	// Simulate ID reuse even though normal upload registration now rejects it.
	delete(hub.sessions, sid)
	replacement := hub.startPassive(sid)
	defer hub.stop(sid)
	original.finish(sid, trafficv1.SessionStatus_SESSION_STATUS_ERROR)
	hub.remove(drained)
	if hub.get(sid) != replacement || replacement.closed {
		t.Fatal("finish affected replacement")
	}
	select {
	case ev := <-sub.ch:
		if ev.GetSessionEvent().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
			t.Fatalf("unexpected terminal event: %v", ev)
		}
	default:
		t.Fatal("drained subscriber never notified")
	}
}

// openSession returns a store holding one session with the given status, and a hub with
// nothing registered for it — the state between `capture start` and the source's first
// upload.
func openSession(t *testing.T, st2 trafficv1.SessionStatus) (*store.Store, *liveHub, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	sid := uuid.NewString()
	if err := st.CreateSession(ctx, store.NewSession{
		ID: sid, Label: "cap", Source: "import", Status: st2,
	}); err != nil {
		t.Fatal(err)
	}
	return st, newLiveHub(), sid
}

func sessionStatuses(c *collectStream) []trafficv1.SessionStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []trafficv1.SessionStatus
	for _, ev := range c.events {
		if se := ev.GetSessionEvent(); se != nil {
			out = append(out, se.GetStatus())
		}
	}
	return out
}

// follow runs StreamFlows in its own goroutine and returns the stream it sends to plus a
// channel closed when the call returns.
func follow(ctx context.Context, v *Viewer, sid string) (*collectStream, chan struct{}) {
	s := &collectStream{ctx: ctx}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, s)
	}()
	return s, done
}

// TestFollowWaitsOutASlowSourceForAsLongAsTheSessionIsOpen pins the fix for a live pane
// that never updated: waitForLive used to give up after five seconds, and a viewer that
// asked to follow a capture whose source had not registered yet got a stream that ended
// immediately — with nothing said, and no reason to reconnect. How long that race lasts
// is the source's business (a device capture registers on its first upload, which waits
// on adb, on the interface, on there being any traffic at all), so the wait is bounded by
// the session staying open, not by a clock.
func TestFollowWaitsOutASlowSourceForAsLongAsTheSessionIsOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the deadline this test exists to disprove")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, hub, sid := openSession(t, trafficv1.SessionStatus_SESSION_STATUS_OPEN)
	v := NewViewer(st, hub)

	s, done := follow(ctx, v, sid)

	// Well past the deadline that used to hang up on this viewer.
	time.Sleep(6 * time.Second)
	select {
	case <-done:
		t.Fatal("the stream gave up on a session that is still open")
	default:
	}

	ls := hub.startPassive(sid) // ...the source finally registers
	waitForSubscriber(t, ls)
	ls.publish(&trafficv1.Flow{Id: "f1", Method: "GET", Authority: "api.example.com"}, true)
	waitFor(t, func() bool { return s.flowCount() == 1 })
	if got := s.kinds(); got[0] != "added:f1" {
		t.Fatalf("events = %v, want the flow published after the wait", got)
	}
}

// TestFollowSaysWhyItStoppedWhenTheSessionCloses: the viewer reconnects when a
// subscription breaks, so the gateway has to distinguish "the capture is over" — else a
// pane would resubscribe to a session that is never going to say anything again.
//
// The subscriber is held still and its buffer filled first, because that is the case with
// no other cover: the hub's own close event is published best-effort like any other, so on
// a full channel it is dropped and the close reaches the viewer as nothing but a stream
// that ended. Saying it as the stream ends is what makes it a guarantee.
func TestFollowSaysWhyItStoppedWhenTheSessionCloses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, hub, sid := openSession(t, trafficv1.SessionStatus_SESSION_STATUS_OPEN)
	ls := hub.startPassive(sid)
	v := NewViewer(st, hub)

	s := &gatedStream{collectStream: collectStream{ctx: ctx}, gate: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, s)
	}()
	waitForSubscriber(t, ls) // ...and its reader is now stuck in the first Send

	for i := 0; i < liveEventBuffer+8; i++ {
		ls.publish(&trafficv1.Flow{Id: uuid.NewString(), Method: "GET", Authority: "a.example.com"}, true)
	}
	hub.stop(sid) // the close event has nowhere to go
	close(s.gate) // let the reader drain what did fit

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the stream did not end when the session closed")
	}
	got := sessionStatuses(&s.collectStream)
	if len(got) == 0 || got[0] != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
		t.Fatalf("session events = %v, want the live marker first", got)
	}
	if last := got[len(got)-1]; last != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("last session event = %v, want CLOSED", last)
	}
}

// TestFollowOnAClosedSessionEndsWithItsStatus: same contract for a session that was
// already over when the pane opened. It ends at once — there is nothing to wait for —
// but it still says so rather than hanging up silently.
func TestFollowOnAClosedSessionEndsWithItsStatus(t *testing.T) {
	ctx := context.Background()
	st, hub, sid := openSession(t, trafficv1.SessionStatus_SESSION_STATUS_CLOSED)
	v := NewViewer(st, hub)

	s := &collectStream{ctx: ctx}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, s); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("following a closed session should not wait")
	}
	if got := sessionStatuses(s); len(got) != 1 || got[0] != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("session events = %v, want one CLOSED", got)
	}
}

// gatedStream is a collectStream whose first Send blocks until it is released, so a test
// can hold the subscription's reader still while the publisher runs away from it.
type gatedStream struct {
	collectStream
	once sync.Once
	gate chan struct{}
}

func (g *gatedStream) Send(ev *trafficv1.FlowEvent) error {
	g.once.Do(func() { <-g.gate })
	return g.collectStream.Send(ev)
}

// TestFollowAsksAViewerToResyncAfterDroppedEvents: publish drops events for a subscriber
// that cannot keep up — it runs on the decode path, under the session's mutex, so
// blocking there would stall the capture to serve a viewer. The drop used to be silent,
// which under ADR-0012 means a row that is missing or stale for the rest of the session:
// the viewer never replays this stream, it queries. Repeating the "subscription live"
// marker is how it is told to query again.
func TestFollowAsksAViewerToResyncAfterDroppedEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, hub, sid := openSession(t, trafficv1.SessionStatus_SESSION_STATUS_OPEN)
	ls := hub.startPassive(sid)
	v := NewViewer(st, hub)

	s := &gatedStream{collectStream: collectStream{ctx: ctx}, gate: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, s)
	}()
	waitForSubscriber(t, ls) // ...and its reader is now stuck in the first Send

	// More than the subscriber's buffer can hold, so the tail of this is dropped.
	for i := 0; i < liveEventBuffer+64; i++ {
		ls.publish(&trafficv1.Flow{Id: uuid.NewString(), Method: "GET", Authority: "a.example.com"}, true)
	}
	waitFor(t, func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		for _, sub := range ls.subs {
			if sub.missed.Load() {
				return true
			}
		}
		return false
	})

	close(s.gate) // let the reader drain
	waitFor(t, func() bool {
		n := 0
		for _, st := range sessionStatuses(&s.collectStream) {
			if st == trafficv1.SessionStatus_SESSION_STATUS_OPEN {
				n++
			}
		}
		return n >= 2
	})
	if s.flowCount() >= liveEventBuffer+64 {
		t.Fatal("nothing was dropped; this test no longer exercises a slow subscriber")
	}
}

func TestFollowDeliversSingleAuthoritativeTerminalStatus(t *testing.T) {
	cases := []struct {
		name      string
		stopSt    trafficv1.SessionStatus
		fillQueue bool
		wantEnd   trafficv1.SessionStatus
	}{
		{name: "normal_non_full", stopSt: trafficv1.SessionStatus_SESSION_STATUS_CLOSED, wantEnd: trafficv1.SessionStatus_SESSION_STATUS_CLOSED},
		{name: "errored_non_full", stopSt: trafficv1.SessionStatus_SESSION_STATUS_ERROR, wantEnd: trafficv1.SessionStatus_SESSION_STATUS_ERROR},
		{name: "normal_full_queue", stopSt: trafficv1.SessionStatus_SESSION_STATUS_CLOSED, fillQueue: true, wantEnd: trafficv1.SessionStatus_SESSION_STATUS_CLOSED},
		{name: "errored_full_queue", stopSt: trafficv1.SessionStatus_SESSION_STATUS_ERROR, fillQueue: true, wantEnd: trafficv1.SessionStatus_SESSION_STATUS_ERROR},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st, hub, sid := openSession(t, trafficv1.SessionStatus_SESSION_STATUS_OPEN)
			ls := hub.startPassive(sid)
			v := NewViewer(st, hub)

			var got []trafficv1.SessionStatus
			done := make(chan struct{})
			if tc.fillQueue {
				s := &gatedStream{collectStream: collectStream{ctx: ctx}, gate: make(chan struct{})}
				go func() {
					defer close(done)
					if err := v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, s); err != nil {
						t.Errorf("StreamFlows: %v", err)
					}
				}()
				waitForSubscriber(t, ls)
				for i := 0; i < liveEventBuffer+8; i++ {
					ls.publish(&trafficv1.Flow{Id: uuid.NewString(), Method: "GET", Authority: "a.example.com"}, true)
				}
				hub.stopWithStatus(sid, tc.stopSt)
				close(s.gate)
				<-done
				got = sessionStatuses(&s.collectStream)
			} else {
				s := &collectStream{ctx: ctx}
				go func() {
					defer close(done)
					if err := v.StreamFlows(&trafficv1.StreamFlowsRequest{SessionId: sid, Follow: true}, s); err != nil {
						t.Errorf("StreamFlows: %v", err)
					}
				}()
				waitForSubscriber(t, ls)
				ls.publish(&trafficv1.Flow{Id: "f1", Method: "GET", Authority: "a.example.com"}, true)
				hub.stopWithStatus(sid, tc.stopSt)
				<-done
				got = sessionStatuses(s)
				want := []trafficv1.SessionStatus{trafficv1.SessionStatus_SESSION_STATUS_OPEN, tc.wantEnd}
				if !slices.Equal(got, want) {
					t.Fatalf("session statuses = %v, want %v", got, want)
				}
				return
			}

			if len(got) < 2 || got[0] != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
				t.Fatalf("session statuses = %v, want OPEN first", got)
			}
			if last := got[len(got)-1]; last != tc.wantEnd {
				t.Fatalf("session statuses = %v, want last %v", got, tc.wantEnd)
			}
			var terminalCount int
			for _, status := range got {
				if finalized(status) {
					terminalCount++
				}
			}
			if terminalCount != 1 {
				t.Fatalf("session statuses = %v, want exactly 1 terminal event, got %d", got, terminalCount)
			}
		})
	}
}

func (h *liveHub) attach(id string, ls *liveSession) {
	s, _ := h.reserve(id)
	s.mu.Lock()
	s.phase = active
	s.live = ls
	s.mu.Unlock()
}

func (h *liveHub) startPassive(id string) *liveSession {
	ls := newPassive()
	h.attach(id, ls)
	return ls
}

func (h *liveHub) stop(id string) *liveSession {
	return h.stopWithStatus(id, trafficv1.SessionStatus_SESSION_STATUS_CLOSED)
}

func (h *liveHub) stopWithStatus(id string, st trafficv1.SessionStatus) *liveSession {
	s := h.runtime(id)
	if s == nil {
		return nil
	}
	s.live.stopDecode()
	s.live.finish(id, st)
	h.remove(s)
	return s.live
}

func (i *Ingest) finishCapture(id string) (*trafficv1.SessionSummary, error) {
	s := i.hub.runtime(id)
	if s == nil {
		return nil, errCaptureClosed
	}
	return i.finish(s)
}

// A goroutine waiting on op is not durably blocked for synctest.Wait.
func waitStopping(s *captureSession) {
	for {
		s.mu.Lock()
		stopped := s.phase >= stopping
		s.mu.Unlock()
		if stopped {
			return
		}
		runtime.Gosched()
	}
}
