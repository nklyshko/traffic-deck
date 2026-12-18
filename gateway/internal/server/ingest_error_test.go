package server

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

type pushErrorTestEnv struct {
	root string
	st   *store.Store
	hub  *liveHub
	ing  *Ingest
}

func newPushErrorTestEnv(t *testing.T, sessionIDs ...string) pushErrorTestEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	st, err := store.Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	for _, id := range sessionIDs {
		if err := st.CreateSession(ctx, store.NewSession{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hub := newLiveHub()
	ing := NewIngest(st, obj, "", hub, true, false)
	return pushErrorTestEnv{root: root, st: st, hub: hub, ing: ing}
}

func TestPushIngestErrorClosesSessionWithDiagnostic(t *testing.T) {
	cases := []struct {
		name  string
		table string
		when  string
		scope string
	}{
		{name: "insert_flows", table: "flows", when: "", scope: "midstream"},
		{name: "flow_write_on_flow_close", table: "flows", when: " WHEN NEW.resp_body_ref IS NOT NULL", scope: "flow"},
		{name: "messages_on_flow_close", table: "messages", when: "", scope: "flow"},
		{name: "undecoded_on_flow_close", table: "undecoded_connections", when: "", scope: "flow"},
		{name: "messages_on_session_close", table: "messages", when: "", scope: "session"},
		{name: "undecoded_on_session_close", table: "undecoded_connections", when: "", scope: "session"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const sid = "ingest-err"
			env := newPushErrorTestEnv(t, sid)
			root, st, hub, ing := env.root, env.st, env.hub, env.ing
			stopped := make(chan string, 1)
			ing.stopCapture = func(_ context.Context, s string) error {
				stopped <- s
				return nil
			}

			tcp := &pushedPipelineSession{closeErr: errors.New("decoder close error")}
			ws := &pushedPipelineSession{}
			var regs []decoders.RemoteRegistration
			for transport, session := range map[trafficv1.DecoderTransport]*pushedPipelineSession{
				trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP: tcp,
				trafficv1.DecoderTransport_DECODER_TRANSPORT_WS:  ws,
			} {
				d := &trafficv1.DecoderDescriptor{
					Name:      "errtest",
					Transport: transport,
					Match: []*trafficv1.DecoderMatchRules{
						{Host: []string{"fake.test"}},
						{PeekBytes: 5, Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC")}}},
					},
				}
				if session == ws {
					d.WsFrames = []string{"binary"}
				}
				regs = append(regs, decoders.RemoteRegistration{
					Descriptor: d,
					NewSession: func(decoders.ConnMeta) decoders.Session { return session },
				})
			}
			if err := decoders.ReplaceRemote(regs); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

			flows := []*trafficv1.Flow{
				pushedTCP("tcp", "fake.test", "203.0.113.1:443", map[string]string{tlsSNIKey: "fake.test"}),
				{Id: "ws", Protocol: "HTTP/1.1", Authority: "fake.test", HasMessages: true},
			}
			if _, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
				SessionId: sid,
				Flows:     flows,
				Messages: []*trafficv1.Message{
					pushPipelineMessage("tcp", "binary", "server", 1, false),
					pushPipelineMessage("ws", "binary", "server", 2, false),
				},
			}); err != nil {
				t.Fatal(err)
			}
			ls := hub.get(sid)
			if ls == nil {
				t.Fatal("expected active live session")
			}
			_, sub, unsub := ls.subscribe()
			defer unsub()

			db, err := sql.Open("sqlite", filepath.Join(root, "sessions", sid, "flows.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("CREATE TRIGGER fail_write BEFORE INSERT ON " + tc.table + tc.when + " BEGIN SELECT RAISE(ABORT,'injected'); END"); err != nil {
				t.Fatal(err)
			}

			var opErr error
			switch tc.scope {
			case "midstream":
				_, opErr = ing.pushBatch(ctx, &trafficv1.FlowBatch{
					SessionId: sid,
					Flows:     []*trafficv1.Flow{{Id: "f2", Protocol: "HTTP/1.1", Authority: "example.com"}},
				})
			case "flow":
				_, opErr = ing.pushBatch(ctx, &trafficv1.FlowBatch{
					SessionId:     sid,
					Flows:         flows,
					ClosedFlowIds: []string{"tcp", "ws"},
				})
			case "session":
				_, opErr = ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid})
			}
			if opErr == nil || !strings.Contains(opErr.Error(), "injected") {
				t.Fatalf("expected injected failure, got %v", opErr)
			}

			sess, err := st.GetSession(ctx, sid)
			if err != nil {
				t.Fatal(err)
			}
			if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
				t.Fatalf("session status = %s, want SESSION_STATUS_ERROR", sess.GetStatus())
			}
			if diag := sess.GetMetadata()[ingestErrorKey]; !strings.Contains(diag, "injected") {
				t.Fatalf("session %s = %q, want diagnostic containing 'injected'", ingestErrorKey, diag)
			}
			select {
			case stoppedSID := <-stopped:
				if stoppedSID != sid {
					t.Fatalf("stopCapture called with %q, want %q", stoppedSID, sid)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stopCapture was not called")
			}
			if hub.get(sid) != nil {
				t.Fatal("live session was not removed after ingest error")
			}
			var gotErrEvent bool
			for ev := range sub.ch {
				if se := ev.GetSessionEvent(); se != nil && se.GetStatus() == trafficv1.SessionStatus_SESSION_STATUS_ERROR {
					gotErrEvent = true
				}
			}
			if !gotErrEvent {
				t.Fatal("live viewer did not receive SESSION_STATUS_ERROR event")
			}

			if len(ing.tcpStates) != 0 || len(ing.wsStates) != 0 {
				t.Fatalf("decoder states leaked: tcp=%d ws=%d", len(ing.tcpStates), len(ing.wsStates))
			}
			if _, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
				SessionId: sid,
				Flows:     []*trafficv1.Flow{{Id: "late", Protocol: "HTTP/1.1", Authority: "example.com"}},
			}); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("post-error PushFlows = %v, want FailedPrecondition", err)
			}
		})
	}
}

type blockingPushSession struct {
	mu      sync.Mutex
	feeds   int
	closes  int
	blockOn int
	entered chan struct{}
	release chan struct{}
}

func (s *blockingPushSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	s.mu.Lock()
	s.feeds++
	n := s.feeds
	blockOn := s.blockOn
	entered, release := s.entered, s.release
	s.mu.Unlock()
	if blockOn > 0 && n == blockOn {
		close(entered)
		<-release
	}
	return []decoders.Message{{
		FromClient:   turn.FromClient,
		TSUnixMicros: turn.TSUnixMicros,
		Payload:      append([]byte("D:"), turn.Data...),
	}}, nil
}

func (s *blockingPushSession) Close() error {
	s.mu.Lock()
	s.closes++
	s.mu.Unlock()
	return nil
}

func TestQueuedPushRejectedAfterTerminalIngestFailure(t *testing.T) {
	ctx := context.Background()
	const sid = "queued-err"
	const otherSID = "other-ok"
	env := newPushErrorTestEnv(t, sid, otherSID)
	root, st, ing := env.root, env.st, env.ing
	var stopCalls atomic.Int32
	ing.stopCapture = func(_ context.Context, s string) error {
		if s == sid {
			stopCalls.Add(1)
		}
		return nil
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	sess := &blockingPushSession{blockOn: 1, entered: entered, release: release}
	d := &trafficv1.DecoderDescriptor{
		Name:      "blockws",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		WsFrames:  []string{"binary"},
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}}},
	}
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
		Descriptor: d,
		NewSession: func(decoders.ConnMeta) decoders.Session { return sess },
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	if _, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
		SessionId: sid,
		Flows: []*trafficv1.Flow{
			{Id: "f0", Protocol: "HTTP/1.1", Authority: "example.com"},
			{Id: "ws", Protocol: "HTTP/1.1", Authority: "fake.test", HasMessages: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("sqlite", filepath.Join(root, "sessions", sid, "flows.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_first_msg BEFORE INSERT ON messages WHEN NEW.ts_micros = 10 BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}

	err1Ch := make(chan error, 1)
	go func() {
		_, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
			SessionId: sid,
			Messages:  []*trafficv1.Message{pushPipelineMessage("ws", "binary", "first", 10, true)},
		})
		err1Ch <- err
	}()
	<-entered

	admitted2 := make(chan struct{})
	ing.beforePushBatchLock = func(s string) {
		if s == sid {
			close(admitted2)
		}
	}
	err2Ch := make(chan error, 1)
	go func() {
		_, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
			SessionId: sid,
			Flows:     []*trafficv1.Flow{{Id: "f-queued", Protocol: "HTTP/1.1", Authority: "example.com"}},
			Messages:  []*trafficv1.Message{pushPipelineMessage("ws", "binary", "queued", 20, true)},
		})
		err2Ch <- err
	}()
	<-admitted2
	ing.beforePushBatchLock = nil

	close(release)
	err1 := <-err1Ch
	err2 := <-err2Ch

	if err1 == nil || !strings.Contains(err1.Error(), "injected") {
		t.Fatalf("first push error = %v, want injected error", err1)
	}
	if status.Code(err2) != codes.FailedPrecondition {
		t.Fatalf("queued push error = %v, want FailedPrecondition", err2)
	}

	sess.mu.Lock()
	feeds, closes := sess.feeds, sess.closes
	sess.mu.Unlock()
	if feeds != 1 {
		t.Fatalf("decoder feeds = %d, want 1 (queued push must not feed decoder)", feeds)
	}
	if closes != 1 {
		t.Fatalf("decoder closes = %d, want 1", closes)
	}
	waitFor(t, func() bool { return stopCalls.Load() > 0 })
	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("stopCapture calls = %d, want 1", got)
	}

	gotSess, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if gotSess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("session status = %s, want SESSION_STATUS_ERROR", gotSess.GetStatus())
	}
	if diag := gotSess.GetMetadata()[ingestErrorKey]; !strings.Contains(diag, "injected") {
		t.Fatalf("session %s = %q, want diagnostic containing 'injected'", ingestErrorKey, diag)
	}
	if _, err := st.GetFlow(ctx, sid, "f0"); err != nil {
		t.Fatalf("previously committed flow f0 unreadable: %v", err)
	}
	if _, err := st.GetFlow(ctx, sid, "f-queued"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("queued flow GetFlow err = %v, want ErrNotFound", err)
	}

	if _, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
		SessionId: otherSID,
		Flows:     []*trafficv1.Flow{{Id: "other-f1", Protocol: "HTTP/1.1", Authority: "example.com"}},
	}); err != nil {
		t.Fatalf("independent session push failed: %v", err)
	}
	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: otherSID}); err != nil {
		t.Fatalf("independent session close failed: %v", err)
	}
}

func TestPushFailurePreventsConcurrentCloseOverwrite(t *testing.T) {
	ctx := context.Background()
	const sid = "close-race"
	env := newPushErrorTestEnv(t, sid)
	root, st, ing := env.root, env.st, env.ing
	var stopCalls atomic.Int32
	ing.stopCapture = func(_ context.Context, _ string) error {
		stopCalls.Add(1)
		return nil
	}

	decSess := &blockingPushSession{}
	d := &trafficv1.DecoderDescriptor{
		Name:      "closews",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		WsFrames:  []string{"binary"},
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fake.test"}}},
	}
	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
		Descriptor: d,
		NewSession: func(decoders.ConnMeta) decoders.Session { return decSess },
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	if _, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
		SessionId: sid,
		Flows:     []*trafficv1.Flow{{Id: "ws", Protocol: "HTTP/1.1", Authority: "fake.test", HasMessages: true}},
		Messages:  []*trafficv1.Message{pushPipelineMessage("ws", "binary", "seed", 1, true)},
	}); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("sqlite", filepath.Join(root, "sessions", sid, "flows.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_flows BEFORE INSERT ON flows BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}

	_, persistErr, rpcErr := ing.pushBatchLocked(ctx, sid, &trafficv1.FlowBatch{
		SessionId: sid,
		Flows:     []*trafficv1.Flow{{Id: "f-fail", Protocol: "HTTP/1.1", Authority: "example.com"}},
	})
	if persistErr == nil || rpcErr == nil || !strings.Contains(persistErr.Error(), "disk full") {
		t.Fatalf("pushBatchLocked = (persistErr=%v, rpcErr=%v), want disk full error", persistErr, rpcErr)
	}

	// Simulate CloseSession and ForceCloseSession winning the session gate Lock before failPushSession runs.
	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); !errors.Is(err, errFinalizing) {
		t.Fatalf("concurrent CloseSession = %v, want errFinalizing", err)
	}
	if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); !errors.Is(err, errFinalizing) {
		t.Fatalf("concurrent ForceCloseSession = %v, want errFinalizing", err)
	}
	decSess.mu.Lock()
	earlyCloses := decSess.closes
	decSess.mu.Unlock()
	if earlyCloses != 0 {
		t.Fatalf("decoder closed %d times before failPushSession, want 0", earlyCloses)
	}

	ing.failPushSession(sid, persistErr)

	decSess.mu.Lock()
	finalCloses := decSess.closes
	decSess.mu.Unlock()
	if finalCloses != 1 {
		t.Fatalf("decoder closes = %d, want 1", finalCloses)
	}
	waitFor(t, func() bool { return stopCalls.Load() > 0 })
	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("stopCapture calls = %d, want 1", got)
	}
	gotSess, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if gotSess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("session status = %s, want SESSION_STATUS_ERROR", gotSess.GetStatus())
	}
	if diag := gotSess.GetMetadata()[ingestErrorKey]; !strings.Contains(diag, "disk full") {
		t.Fatalf("session %s = %q, want diagnostic containing 'disk full'", ingestErrorKey, diag)
	}
	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("post-teardown CloseSession = %v, want FailedPrecondition", err)
	}
}

func TestPushCreateAnalysisFailureMarksSessionTerminal(t *testing.T) {
	ctx := context.Background()
	const sid = "analysis-err"
	env := newPushErrorTestEnv(t, sid)
	st, ing := env.st, env.ing
	var stopCalls atomic.Int32
	ing.stopCapture = func(_ context.Context, _ string) error {
		stopCalls.Add(1)
		return nil
	}

	db, err := sql.Open("sqlite", filepath.Join(env.root, "sessions", sid, "flows.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TRIGGER fail_analysis BEFORE INSERT ON analyses BEGIN SELECT RAISE(ABORT,'analysis disk full'); END"); err != nil {
		t.Fatal(err)
	}

	if _, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
		SessionId: sid,
		Flows:     []*trafficv1.Flow{{Id: "f1", Protocol: "HTTP/1.1", Authority: "example.com"}},
	}); status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "analysis disk full") {
		t.Fatalf("first push error = %v, want Internal containing 'analysis disk full'", err)
	}

	if _, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{
		SessionId: sid,
		Flows:     []*trafficv1.Flow{{Id: "f2", Protocol: "HTTP/1.1", Authority: "example.com"}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second push error = %v, want FailedPrecondition", err)
	}
	waitFor(t, func() bool { return stopCalls.Load() > 0 })
	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("stopCapture calls = %d, want 1", got)
	}
	gotSess, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if gotSess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("session status = %s, want SESSION_STATUS_ERROR", gotSess.GetStatus())
	}
}

type failingRecvPushStream struct {
	fakePushStream
	recvErr error
}

func (f *failingRecvPushStream) Recv() (*trafficv1.FlowBatch, error) {
	if f.i < len(f.batches) {
		b := f.batches[f.i]
		f.i++
		return b, nil
	}
	return nil, f.recvErr
}

func TestPushFlowsMultiBatchCancelAndConcurrentStreams(t *testing.T) {
	ctx := context.Background()
	const sid = "multi-stream"
	env := newPushErrorTestEnv(t, sid)
	st, ing := env.st, env.ing

	multi := &fakePushStream{
		ctx: ctx,
		batches: []*trafficv1.FlowBatch{
			{SessionId: sid, Flows: []*trafficv1.Flow{{Id: "s1", Protocol: "HTTP/1.1", Authority: "a.test"}}},
			{SessionId: sid, Flows: []*trafficv1.Flow{{Id: "s2", Protocol: "HTTP/1.1", Authority: "b.test"}}},
		},
	}
	if err := ing.PushFlows(multi); err != nil {
		t.Fatalf("multi-batch PushFlows: %v", err)
	}
	if multi.ack.GetAccepted() != 2 {
		t.Fatalf("multi-batch accepted = %d, want 2", multi.ack.GetAccepted())
	}

	aborted := &failingRecvPushStream{
		fakePushStream: fakePushStream{
			ctx: ctx,
			batches: []*trafficv1.FlowBatch{
				{SessionId: sid, Flows: []*trafficv1.Flow{{Id: "s3", Protocol: "HTTP/1.1", Authority: "c.test"}}},
			},
		},
		recvErr: context.Canceled,
	}
	if err := ing.PushFlows(aborted); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Recv PushFlows = %v, want context.Canceled", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, id := range []string{"c1", "c2"} {
		wg.Add(1)
		go func(flowID string) {
			defer wg.Done()
			errs <- ing.PushFlows(&fakePushStream{
				ctx: ctx,
				batches: []*trafficv1.FlowBatch{
					{SessionId: sid, Flows: []*trafficv1.Flow{{Id: flowID, Protocol: "HTTP/1.1", Authority: "concurrent.test"}}},
				},
			})
		}(id)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent PushFlows: %v", err)
		}
	}

	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	for _, id := range []string{"s1", "s2", "s3", "c1", "c2"} {
		if _, err := st.GetFlow(ctx, sid, id); err != nil {
			t.Fatalf("GetFlow(%s): %v", id, err)
		}
	}
}

type blockingDecoderSession struct {
	wait <-chan struct{}
}

func (b *blockingDecoderSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	<-b.wait
	return []decoders.Message{{
		FromClient:   turn.FromClient,
		TSUnixMicros: turn.TSUnixMicros,
		ContentType:  "text/plain",
		Payload:      []byte("decoded-late"),
	}}, nil
}

func (b *blockingDecoderSession) Close() error { return nil }

func TestPushSlowDecoderPastDeadlineDoesNotFailSession(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	st, ing := env.st, env.ing
	handle, err := ing.OpenSession(ctx, &trafficv1.OpenSessionRequest{
		Label:  "slow-decoder",
		Source: "mitmproxy",
		Shape:  trafficv1.SourceShape_SOURCE_SHAPE_FLOWS,
	})
	if err != nil {
		t.Fatal(err)
	}
	sid := handle.GetSessionId()
	var stopCalls atomic.Int32
	ing.stopCapture = func(_ context.Context, _ string) error {
		stopCalls.Add(1)
		return nil
	}

	pushCtx, cancelPush := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancelPush()

	if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
		Descriptor: &trafficv1.DecoderDescriptor{
			Name:      "slowproto",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match: []*trafficv1.DecoderMatchRules{
				{Host: []string{"slow.test"}},
			},
		},
		NewSession: func(decoders.ConnMeta) decoders.Session {
			return &blockingDecoderSession{wait: pushCtx.Done()}
		},
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })

	if err := ing.PushFlows(&fakePushStream{
		ctx: pushCtx,
		batches: []*trafficv1.FlowBatch{{
			SessionId: sid,
			Flows: []*trafficv1.Flow{
				pushedTCP("slow-flow", "slow.test", "203.0.113.9:443", map[string]string{tlsSNIKey: "slow.test"}),
			},
			Messages: []*trafficv1.Message{
				pushPipelineMessage("slow-flow", "binary", "hello", 1, true),
			},
		}},
	}); err != nil {
		t.Fatalf("slow PushFlows = %v, want nil", err)
	}
	if pushCtx.Err() == nil {
		t.Fatal("expected push context deadline to expire before persistence")
	}
	if got := stopCalls.Load(); got != 0 {
		t.Fatalf("stopCapture calls = %d, want 0", got)
	}
	sess, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
		t.Fatalf("session status = %s, want SESSION_STATUS_OPEN", sess.GetStatus())
	}

	if err := ing.PushFlows(&fakePushStream{
		ctx: ctx,
		batches: []*trafficv1.FlowBatch{{
			SessionId: sid,
			Flows:     []*trafficv1.Flow{{Id: "unrelated", Protocol: "HTTP/1.1", Authority: "other.test"}},
		}},
	}); err != nil {
		t.Fatalf("unrelated PushFlows = %v, want nil", err)
	}

	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	if _, err := st.GetFlow(ctx, sid, "unrelated"); err != nil {
		t.Fatalf("GetFlow(unrelated): %v", err)
	}
	msgs, err := st.ListMessages(ctx, sid, "slow-flow")
	if err != nil {
		t.Fatalf("ListMessages(slow-flow): %v", err)
	}
	if len(msgs) != 1 || string(msgs[0].GetPayload().GetInline()) != "decoded-late" {
		t.Fatalf("ListMessages(slow-flow) = %+v, want 1 decoded-late message", msgs)
	}
}

func TestQueuedPushLookupCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const sid = "queued"
		ing := &Ingest{}
		gate := ing.acquirePushGate(sid, false)
		gate.init <- struct{}{}
		defer ing.releasePushGate(sid, gate)
		for _, want := range []codes.Code{codes.Canceled, codes.DeadlineExceeded} {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				_, err := ing.pushBatch(ctx, &trafficv1.FlowBatch{SessionId: sid})
				done <- err
			}()
			synctest.Wait()
			ing.pushMu.Lock()
			refs := gate.refs
			ing.pushMu.Unlock()
			if refs != 2 {
				t.Fatal("push did not queue behind initialization")
			}
			if want == codes.DeadlineExceeded {
				time.Sleep(pushPersistTimeout)
			} else {
				cancel()
			}
			synctest.Wait()
			cancel()
			select {
			case err := <-done:
				if status.Code(err) != want {
					t.Fatalf("queued push: %v, want %v", err, want)
				}
			default:
				t.Fatal("waiter still queued after cancellation or timeout")
			}
			if gate.refs != 1 || !gate.mu.TryLock() {
				t.Fatal("waiter retained gate reference or read lock")
			}
			gate.mu.Unlock()
		}
	})
}

func TestPushFlowsRejectsUnknownOrUnreadableSession(t *testing.T) {
	ctx := context.Background()

	t.Run("unknown_session_not_found", func(t *testing.T) {
		env := newPushErrorTestEnv(t)
		var stopCalls atomic.Int32
		env.ing.stopCapture = func(_ context.Context, _ string) error {
			stopCalls.Add(1)
			return nil
		}

		const unknownSID = "does-not-exist"
		err := env.ing.PushFlows(&fakePushStream{
			ctx: ctx,
			batches: []*trafficv1.FlowBatch{{
				SessionId: unknownSID,
				Flows:     []*trafficv1.Flow{{Id: "f1", Protocol: "HTTP/1.1", Authority: "example.com"}},
			}},
		})
		if status.Code(err) != codes.NotFound {
			t.Fatalf("PushFlows(unknown) = %v (code %s), want NotFound", err, status.Code(err))
		}
		if env.hub.get(unknownSID) != nil {
			t.Fatal("unknown session created a live session")
		}
		if _, statErr := os.Stat(filepath.Join(env.root, "sessions", unknownSID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected no session dir for unknown ID, stat err = %v", statErr)
		}
		if _, ok := env.ing.pushAnalyses[unknownSID]; ok {
			t.Fatal("unknown session recorded a push analysis")
		}
		if _, ok := env.ing.pushGates[unknownSID]; ok {
			t.Fatal("unknown session leaked a push gate")
		}
		if stopCalls.Load() != 0 {
			t.Fatalf("stopCapture calls = %d, want 0", stopCalls.Load())
		}
	})

	t.Run("canceled_lookup_preserves_open_session", func(t *testing.T) {
		const sid = "open-session"
		env := newPushErrorTestEnv(t)
		if err := env.st.CreateSession(ctx, store.NewSession{
			ID:     sid,
			Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN,
		}); err != nil {
			t.Fatal(err)
		}
		var stopCalls atomic.Int32
		env.ing.stopCapture = func(_ context.Context, _ string) error {
			stopCalls.Add(1)
			return nil
		}

		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		err := env.ing.PushFlows(&fakePushStream{
			ctx: canceledCtx,
			batches: []*trafficv1.FlowBatch{{
				SessionId: sid,
				Flows:     []*trafficv1.Flow{{Id: "f1", Protocol: "HTTP/1.1", Authority: "example.com"}},
			}},
		})
		if status.Code(err) != codes.Canceled {
			t.Fatalf("PushFlows(canceled) = %v (code %s), want Canceled", err, status.Code(err))
		}
		if env.hub.get(sid) != nil {
			t.Fatal("canceled lookup created a live session")
		}
		if n := countAnalysesInBundle(t, env.root, sid); n != 0 {
			t.Fatalf("analyses count after canceled lookup = %d, want 0", n)
		}
		if _, ok := env.ing.pushAnalyses[sid]; ok {
			t.Fatal("canceled lookup recorded a push analysis")
		}
		if _, ok := env.ing.pushGates[sid]; ok {
			t.Fatal("canceled lookup leaked a push gate")
		}
		if stopCalls.Load() != 0 {
			t.Fatalf("stopCapture calls = %d, want 0", stopCalls.Load())
		}
		sess, err := env.st.GetSession(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
			t.Fatalf("session status = %s, want SESSION_STATUS_OPEN", sess.GetStatus())
		}
		if err := env.ing.PushFlows(&fakePushStream{
			ctx: ctx,
			batches: []*trafficv1.FlowBatch{{
				SessionId: sid,
				Flows:     []*trafficv1.Flow{{Id: "f2", Protocol: "HTTP/1.1", Authority: "example.com"}},
			}},
		}); err != nil {
			t.Fatalf("subsequent PushFlows failed: %v", err)
		}
	})

	t.Run("catalog_lookup_error_creates_nothing", func(t *testing.T) {
		const sid = "catalog-err"
		env := newPushErrorTestEnv(t, sid)
		var stopCalls atomic.Int32
		env.ing.stopCapture = func(_ context.Context, _ string) error {
			stopCalls.Add(1)
			return nil
		}
		env.st.Close()

		err := env.ing.PushFlows(&fakePushStream{
			ctx: ctx,
			batches: []*trafficv1.FlowBatch{{
				SessionId: sid,
				Flows:     []*trafficv1.Flow{{Id: "f1", Protocol: "HTTP/1.1", Authority: "example.com"}},
			}},
		})
		if status.Code(err) != codes.Internal {
			t.Fatalf("PushFlows(closed catalog) = %v (code %s), want Internal", err, status.Code(err))
		}
		if env.hub.get(sid) != nil {
			t.Fatal("failed catalog lookup created a live session")
		}
		if n := countAnalysesInBundle(t, env.root, sid); n != 0 {
			t.Fatalf("analyses count after catalog lookup error = %d, want 0", n)
		}
		if _, ok := env.ing.pushAnalyses[sid]; ok {
			t.Fatal("failed catalog lookup recorded a push analysis")
		}
		if _, ok := env.ing.pushGates[sid]; ok {
			t.Fatal("failed catalog lookup leaked a push gate")
		}
		if stopCalls.Load() != 0 {
			t.Fatalf("stopCapture calls = %d, want 0", stopCalls.Load())
		}
	})

	t.Run("expired_deadline_reclaims_gate", func(t *testing.T) {
		const sid = "expired-lookup"
		env := newPushErrorTestEnv(t, sid)
		expiredCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer cancel()
		err := env.ing.PushFlows(&fakePushStream{
			ctx: expiredCtx,
			batches: []*trafficv1.FlowBatch{{
				SessionId: sid,
				Flows:     []*trafficv1.Flow{{Id: "f1", Protocol: "HTTP/1.1", Authority: "example.com"}},
			}},
		})
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("PushFlows(expired) = %v (code %s), want DeadlineExceeded", err, status.Code(err))
		}
		if _, ok := env.ing.pushGates[sid]; ok {
			t.Fatal("expired lookup leaked a push gate")
		}
	})

	t.Run("first_push_lookup_is_bounded_and_does_not_block_unrelated_sessions", func(t *testing.T) {
		const sidA, sidB = "sess-a", "sess-b"
		env := newPushErrorTestEnv(t, sidA, sidB)
		lookupEntered := make(chan struct{})
		releaseLookup := make(chan struct{})
		var gotDeadline atomic.Bool
		var aLookups atomic.Int32
		env.ing.beforePushLookup = func(lookupCtx context.Context, sid string) {
			if sid != sidA {
				return
			}
			if _, ok := lookupCtx.Deadline(); ok {
				gotDeadline.Store(true)
			}
			if aLookups.Add(1) == 1 {
				close(lookupEntered)
				<-releaseLookup
			}
		}

		errChA1 := make(chan error, 1)
		go func() {
			errChA1 <- env.ing.PushFlows(&fakePushStream{
				ctx: ctx,
				batches: []*trafficv1.FlowBatch{{
					SessionId: sidA,
					Flows:     []*trafficv1.Flow{{Id: "a1", Protocol: "HTTP/1.1", Authority: "a.example"}},
				}},
			})
		}()
		<-lookupEntered
		if !gotDeadline.Load() {
			t.Fatal("first-push lookup had no deadline on unbounded caller ctx")
		}

		// Both pushes must share one initialization even while the first lookup is blocked.
		errChA2 := make(chan error, 1)
		go func() {
			errChA2 <- env.ing.PushFlows(&fakePushStream{
				ctx: ctx,
				batches: []*trafficv1.FlowBatch{{
					SessionId: sidA,
					Flows:     []*trafficv1.Flow{{Id: "a2", Protocol: "HTTP/1.1", Authority: "a.example"}},
				}},
			})
		}()

		// While sidA is blocked in catalog lookup, unrelated sidB must push and close freely.
		if err := env.ing.PushFlows(&fakePushStream{
			ctx: ctx,
			batches: []*trafficv1.FlowBatch{{
				SessionId: sidB,
				Flows:     []*trafficv1.Flow{{Id: "b1", Protocol: "HTTP/1.1", Authority: "b.example"}},
			}},
		}); err != nil {
			t.Fatalf("unrelated PushFlows(sidB) failed while sidA lookup blocked: %v", err)
		}
		if _, err := env.ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sidB}); err != nil {
			t.Fatalf("unrelated CloseSession(sidB) failed while sidA lookup blocked: %v", err)
		}

		close(releaseLookup)
		if err := <-errChA1; err != nil {
			t.Fatalf("PushFlows(sidA #1): %v", err)
		}
		if err := <-errChA2; err != nil {
			t.Fatalf("PushFlows(sidA #2): %v", err)
		}
		if aLookups.Load() != 1 {
			t.Fatalf("sidA lookup calls = %d, want 1", aLookups.Load())
		}
		if n := countAnalysesInBundle(t, env.root, sidA); n != 1 {
			t.Fatalf("sidA analyses count = %d, want 1", n)
		}
		env.ing.pushMu.Lock()
		gatesLeft := len(env.ing.pushGates)
		env.ing.pushMu.Unlock()
		if gatesLeft != 0 {
			t.Fatalf("pushGates still holds %d entries after all callers exited", gatesLeft)
		}
	})
}

func countAnalysesInBundle(t *testing.T, root, sid string) int {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(root, "sessions", sid, "flows.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM analyses").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
