package server

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
		if err := st.CreateSession(ctx, store.NewSession{ID: id, Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN}); err != nil {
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
			env := newPushErrorTestEnv(t)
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

			sid := openPushed(t, ing)
			flows := []*trafficv1.Flow{
				pushedTCP("tcp", "fake.test", "203.0.113.1:443", map[string]string{tlsSNIKey: "fake.test"}),
				{Id: "ws", Protocol: "HTTP/1.1", Authority: "fake.test", HasMessages: true},
			}
			if err := sendBatch(ctx, ing, sid, &trafficv1.FlowBatch{
				Flows: flows,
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
				opErr = sendBatch(ctx, ing, sid, &trafficv1.FlowBatch{
					Flows: []*trafficv1.Flow{{Id: "f2", Protocol: "HTTP/1.1", Authority: "example.com"}},
				})
			case "flow":
				opErr = sendBatch(ctx, ing, sid, &trafficv1.FlowBatch{
					Flows:         flows,
					ClosedFlowIds: []string{"tcp", "ws"},
				})
			case "session":
				_, opErr = ing.finishCapture(sid)
			}
			if tc.scope != "session" {
				_, _ = ing.finishCapture(sid)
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
			if hub.runtime(sid) != nil {
				t.Fatal("capture runtime was not removed after ingest error")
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

			if err := sendBatch(ctx, ing, sid, &trafficv1.FlowBatch{
				Flows: []*trafficv1.Flow{{Id: "late", Protocol: "HTTP/1.1", Authority: "example.com"}},
			}); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("post-error batch = %v, want FailedPrecondition", err)
			}
		})
	}
}

func TestPushedAnalysisStartupFailure(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	var sid string
	env.ing.beforePassiveStart = func(id string) {
		sid = id
		db, err := sql.Open("sqlite", filepath.Join(env.root, "sessions", sid, "flows.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec("CREATE TRIGGER fail_analysis BEFORE INSERT ON analyses BEGIN SELECT RAISE(ABORT,'analysis disk full'); END"); err != nil {
			t.Fatal(err)
		}
	}
	stream := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{flowsBeginFrame(), captureEnd()}}
	if err := env.ing.Capture(stream); status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "analysis disk full") {
		t.Fatalf("startup = %v, want analysis failure", err)
	}
	if stream.opened != nil || env.hub.get(sid) != nil {
		t.Fatal("failed startup admitted a session")
	}
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("session after failed startup = %v, %v", sess, err)
	}
}

func TestPushedStreamOwnsBatchesUntilDisconnect(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	batch := func(id, host string) *trafficv1.CaptureRequest {
		return &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Batch{Batch: &trafficv1.FlowBatch{Flows: []*trafficv1.Flow{{Id: id, Protocol: "HTTP/1.1", Authority: host}}}}}
	}
	owner := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{flowsBeginFrame(), batch("same", "owner.test"), batch("second", "second.test")}}
	disconnect := make(chan struct{})
	close(disconnect)
	if err := env.ing.Capture(&brokenUpload{owner, disconnect}); !errors.Is(err, context.Canceled) || owner.closed != nil {
		t.Fatalf("disconnect = %v, closed = %v", err, owner.closed)
	}
	sid := owner.opened.GetSessionId()
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || sess.GetFlowCount() != 2 || env.hub.get(sid) != nil {
		t.Fatalf("recovered session = %v, %v", sess, err)
	}
	other := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{flowsBeginFrame(), batch("same", "other.test"), captureEnd()}}
	if err := env.ing.Capture(other); err != nil {
		t.Fatal(err)
	}
	otherID := other.opened.GetSessionId()
	if otherID == sid || other.closed.GetSession().GetId() != otherID || other.closed.GetSession().GetFlowCount() != 1 {
		t.Fatalf("second stream opened = %v, closed = %v", other.opened, other.closed)
	}
	for id, host := range map[string]string{sid: "owner.test", otherID: "other.test"} {
		flow, err := env.st.GetFlow(ctx, id, "same")
		if err != nil || flow.GetAuthority() != host {
			t.Fatalf("session %s flow = %v, %v, want %s", id, flow, err, host)
		}
	}
}

type blockingDecoderSession struct {
	entered chan struct{}
	wait    <-chan struct{}
	closed  int
}

func (b *blockingDecoderSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	close(b.entered)
	<-b.wait
	return []decoders.Message{{FromClient: turn.FromClient, TSUnixMicros: turn.TSUnixMicros, Payload: []byte("decoded-late")}}, nil
}
func (b *blockingDecoderSession) Close() error { b.closed++; return nil }

func TestForceCloseWaitsForAcceptedBatch(t *testing.T) {
	for name, fail := range map[string]bool{"committed": false, "failed": true} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			env := newPushErrorTestEnv(t)
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			decoder := &blockingDecoderSession{entered: make(chan struct{}), wait: release}
			installPushedDecoder(t, &trafficv1.DecoderDescriptor{
				Name: "slowproto", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
				WsFrames: []string{"binary"},
				Match:    []*trafficv1.DecoderMatchRules{{Host: []string{"slow.test"}}},
			}, func(decoders.ConnMeta) decoders.Session { return decoder })
			sid := openPushed(t, env.ing)
			if err := sendBatch(ctx, env.ing, sid, &trafficv1.FlowBatch{Flows: []*trafficv1.Flow{
				{Id: "seed", Protocol: "HTTP/1.1", Authority: "seed.test"},
				{Id: "ws", Protocol: "HTTP/1.1", Authority: "slow.test", HasMessages: true},
			}}); err != nil {
				t.Fatal(err)
			}
			if fail {
				db, err := sql.Open("sqlite", filepath.Join(env.root, "sessions", sid, "flows.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec(`CREATE TRIGGER fail_msg BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT,'disk full'); END`); err != nil {
					t.Fatal(err)
				}
			}
			batchCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			sent := make(chan error, 1)
			go func() {
				sent <- sendBatch(batchCtx, env.ing, sid, &trafficv1.FlowBatch{Messages: []*trafficv1.Message{pushPipelineMessage("ws", "binary", "hello", 10, true)}})
			}()
			<-decoder.entered
			cancel()
			rt := env.hub.runtime(sid)
			closed := make(chan error, 1)
			go func() {
				_, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid})
				closed <- err
			}()
			waitFor(t, func() bool {
				rt.mu.Lock()
				defer rt.mu.Unlock()
				return rt.phase == stopping
			})
			select {
			case err := <-closed:
				t.Fatalf("force-close returned before accepted batch finished: %v", err)
			default:
			}
			unblock()
			sendErr, closeErr := <-sent, <-closed
			if sendErr != nil {
				_, _ = env.ing.finishCapture(sid)
			}
			if decoder.closed != 1 {
				t.Fatalf("decoder closes = %d, want 1", decoder.closed)
			}
			sess, err := env.st.GetSession(ctx, sid)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := env.st.GetFlow(ctx, sid, "seed"); err != nil {
				t.Fatalf("committed flow unreadable: %v", err)
			}
			if fail {
				if sendErr == nil || !strings.Contains(sendErr.Error(), "disk full") || closeErr == nil ||
					sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || !strings.Contains(sess.GetMetadata()[ingestErrorKey], "disk full") {
					t.Fatalf("send = %v, close = %v, session = %v", sendErr, closeErr, sess)
				}
				return
			}
			if sendErr != nil || closeErr != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
				t.Fatalf("send = %v, close = %v, session = %v", sendErr, closeErr, sess)
			}
			msgs, err := env.st.ListMessages(ctx, sid, "ws")
			if err != nil || len(msgs) != 1 || string(msgs[0].GetPayload().GetInline()) != "decoded-late" {
				t.Fatalf("accepted message = %v, %v", msgs, err)
			}
		})
	}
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

func TestCaptureStopsReadingQueuedFramesAfterWriteFailure(t *testing.T) {
	env := newPushErrorTestEnv(t)
	env.ing.beforePassiveStart = func(sid string) {
		db, err := sql.Open("sqlite", filepath.Join(env.root, "sessions", sid, "flows.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`CREATE TRIGGER fail_second BEFORE INSERT ON flows WHEN NEW.id='second' BEGIN SELECT RAISE(ABORT,'disk full'); END`); err != nil {
			t.Fatal(err)
		}
	}
	stream := &fakeUploadStream{ctx: context.Background(), chunks: []*trafficv1.CaptureRequest{flowsBeginFrame()}}
	for _, id := range []string{"first", "second", "late"} {
		batch := &trafficv1.FlowBatch{Flows: []*trafficv1.Flow{{Id: id, Protocol: "HTTP/1.1"}}}
		stream.chunks = append(stream.chunks, &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Batch{Batch: batch}})
	}
	if err := env.ing.Capture(stream); status.Code(err) != codes.Internal || stream.pos != 3 || stream.closed != nil {
		t.Fatalf("capture=%v frames read=%d closed=%v", err, stream.pos, stream.closed)
	}
	sess, err := env.st.GetSession(stream.ctx, stream.opened.GetSessionId())
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || sess.GetFlowCount() != 1 {
		t.Fatalf("session=%v err=%v", sess, err)
	}
}
