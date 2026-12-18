package server

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

// TestForceCloseSessionGuards covers the guards: a missing session is NotFound, and an
// already-finalized session is refused.
func TestForceCloseSessionGuards(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	ing := &Ingest{st: st}

	if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: uuid.NewString()}); status.Code(err) != codes.NotFound {
		t.Errorf("missing session: code=%v", status.Code(err))
	}
	for _, term := range []trafficv1.SessionStatus{
		trafficv1.SessionStatus_SESSION_STATUS_CLOSED,
		trafficv1.SessionStatus_SESSION_STATUS_ERROR,
	} {
		sid := uuid.NewString()
		if err := st.CreateSession(ctx, store.NewSession{ID: sid, Source: "import", Status: term}); err != nil {
			t.Fatal(err)
		}
		if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != codes.FailedPrecondition {
			t.Errorf("already %v: code=%v", term, status.Code(err))
		}
	}
}

func TestForceCloseSessionToleratesOldBundle(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		testForceCloseOldBundle(t, trafficv1.SessionStatus_SESSION_STATUS_OPEN, trafficv1.SessionStatus_SESSION_STATUS_CLOSED, codes.OK)
	})
	t.Run("decoding", func(t *testing.T) {
		testForceCloseOldBundle(t, trafficv1.SessionStatus_SESSION_STATUS_DECODING, trafficv1.SessionStatus_SESSION_STATUS_ERROR, codes.Internal)
	})
}

func testForceCloseOldBundle(t *testing.T, initial, want trafficv1.SessionStatus, wantCode codes.Code) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	sid := uuid.NewString()

	st1, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st1.CreateSession(ctx, store.NewSession{ID: sid, Source: "mitmproxy", Status: initial}); err != nil {
		t.Fatal(err)
	}
	st1.Close()
	writeOldFlowsBundle(t, dir, sid) // overwrite the bundle with a pre-columns schema

	st2, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st2.Close)
	obj, err := objstore.NewFSStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ing := &Ingest{st: st2, obj: obj, hub: newLiveHub()}

	if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != wantCode {
		t.Fatalf("force close = %v, want %v", err, wantCode)
	}
	got, err := st2.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetStatus() != want {
		t.Errorf("status = %v, want %v", got.GetStatus(), want)
	}
}

func TestForceClosePreservesPartialImport(t *testing.T) {
	ctx := context.Background()
	const sid = "partial-import"
	env := newPushErrorTestEnv(t)
	if err := env.st.CreateSession(ctx, store.NewSession{ID: sid, Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN}); err != nil {
		t.Fatal(err)
	}
	for key, name := range map[string]string{pcapKey(sid): "sample.pcap", keylogKey(sid): "sample.key.log"} {
		f, err := os.Open(filepath.Join("..", "decode", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := env.ing.obj.Put(key, f); err != nil {
			t.Fatal(err)
		}
	}
	// Fail only the importer's successful close, leaving its ERROR write and a stale zero-count fallback possible.
	db, err := sql.Open("sqlite", filepath.Join(env.root, "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_close BEFORE UPDATE OF status ON sessions
		WHEN NEW.status = 'SESSION_STATUS_CLOSED' AND NEW.flow_count > 0
		BEGIN SELECT RAISE(ABORT, 'injected close failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != codes.Internal {
		t.Fatalf("force close = %v, want import error", err)
	}
	n, err := env.st.CountFlows(ctx, sid)
	if err != nil || n == 0 {
		t.Fatalf("expected committed flows, got %d: %v", n, err)
	}
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || int(sess.GetFlowCount()) != n {
		t.Fatalf("session = %v, err = %v, want ERROR with %d flows", sess, err, n)
	}
}

func TestForceCloseCanceledLookupLeavesLiveSessionRunning(t *testing.T) {
	const sid = "cancel-force-close"
	env := newPushErrorTestEnv(t)
	ls := newFlushSession(t, env.st, sid)
	env.hub.sessions[sid] = ls
	ls.startFlusher()
	defer ls.stopDecode()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lookup := cancelOnLookupContext{ctx, cancel}
	if _, err := env.ing.ForceCloseSession(lookup, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != codes.Canceled {
		t.Fatalf("force close = %v, want Canceled", err)
	}
	if env.hub.get(sid) != ls {
		t.Fatal("undrained session removed")
	}
	select {
	case <-ls.stopFlush:
		t.Fatal("flusher stopped before successful lookup")
	default:
	}
}

// A session is finalized once. A client that closes the session and then drops its upload
// stream reaches finalizeSession a second time (the broken stream auto-finalizes); on a
// captured session that second pass would run a tshark batch decode and store a second
// analysis. And while one finalize runs, another (or a force close) must not start.
func TestASessionIsFinalizedOnce(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	obj, err := objstore.NewFSStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ing := &Ingest{st: st, obj: obj, hub: newLiveHub()}
	open := func() string {
		sid := uuid.NewString()
		if err := st.CreateSession(ctx, store.NewSession{ID: sid, Source: "mitmproxy", Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN}); err != nil {
			t.Fatal(err)
		}
		return sid
	}

	sid := open()
	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if _, err := ing.finalizeSession(ctx, sid); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second finalize: code=%v, want FailedPrecondition", status.Code(err))
	}

	busy := open()
	ing.beginFinalize(busy)
	defer ing.endFinalize(busy)
	if _, err := ing.CloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: busy}); err != errFinalizing {
		t.Fatalf("close during a finalize: %v, want errFinalizing", err)
	}
	if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: busy}); err != errFinalizing {
		t.Fatalf("force close during a finalize: %v, want errFinalizing", err)
	}
	if got, _ := st.GetSession(ctx, busy); got.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
		t.Fatalf("force close marked a session closed under a running finalize: %v", got.GetStatus())
	}
}

// writeOldFlowsBundle replaces a session's flows.sqlite with the flows table as it stood
// before the proxy_* and later columns — the read path now requires them, so opening it
// trips ErrSchemaOutdated.
func writeOldFlowsBundle(t *testing.T, dataRoot, sid string) {
	t.Helper()
	p := filepath.Join(dataRoot, "sessions", sid, "flows.sqlite")
	for _, s := range []string{p, p + "-wal", p + "-shm"} {
		_ = os.Remove(s)
	}
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), `CREATE TABLE flows (
		id TEXT PRIMARY KEY, session_id TEXT, analysis_id TEXT, frame_number INTEGER,
		ts_micros INTEGER, method TEXT, scheme TEXT, authority TEXT, path TEXT, query TEXT,
		protocol TEXT, status INTEGER, src_addr TEXT, dst_addr TEXT, user_agent TEXT,
		content_type TEXT, request_bytes INTEGER, tls_decrypted INTEGER NOT NULL DEFAULT 0,
		tcp_stream TEXT, h2_stream_id TEXT, req_body_ref TEXT, resp_body_ref TEXT);`); err != nil {
		t.Fatal(err)
	}
}
