package server

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

func TestForceCloseSessionGuards(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	ing := &Ingest{st: st, hub: newLiveHub()}

	if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: uuid.NewString()}); status.Code(err) != codes.NotFound {
		t.Errorf("missing session: code=%v", status.Code(err))
	}
	for _, initial := range []trafficv1.SessionStatus{
		trafficv1.SessionStatus_SESSION_STATUS_UNSPECIFIED,
		trafficv1.SessionStatus_SESSION_STATUS_DECODING,
		trafficv1.SessionStatus_SESSION_STATUS_CLOSED,
		trafficv1.SessionStatus_SESSION_STATUS_ERROR,
	} {
		sid := uuid.NewString()
		if err := st.CreateSession(ctx, store.NewSession{ID: sid, Source: "import", Status: initial}); err != nil {
			t.Fatal(err)
		}
		req := &trafficv1.CloseSessionRequest{SessionId: sid, Metadata: map[string]string{"source": "changed"}}
		if _, err := ing.ForceCloseSession(ctx, req); status.Code(err) != codes.FailedPrecondition {
			t.Errorf("force close %v: %v", initial, err)
		}
		sess, err := st.GetSession(ctx, sid)
		if err != nil || sess.GetStatus() != initial || sess.GetMetadata()["source"] != "" {
			t.Fatalf("rejected close changed %v: %v, %v", initial, sess, err)
		}
	}
}

type failOnceStatStore struct {
	objstore.Store
	key string
}

func (s *failOnceStatStore) Stat(key string) (objstore.FileInfo, error) {
	if key == s.key {
		s.key = ""
		return objstore.FileInfo{}, errors.New("injected stat failure")
	}
	return s.Store.Stat(key)
}

func TestCaptureFileInspection(t *testing.T) {
	ctx := context.Background()
	const sid = "inspect"
	for _, tc := range []struct {
		name, key string
		prune     bool
	}{
		{"pcap", pcapKey(sid), false},
		{"keylog", keylogKey(sid), false},
		{"before pruning", pcapKey(sid), true},
		{"missing files", "", true},
		{"empty files", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPushErrorTestEnv(t, sid)
			if tc.prune {
				if err := env.st.SetSessionMetadata(ctx, sid, map[string]string{pidsCaptureKey: "42"}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.key != "" {
				if err := env.ing.obj.WriteAt(tc.key, []byte("kept"), 0); err != nil {
					t.Fatal(err)
				}
			} else if tc.name == "empty files" {
				for _, key := range []string{pcapKey(sid), keylogKey(sid)} {
					if err := env.ing.obj.WriteAt(key, nil, 0); err != nil {
						t.Fatal(err)
					}
				}
			}
			env.ing.obj = &failOnceStatStore{env.ing.obj, tc.key}
			summary, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid})
			if tc.key == "" {
				if err != nil || summary.GetSession().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
					t.Fatalf("close = %v, %v", summary, err)
				}
				return
			}
			if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "injected stat failure") {
				t.Errorf("close = %v, want inspection failure", err)
			}
			sess, err := env.st.GetSession(ctx, sid)
			if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || !strings.Contains(sess.GetMetadata()[ingestErrorKey], "injected stat failure") {
				t.Errorf("session = %v, %v; want ERROR with diagnostic", sess, err)
			}
			if fi, err := env.ing.obj.Stat(tc.key); err != nil || fi.Size != 4 {
				t.Errorf("stored file = %v, %v", fi, err)
			}
		})
	}
}

func TestForceCloseReportsBatchWriteFailure(t *testing.T) {
	ctx := context.Background()
	const sid = "batch"
	env := newPushErrorTestEnv(t, sid)
	db, err := sql.Open("sqlite", filepath.Join(env.root, "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Fail before decode, while the catalog still permits terminal status writes.
	if _, err := db.Exec(`CREATE TRIGGER fail_sizes BEFORE UPDATE OF pcap_bytes ON sessions
		BEGIN SELECT RAISE(ABORT, 'injected size failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != codes.Internal {
		t.Errorf("force close = %v, want Internal", err)
	}
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR {
		t.Fatalf("status = %v, err = %v, want ERROR", sess.GetStatus(), err)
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
	// Fail only the importer's successful close, allowing its ERROR write to retain committed rows.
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

func TestCaptureLookupFailure(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name         string
		live, closed bool
	}{
		{"batch", false, false}, {"live", true, false}, {"already closed", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPushErrorTestEnv(t)
			mode := trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE
			if tc.live {
				mode = trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE
			}
			s, err := env.ing.openCapture(ctx, captureBegin(mode).GetBegin())
			if err != nil {
				t.Fatal(err)
			}
			sid := s.id
			ls := env.hub.get(sid)
			var wantCount uint32
			if tc.live {
				defer ls.stopDecode()
				if err := env.st.CreateAnalysis(ctx, store.NewAnalysis{ID: "a1", SessionID: sid, Engine: "live"}); err != nil {
					t.Fatal(err)
				}
				if _, err := env.st.InsertFlows(ctx, sid, "a1", []*decode.Flow{{ID: "f1", Method: "GET"}}); err != nil {
					t.Fatal(err)
				}
				ls.stopFlusher() // Keep the second flow pending until the owner encounters the lookup fault.
				ls.onFlow(&decode.Flow{ID: "pending", Method: "GET"}, true)
				wantCount = 2
			}
			want := trafficv1.SessionStatus_SESSION_STATUS_ERROR
			if tc.closed {
				wantCount = 7
				want = trafficv1.SessionStatus_SESSION_STATUS_CLOSED
				if err := env.st.FinishSession(ctx, sid, want, 7); err != nil {
					t.Fatal(err)
				}
			}
			db, err := sql.Open("sqlite", filepath.Join(env.root, "catalog.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			// Break the full lookup while leaving a conditional status update possible.
			if _, err := db.Exec(`ALTER TABLE session_metadata RENAME TO unavailable`); err != nil {
				t.Fatal(err)
			}
			if _, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); status.Code(err) != codes.Internal || env.hub.runtime(sid) == nil || env.hub.get(sid) != ls {
				t.Fatalf("failed administrative lookup disturbed owner: %v", err)
			}
			if _, err := env.ing.finishCapture(sid); status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "session_metadata") {
				t.Fatalf("owner lookup = %v", err)
			}
			if env.hub.runtime(sid) != nil || env.hub.get(sid) != nil {
				t.Error("capture still registered")
			}
			if ls != nil && ls.finalStatus() != want {
				t.Errorf("subscriber status = %v, want %v", ls.finalStatus(), want)
			}
			if tc.live {
				wantRows := 2
				if tc.closed {
					wantRows = 1
				}
				if n, err := env.st.CountFlows(ctx, sid); err != nil || n != wantRows {
					t.Errorf("bundle rows = %d, %v; want %d", n, err, wantRows)
				}
			}
			if _, err := db.Exec(`ALTER TABLE unavailable RENAME TO session_metadata`); err != nil {
				t.Fatal(err)
			}
			sess, err := env.st.GetSession(ctx, sid)
			if err != nil || sess.GetStatus() != want || sess.GetClosedAtUnixMs() == 0 || sess.GetFlowCount() != wantCount {
				t.Fatalf("session = %v, %v", sess, err)
			}
		})
	}
}

func TestForceCloseCanceledLookupLeavesLiveSessionRunning(t *testing.T) {
	const sid = "cancel-force-close"
	env := newPushErrorTestEnv(t)
	ls := newFlushSession(t, env.st, sid)
	env.hub.attach(sid, ls)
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
	if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if _, err := ing.finalizeSession(ctx, sid); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second finalize: code=%v, want FailedPrecondition", status.Code(err))
	}

	busy := open()
	owner, _ := ing.hub.reserve(busy)
	defer ing.hub.remove(owner)
	if _, err := ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: busy}); err != errFinalizing {
		t.Fatalf("force close during a finalize: %v, want errFinalizing", err)
	}
	if got, _ := st.GetSession(ctx, busy); got.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
		t.Fatalf("force close marked a session closed under a running finalize: %v", got.GetStatus())
	}
}

func TestCaptureSummaryFailureDoesNotUndoCommit(t *testing.T) {
	env := newPushErrorTestEnv(t)
	sid := openPushed(t, env.ing)
	ctx := context.Background()
	if err := sendBatch(ctx, env.ing, sid, &trafficv1.FlowBatch{Flows: []*trafficv1.Flow{{Id: "saved"}}}); err != nil {
		t.Fatal(err)
	}
	ls := env.hub.get(sid)
	db, err := sql.Open("sqlite", filepath.Join(env.root, "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Fail only the summary scan, after the status and count are durable.
	if _, err := db.Exec(`CREATE TRIGGER break_summary AFTER UPDATE OF status ON sessions
 WHEN NEW.status = 'SESSION_STATUS_CLOSED' BEGIN UPDATE sessions SET created_at='unreadable' WHERE id=NEW.id; END`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.ing.finishCapture(sid); status.Code(err) != codes.Internal {
		t.Fatalf("summary error = %v", err)
	}
	if _, err := db.Exec(`UPDATE sessions SET created_at=1`); err != nil {
		t.Fatal(err)
	}
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetFlowCount() != 1 || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || ls.finalStatus() != sess.GetStatus() || env.hub.runtime(sid) != nil {
		t.Fatalf("durable=%v live=%v err=%v", sess, ls.finalStatus(), err)
	}
}

func TestManualRecoveryKeepsCommittedLiveAnalysis(t *testing.T) {
	const sid = "interrupted"
	env := newPushErrorTestEnv(t)
	ls := newFlushSession(t, env.st, sid)
	ls.onFlow(&decode.Flow{ID: "committed", Method: "GET"}, true)
	ctx := context.Background()
	if err := ls.flush(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := env.ing.obj.WriteAt(pcapKey(sid), []byte("partial pcap"), 0); err != nil {
		t.Fatal(err)
	}
	summary, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid})
	if err != nil || summary.GetSession().GetFlowCount() != 1 || summary.GetSession().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || countAnalysesInBundle(t, env.root, sid) != 1 {
		t.Fatalf("recovery=%v err=%v", summary, err)
	}
}
