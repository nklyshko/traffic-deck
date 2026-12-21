package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(st.Close)
	return st
}

func TestSlowBundleStartupDoesNotBlockOtherSessions(t *testing.T) {
	st := openTestStore(t)
	ctx := t.Context()
	if err := st.CreateSession(ctx, NewSession{ID: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: "analysis", SessionID: "active", Engine: "live"}); err != nil {
		t.Fatal(err)
	}
	// A migration gives us a deterministic pause inside SQLite, before the new
	// Session may be visible and without depending on filesystem timings.
	if _, err := st.sessionDB(ctx, "starting"); err != nil {
		t.Fatal(err)
	}
	st.closeSessionDB("starting")
	entered, release := make(chan struct{}), make(chan struct{})
	previous := sessionMigrations
	sessionMigrations = append(previous, func(context.Context, *sql.Tx) error {
		close(entered)
		<-release
		return nil
	})
	defer func() { sessionMigrations = previous }()
	created := make(chan error, 1)
	go func() { created <- st.CreateSession(ctx, NewSession{ID: "starting"}) }()
	select {
	case <-entered:
	case err := <-created:
		t.Fatalf("startup skipped migration: %v", err)
	}
	defer func() {
		close(release)
		if err := <-created; err != nil {
			t.Error(err)
		}
		if exists, err := st.SessionExists(ctx, "starting"); err != nil || !exists {
			t.Errorf("after migration: exists=%v err=%v", exists, err)
		}
	}()
	if exists, err := st.SessionExists(ctx, "starting"); err != nil || exists {
		t.Fatalf("premature publication: exists=%v err=%v", exists, err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := st.InsertFlows(ctx, "active", "analysis", []*decode.Flow{{ID: "one", Method: "GET"}})
		if err == nil {
			err = st.SetSessionLabel(ctx, "active", "updated")
		}
		if err == nil {
			waitCtx, cancel := context.WithCancel(ctx)
			cancel()
			if db, waitErr := st.sessionDB(waitCtx, "starting"); db != nil || waitErr != context.Canceled {
				t.Errorf("canceled waiter: db=%v err=%v", db, waitErr)
			}
		}
		written <- err
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("unrelated bundle or catalog write blocked behind startup")
	}
}

func TestCreateSessionRollback(t *testing.T) {
	ctx := context.Background()
	for _, stage := range []string{"metadata", "bundle"} {
		t.Run(stage, func(t *testing.T) {
			st := openTestStore(t)
			if stage == "metadata" {
				if _, err := st.catalog.Exec(`CREATE TRIGGER fail_metadata BEFORE INSERT ON session_metadata
					BEGIN SELECT RAISE(ABORT, 'metadata failed'); END`); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(st.dataRoot, "sessions"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			ns := NewSession{ID: "test", Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN, Metadata: map[string]string{"key": "value"}}
			if err := st.CreateSession(ctx, ns); err == nil {
				t.Fatal("creation succeeded")
			}
			if _, err := st.GetSession(ctx, ns.ID); err != ErrNotFound {
				t.Fatalf("lookup = %v, want ErrNotFound", err)
			}
			if stage == "metadata" {
				if _, err := os.Stat(filepath.Join(st.dataRoot, "sessions", ns.ID)); !os.IsNotExist(err) {
					t.Errorf("failed startup left a bundle: stat error = %v", err)
				}
				if st.sessions[ns.ID] != nil {
					t.Error("failed startup retained a cached handle")
				}
			}
			var n int
			if err := st.catalog.QueryRow(`SELECT count(*) FROM session_metadata`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("metadata rows = %d, %v", n, err)
			}
		})
	}
}

func TestCreateSessionRollbackPreservesExistingFiles(t *testing.T) {
	st := openTestStore(t)
	ctx := t.Context()
	if _, err := st.catalog.Exec(`CREATE TRIGGER reject BEFORE INSERT ON sessions
		BEGIN SELECT RAISE(ABORT, 'rejected'); END`); err != nil {
		t.Fatal(err)
	}
	// Import copies the recording before creating the catalog row.
	dir := filepath.Join(st.dataRoot, "sessions", "import")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pcap := filepath.Join(dir, "capture.pcap")
	if err := os.WriteFile(pcap, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, NewSession{ID: "import"}); err == nil {
		t.Fatal("creation succeeded")
	}
	if data, err := os.ReadFile(pcap); err != nil || string(data) != "original" {
		t.Fatalf("recording = %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "flows.sqlite")); !os.IsNotExist(err) {
		t.Fatalf("new database survived rollback: stat error = %v", err)
	}

	db, err := st.sessionDB(ctx, "existing")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE preserved (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	st.closeSessionDB("existing")
	if err := st.CreateSession(ctx, NewSession{ID: "existing"}); err == nil {
		t.Fatal("creation succeeded")
	}
	db, err = st.sessionDB(ctx, "existing")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO preserved VALUES (1)`); err != nil {
		t.Fatal(err)
	}
}

func TestFailOpenSessionWithoutReadableCount(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	const sid = "unreadable"
	if err := st.CreateSession(ctx, NewSession{ID: sid, Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.catalog.Exec(`UPDATE sessions SET flow_count=7 WHERE id=?`, sid); err != nil {
		t.Fatal(err)
	}
	if _, err := st.sessions[sid].Exec(`ALTER TABLE flows RENAME TO unavailable`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FailOpenSession(ctx, sid); err != nil {
		t.Fatal(err)
	}
	sess, err := st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || sess.GetFlowCount() != 7 {
		t.Fatalf("session = %v, %v", sess, err)
	}
}

func TestSessionFlowRoundTrip(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	sid := uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{
		ID:        sid,
		Label:     "test",
		Source:    "import",
		Status:    trafficv1.SessionStatus_SESSION_STATUS_DECODING,
		PcapBytes: 123,
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}

	aid := uuid.NewString()
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "tshark", TLSKeyLogUsed: true}); err != nil {
		t.Fatalf("create analysis: %v", err)
	}

	flows := []*decode.Flow{{
		FrameNumber: 7, TSUnixMicros: 1700000000000000,
		Method: "GET", Scheme: "https", Authority: "example.com", Path: "/a", Query: "x=1",
		Protocol: "HTTP/2", Status: 200, TLSDecrypted: true, ConnectionID: "3", StreamID: "1",
		RequestHeaders:  []decode.Header{{Name: "user-agent", Value: "probe"}, {Name: "content-type", Value: "application/json"}},
		ResponseHeaders: []decode.Header{{Name: "content-type", Value: "text/html"}},
		RequestBody:     []byte(`{"q":1}`),
		ResponseBody:    []byte("<html>hi</html>"),
		Metadata:        map[string]string{"proxy_provider": "acme", "pool": "residential"},
	}}
	n, err := st.InsertFlows(ctx, sid, aid, flows)
	if err != nil || n != 1 {
		t.Fatalf("insert flows: n=%d err=%v", n, err)
	}

	if err := st.FinishSession(ctx, sid, trafficv1.SessionStatus_SESSION_STATUS_CLOSED, n); err != nil {
		t.Fatalf("finish session: %v", err)
	}

	sessions, err := st.ListSessions(ctx, 1000, 0)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	var got *trafficv1.Session
	for _, s := range sessions {
		if s.Id == sid {
			got = s
		}
	}
	if got == nil {
		t.Fatal("created session not listed")
	}
	if got.FlowCount != 1 || got.Status != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("session flow_count=%d status=%v", got.FlowCount, got.Status)
	}
	if got.ClosedAtUnixMs == 0 {
		t.Fatal("closed_at not set")
	}

	listed, err := st.ListFlows(ctx, sid)
	if err != nil || len(listed) != 1 {
		t.Fatalf("list flows: n=%d err=%v", len(listed), err)
	}
	if listed[0].Authority != "example.com" || listed[0].Status != 200 {
		t.Fatalf("flow mismatch: %+v", listed[0])
	}
	if listed[0].Metadata["proxy_provider"] != "acme" || listed[0].Metadata["pool"] != "residential" {
		t.Fatalf("list flow metadata: %+v", listed[0].Metadata)
	}

	full, err := st.GetFlow(ctx, sid, listed[0].Id)
	if err != nil {
		t.Fatalf("get flow: %v", err)
	}
	if len(full.RequestHeaders) != 2 || full.RequestHeaders[0].Name != "user-agent" {
		t.Fatalf("request headers: %+v", full.RequestHeaders)
	}
	if len(full.ResponseHeaders) != 1 || full.ResponseHeaders[0].Value != "text/html" {
		t.Fatalf("response headers: %+v", full.ResponseHeaders)
	}
	if len(full.Metadata) != 2 || full.Metadata["proxy_provider"] != "acme" {
		t.Fatalf("get flow metadata: %+v", full.Metadata)
	}

	if _, err := st.GetFlow(ctx, sid, uuid.NewString()); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Bodies: GetFlow inlines them; GetBodyBytes streams the raw content.
	if full.ResponseBody.GetSize() != 15 || string(full.ResponseBody.GetInline()) != "<html>hi</html>" {
		t.Fatalf("response body: %+v", full.ResponseBody)
	}
	if full.RequestBody.GetContentType() != "application/json" || string(full.RequestBody.GetInline()) != `{"q":1}` {
		t.Fatalf("request body: %+v", full.RequestBody)
	}
	rb, ct, err := st.GetBodyBytes(ctx, sid, listed[0].Id, true)
	if err != nil || string(rb) != "<html>hi</html>" || ct != "text/html" {
		t.Fatalf("GetBodyBytes resp: b=%q ct=%q err=%v", rb, ct, err)
	}
}

// TestLargeBodySpill covers the >InlineBlobMax path: body stored as a file,
// GetFlow returns an object_ref (not inline), and GetBody returns the full bytes.
func TestLargeBodySpill(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	sid := uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{ID: sid, Source: "import", Status: trafficv1.SessionStatus_SESSION_STATUS_DECODING}); err != nil {
		t.Fatal(err)
	}
	aid := uuid.NewString()
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "tshark"}); err != nil {
		t.Fatal(err)
	}

	big := make([]byte, InlineBlobMax+1024)
	for i := range big {
		big[i] = byte(i)
	}
	flows := []*decode.Flow{{Method: "POST", Authority: "x", Path: "/big", Protocol: "HTTP/2",
		ResponseHeaders: []decode.Header{{Name: "content-type", Value: "application/octet-stream"}},
		ResponseBody:    big}}
	if _, err := st.InsertFlows(ctx, sid, aid, flows); err != nil {
		t.Fatal(err)
	}
	listed, _ := st.ListFlows(ctx, sid)

	full, err := st.GetFlow(ctx, sid, listed[0].Id)
	if err != nil {
		t.Fatal(err)
	}
	if full.ResponseBody.GetSize() != uint64(len(big)) {
		t.Fatalf("size = %d", full.ResponseBody.GetSize())
	}
	if full.ResponseBody.GetObjectRef() == "" {
		t.Fatalf("large body should be an object_ref, got %+v", full.ResponseBody)
	}
	if len(full.ResponseBody.GetInline()) != 0 {
		t.Fatal("large body must not be inlined in GetFlow")
	}
	got, _, err := st.GetBodyBytes(ctx, sid, listed[0].Id, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(big) || got[1024] != big[1024] {
		t.Fatalf("GetBodyBytes returned %d bytes", len(got))
	}
}

// TestGetFlowParsesCookies checks GetFlow derives request cookies (name=value) and
// response cookies with full Set-Cookie attributes from the stored headers.
func TestGetFlowParsesCookies(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid, aid := uuid.NewString(), uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{ID: sid, Source: "import", Status: trafficv1.SessionStatus_SESSION_STATUS_DECODING}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "tshark"}); err != nil {
		t.Fatal(err)
	}
	f := &decode.Flow{
		ID:     uuid.NewString(),
		Method: "GET", Authority: "example.com", Path: "/", Protocol: "HTTP/2", Status: 200,
		RequestHeaders: []decode.Header{{Name: "cookie", Value: "sid=abc; theme=dark"}},
		ResponseHeaders: []decode.Header{
			{Name: "set-cookie", Value: "sid=xyz; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"},
		},
	}
	if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{f}); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetFlow(ctx, sid, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.GetRequestCookies()) != 2 || got.GetRequestCookies()[0].GetName() != "sid" || got.GetRequestCookies()[0].GetValue() != "abc" {
		t.Errorf("request cookies = %+v", got.GetRequestCookies())
	}
	rc := got.GetResponseCookies()
	if len(rc) != 1 {
		t.Fatalf("response cookies = %+v, want 1", rc)
	}
	c := rc[0]
	if c.GetName() != "sid" || c.GetValue() != "xyz" || c.GetDomain() != "example.com" || c.GetPath() != "/" ||
		!c.GetSecure() || !c.GetHttpOnly() || c.GetSameSite() != "Lax" || c.GetMaxAge() != 3600 {
		t.Errorf("response cookie = %+v", c)
	}
}

// TestRedirectChainLinking checks a 3xx flow's resolved Location is stored and the flow it
// redirects to is linked back via redirected_from_id.
func TestRedirectChainLinking(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid, aid := uuid.NewString(), uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{ID: sid, Source: "import", Status: trafficv1.SessionStatus_SESSION_STATUS_DECODING}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "tshark"}); err != nil {
		t.Fatal(err)
	}
	src := &decode.Flow{
		ID: uuid.NewString(), TSUnixMicros: 1, Scheme: "https", Authority: "example.com", Path: "/old",
		Method: "GET", Protocol: "HTTP/2", Status: 302,
		ResponseHeaders: []decode.Header{{Name: "location", Value: "/new"}}, // relative → resolved
	}
	dst := &decode.Flow{
		ID: uuid.NewString(), TSUnixMicros: 2, Scheme: "https", Authority: "example.com", Path: "/new",
		Method: "GET", Protocol: "HTTP/2", Status: 200,
	}
	if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{src, dst}); err != nil {
		t.Fatal(err)
	}

	flows, err := st.ListFlows(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*trafficv1.Flow{}
	for _, f := range flows {
		byID[f.GetId()] = f
	}
	if got := byID[src.ID].GetRedirectLocation(); got != "https://example.com/new" {
		t.Errorf("redirect_location = %q", got)
	}
	if got := byID[dst.ID].GetRedirectedFromId(); got != src.ID {
		t.Errorf("redirected_from_id = %q, want %q", got, src.ID)
	}
	// GetFlow links the single flow too.
	one, err := st.GetFlow(ctx, sid, dst.ID)
	if err != nil {
		t.Fatal(err)
	}
	if one.GetRedirectedFromId() != src.ID {
		t.Errorf("GetFlow redirected_from_id = %q, want %q", one.GetRedirectedFromId(), src.ID)
	}
}

// TestSessionGroup checks setting and reading a session's group label.
func TestSessionGroup(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid := uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{ID: sid, Source: "import", Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSessionGroup(ctx, sid, "login-flow"); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetGroup() != "login-flow" {
		t.Errorf("group = %q, want login-flow", got.GetGroup())
	}
	// ListSessions carries it too; clearing sets it back to "".
	if err := st.SetSessionGroup(ctx, sid, ""); err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListSessions(ctx, 100, 0)
	for _, s := range list {
		if s.GetId() == sid && s.GetGroup() != "" {
			t.Errorf("group not cleared: %q", s.GetGroup())
		}
	}
}

// TestDeleteSession checks a closed session's catalog row and bundle dir are removed, and
// that an open (capturing) session is refused.
func TestDeleteSession(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid, aid := uuid.NewString(), uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{ID: sid, Source: "import", Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "tshark"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{{ID: uuid.NewString(), Method: "GET", Authority: "x", Protocol: "HTTP/2", Status: 200}}); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(st.dataRoot, "sessions", sid)
	if _, err := os.Stat(bundle); err != nil {
		t.Fatalf("bundle should exist: %v", err)
	}

	if err := st.DeleteSession(ctx, sid); err == nil {
		t.Fatal("deleting an open session should be refused")
	}
	if err := st.FinishSession(ctx, sid, trafficv1.SessionStatus_SESSION_STATUS_CLOSED, 1); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSession(ctx, sid); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := st.GetSession(ctx, sid); err != ErrNotFound {
		t.Errorf("session should be gone: %v", err)
	}
	if _, err := os.Stat(bundle); !os.IsNotExist(err) {
		t.Errorf("bundle dir should be removed: %v", err)
	}
	if err := st.DeleteSession(ctx, uuid.NewString()); err != ErrNotFound {
		t.Errorf("delete missing = %v, want ErrNotFound", err)
	}
}

// TestSetSessionLabel renames a session and errors on a missing one.
func TestSetSessionLabel(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid := uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{ID: sid, Label: "old", Source: "import", Status: trafficv1.SessionStatus_SESSION_STATUS_CLOSED}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSessionLabel(ctx, sid, "renamed"); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetSession(ctx, sid)
	if got.GetLabel() != "renamed" {
		t.Errorf("label = %q, want renamed", got.GetLabel())
	}
	if err := st.SetSessionLabel(ctx, uuid.NewString(), "x"); err != ErrNotFound {
		t.Errorf("rename missing = %v, want ErrNotFound", err)
	}
}
