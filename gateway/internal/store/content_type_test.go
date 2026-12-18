package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
)

func TestMessageContentTypePreservedAcrossIdenticalPayloads(t *testing.T) {
	orders := []struct {
		name  string
		first string
		next  string
	}{
		{"json_then_plain", "application/json", "text/plain"},
		{"plain_then_json", "text/plain", "application/json"},
	}

	for _, tc := range orders {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestStore(t)
			ctx := context.Background()
			sid := uuid.NewString()
			if err := st.CreateSession(ctx, NewSession{
				ID: sid, Source: "import",
				Status: trafficv1.SessionStatus_SESSION_STATUS_DECODING,
			}); err != nil {
				t.Fatal(err)
			}
			aid := uuid.NewString()
			if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "live"}); err != nil {
				t.Fatal(err)
			}
			fid := uuid.NewString()
			if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{
				{ID: fid, Protocol: "TEST", HasMessages: true},
			}); err != nil {
				t.Fatal(err)
			}

			sameBytes := []byte("{}")
			m1, m2, m3 := uuid.NewString(), uuid.NewString(), uuid.NewString()
			if _, err := st.InsertMessages(ctx, sid, []*decode.Message{
				{ID: m1, FlowID: fid, TSUnixMicros: 100, FromClient: true, Opcode: "frame", ContentType: tc.first, Payload: sameBytes},
				{ID: m2, FlowID: fid, TSUnixMicros: 200, FromClient: false, Opcode: "frame", ContentType: tc.next, Payload: sameBytes},
				{ID: m3, FlowID: fid, TSUnixMicros: 300, FromClient: true, Opcode: "text", ContentType: "", Payload: sameBytes},
			}); err != nil {
				t.Fatal(err)
			}

			want := []string{tc.first, tc.next, ""}
			listed, err := st.ListMessages(ctx, sid, fid)
			if err != nil || len(listed) != len(want) {
				t.Fatalf("ListMessages n=%d err=%v", len(listed), err)
			}
			for i, w := range want {
				if got := listed[i].GetPayload().GetContentType(); got != w {
					t.Errorf("ListMessages[%d] content_type = %q, want %q", i, got, w)
				}
				single, err := st.GetMessage(ctx, sid, listed[i].GetId())
				if err != nil {
					t.Fatalf("GetMessage(%s): %v", listed[i].GetId(), err)
				}
				if got := single.GetPayload().GetContentType(); got != w {
					t.Errorf("GetMessage[%d] content_type = %q, want %q", i, got, w)
				}
			}
		})
	}
}

func TestMessageContentTypeIsolatedFromRawBytes(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid := uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{
		ID: sid, Source: "import",
		Status: trafficv1.SessionStatus_SESSION_STATUS_DECODING,
	}); err != nil {
		t.Fatal(err)
	}
	aid := uuid.NewString()
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "live"}); err != nil {
		t.Fatal(err)
	}
	fid := uuid.NewString()
	if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{
		{ID: fid, Protocol: "TEST", HasMessages: true},
	}); err != nil {
		t.Fatal(err)
	}

	shared := []byte("{}")
	rawFirstID := uuid.NewString()
	typedAfterRawID := uuid.NewString()
	rawAfterTypedID := uuid.NewString()

	if _, err := st.InsertMessages(ctx, sid, []*decode.Message{
		// Raw stores "{}" before any typed payload uses those bytes.
		{ID: rawFirstID, FlowID: fid, TSUnixMicros: 100, Opcode: "frame", ContentType: "text/plain", Payload: []byte("other"), Raw: shared},
		// Typed payload reuses the bytes previously stored as raw.
		{ID: typedAfterRawID, FlowID: fid, TSUnixMicros: 200, Opcode: "frame", ContentType: "application/json", Payload: shared},
		// Raw reuses bytes that also belong to a typed payload.
		{ID: rawAfterTypedID, FlowID: fid, TSUnixMicros: 300, Opcode: "frame", ContentType: "application/xml", Payload: []byte("<a/>"), Raw: shared},
	}); err != nil {
		t.Fatal(err)
	}

	listed, err := st.ListMessages(ctx, sid, fid)
	if err != nil || len(listed) != 3 {
		t.Fatalf("ListMessages n=%d err=%v", len(listed), err)
	}
	if got := listed[0].GetRaw().GetContentType(); got != "" {
		t.Errorf("rawFirst raw content_type = %q, want empty", got)
	}
	if got := listed[1].GetPayload().GetContentType(); got != "application/json" {
		t.Errorf("typedAfterRaw payload content_type = %q, want application/json", got)
	}
	if got := listed[2].GetRaw().GetContentType(); got != "" {
		t.Errorf("rawAfterTyped raw content_type = %q, want empty", got)
	}

	got, err := st.GetMessage(ctx, sid, typedAfterRawID)
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if ct := got.GetPayload().GetContentType(); ct != "application/json" {
		t.Errorf("GetMessage payload content_type = %q, want application/json", ct)
	}
}

func TestFlowBodyContentTypePreservedAcrossIdenticalBodies(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid := uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{
		ID: sid, Source: "import",
		Status: trafficv1.SessionStatus_SESSION_STATUS_DECODING,
	}); err != nil {
		t.Fatal(err)
	}
	aid := uuid.NewString()
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "live"}); err != nil {
		t.Fatal(err)
	}

	same := []byte("{}")
	f1, f2 := uuid.NewString(), uuid.NewString()
	if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{
		{
			ID: f1, Method: "POST", Authority: "a.test", Path: "/1", Protocol: "HTTP/1.1", Status: 200,
			RequestHeaders:  []decode.Header{{Name: "Content-Type", Value: "application/json"}},
			ResponseHeaders: []decode.Header{{Name: "Content-Type", Value: "application/json"}},
			RequestBody:     same, ResponseBody: same,
		},
		{
			ID: f2, Method: "POST", Authority: "a.test", Path: "/2", Protocol: "HTTP/1.1", Status: 200,
			RequestHeaders:  []decode.Header{{Name: "Content-Type", Value: "text/plain"}},
			ResponseHeaders: []decode.Header{{Name: "Content-Type", Value: "text/plain"}},
			RequestBody:     same, ResponseBody: same,
		},
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		id   string
		want string
	}{
		{f1, "application/json"},
		{f2, "text/plain"},
	} {
		got, err := st.GetFlow(ctx, sid, tc.id)
		if err != nil {
			t.Fatalf("GetFlow(%s): %v", tc.id, err)
		}
		if ct := got.GetRequestBody().GetContentType(); ct != tc.want {
			t.Errorf("flow %s request content_type = %q, want %q", tc.id, ct, tc.want)
		}
		if ct := got.GetResponseBody().GetContentType(); ct != tc.want {
			t.Errorf("flow %s response content_type = %q, want %q", tc.id, ct, tc.want)
		}
		if _, ct, err := st.GetBodyBytes(ctx, sid, tc.id, false); err != nil || ct != tc.want {
			t.Errorf("GetBodyBytes(%s, req) ct=%q err=%v, want %q", tc.id, ct, err, tc.want)
		}
		if _, ct, err := st.GetBodyBytes(ctx, sid, tc.id, true); err != nil || ct != tc.want {
			t.Errorf("GetBodyBytes(%s, resp) ct=%q err=%v, want %q", tc.id, ct, err, tc.want)
		}
	}
}

func TestMigrateV1SessionMovesMessageContentTypeOffBlobs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sid := uuid.NewString()
	sessDir := filepath.Join(dir, "sessions", sid)
	if err := os.MkdirAll(sessDir, 0o755); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(sessDir, "flows.sqlite")
	rawDB, err := sql.Open("sqlite", dbPath+dsnPragmas)
	if err != nil {
		t.Fatal(err)
	}
	v1Schema := `
		CREATE TABLE flows (
			id TEXT PRIMARY KEY, session_id TEXT NOT NULL, analysis_id TEXT NOT NULL,
			frame_number INTEGER, ts_micros INTEGER, method TEXT, scheme TEXT, authority TEXT,
			path TEXT, query TEXT, protocol TEXT, status INTEGER, src_addr TEXT, dst_addr TEXT,
			user_agent TEXT, content_type TEXT, request_bytes INTEGER, tls_decrypted INTEGER NOT NULL DEFAULT 0,
			connection_id TEXT, stream_id TEXT, req_body_ref TEXT, resp_body_ref TEXT,
			proxy_addr TEXT, proxy_type TEXT, proxy_user TEXT, proxy_pass TEXT, error TEXT,
			duration_micros INTEGER, http2_fingerprint TEXT, ja3 TEXT, ja4 TEXT,
			tls_client_hello BLOB, redirect_location TEXT, tls_hrr INTEGER NOT NULL DEFAULT 0,
			req_content_encoding TEXT NOT NULL DEFAULT '', resp_content_encoding TEXT NOT NULL DEFAULT ''
		);
		CREATE TABLE flow_headers (flow_id TEXT NOT NULL, response INTEGER NOT NULL, ord INTEGER NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL);
		CREATE TABLE blobs (sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, content_type TEXT, bytes BLOB, external_path TEXT);
		CREATE TABLE messages (
			id TEXT PRIMARY KEY, flow_id TEXT NOT NULL, frame_number INTEGER, ts_micros INTEGER,
			from_client INTEGER NOT NULL DEFAULT 0, opcode TEXT, payload_len INTEGER NOT NULL DEFAULT 0,
			payload_ref TEXT, raw_ref TEXT
		);
		INSERT INTO flows (id, session_id, analysis_id, frame_number, ts_micros, protocol, status, request_bytes, duration_micros, resp_body_ref)
		VALUES ('f1', ?, 'a1', 1, 100, 'HTTP/1.1', 200, 0, 0, 'sha-flow');
		INSERT INTO flow_headers (flow_id, response, ord, name, value) VALUES ('f1', 1, 0, 'Content-Type', 'text/html');
		INSERT INTO blobs (sha256, size, content_type, bytes) VALUES ('sha-flow', 4, 'text/html', X'3C68313E');
		INSERT INTO blobs (sha256, size, content_type, bytes) VALUES ('sha-msg', 2, 'application/xml', X'3C2F3E');
		INSERT INTO messages (id, flow_id, frame_number, ts_micros, from_client, opcode, payload_len, payload_ref)
		VALUES ('m1', 'f1', 1, 100, 1, 'stanza', 2, 'sha-msg');
		PRAGMA user_version = 1;
	`
	if _, err := rawDB.ExecContext(ctx, v1Schema, sid); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	st, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	msg, err := st.GetMessage(ctx, sid, "m1")
	if err != nil {
		t.Fatalf("GetMessage after migration: %v", err)
	}
	if ct := msg.GetPayload().GetContentType(); ct != "application/xml" {
		t.Fatalf("migrated message content_type = %q, want application/xml", ct)
	}
	flow, err := st.GetFlow(ctx, sid, "f1")
	if err != nil {
		t.Fatalf("GetFlow after migration: %v", err)
	}
	if ct := flow.GetResponseBody().GetContentType(); ct != "text/html" {
		t.Fatalf("migrated flow response content_type = %q, want text/html", ct)
	}

	db, err := st.sessionDB(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	var hasBlobCT int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('blobs') WHERE name = 'content_type'`).Scan(&hasBlobCT); err != nil {
		t.Fatal(err)
	}
	if hasBlobCT != 0 {
		t.Fatal("blobs.content_type still exists after v2 migration")
	}
}

func TestEmptyMessagePayloadContentType(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	sid := uuid.NewString()
	if err := st.CreateSession(ctx, NewSession{
		ID: sid, Source: "import",
		Status: trafficv1.SessionStatus_SESSION_STATUS_DECODING,
	}); err != nil {
		t.Fatal(err)
	}
	aid := uuid.NewString()
	if err := st.CreateAnalysis(ctx, NewAnalysis{ID: aid, SessionID: sid, Engine: "live"}); err != nil {
		t.Fatal(err)
	}
	fid := uuid.NewString()
	if _, err := st.InsertFlows(ctx, sid, aid, []*decode.Flow{
		{ID: fid, Protocol: "TEST", HasMessages: true},
	}); err != nil {
		t.Fatal(err)
	}

	typedID, untypedID := uuid.NewString(), uuid.NewString()
	if _, err := st.InsertMessages(ctx, sid, []*decode.Message{
		{ID: typedID, FlowID: fid, TSUnixMicros: 100, FromClient: true, Opcode: "frame", ContentType: "application/json", Payload: []byte{}},
		{ID: untypedID, FlowID: fid, TSUnixMicros: 200, FromClient: true, Opcode: "binary", ContentType: "", Payload: nil},
	}); err != nil {
		t.Fatal(err)
	}

	check := func(label string, typed, untyped *trafficv1.Message) {
		t.Helper()
		if typed.GetPayload() == nil {
			t.Fatalf("%s: typed empty message has nil payload", label)
		}
		if typed.GetPayload().GetContentType() != "application/json" || typed.GetPayload().GetSize() != 0 || len(typed.GetPayload().GetInline()) != 0 {
			t.Fatalf("%s: typed empty payload = %+v, want size=0 content_type=application/json", label, typed.GetPayload())
		}
		if untyped.GetPayload() != nil {
			t.Fatalf("%s: untyped empty payload = %+v, want nil", label, untyped.GetPayload())
		}
	}

	listed, err := st.ListMessages(ctx, sid, fid)
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListMessages n=%d err=%v", len(listed), err)
	}
	check("ListMessages", listed[0], listed[1])

	gotTyped, err := st.GetMessage(ctx, sid, typedID)
	if err != nil {
		t.Fatalf("GetMessage(typed): %v", err)
	}
	gotUntyped, err := st.GetMessage(ctx, sid, untypedID)
	if err != nil {
		t.Fatalf("GetMessage(untyped): %v", err)
	}
	check("GetMessage", gotTyped, gotUntyped)

	body, err := st.GetMessageBody(ctx, sid, typedID, false)
	if err != nil || len(body) != 0 {
		t.Fatalf("GetMessageBody(typed, payload) = (%q, %v), want empty slice with nil err", body, err)
	}
	if _, err := st.GetMessageBody(ctx, sid, typedID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetMessageBody(typed, raw) err = %v, want ErrNotFound", err)
	}
	for _, raw := range []bool{false, true} {
		if _, err := st.GetMessageBody(ctx, sid, untypedID, raw); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetMessageBody(untyped, raw=%v) err = %v, want ErrNotFound", raw, err)
		}
	}
	if _, err := st.GetMessageBody(ctx, sid, uuid.NewString(), false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetMessageBody(missing) err = %v, want ErrNotFound", err)
	}
}
