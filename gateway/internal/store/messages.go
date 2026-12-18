package store

// WebSocket messages: message-shaped records belonging to an Upgrade
// flow. Payloads are content-addressed blobs, reusing the body blob policy.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
)

func (s *Store) insertMessagesTx(stmts *txStmts, sessionID, overrideFlowID string, msgs []*decode.Message) error {
	for _, m := range msgs {
		flowID := m.FlowID
		if overrideFlowID != "" {
			flowID = overrideFlowID
		}
		ref, err := s.storeBlob(stmts, sessionID, m.Payload, "")
		if err != nil {
			return err
		}
		rawRef, err := s.storeBlob(stmts, sessionID, m.Raw, "")
		if err != nil {
			return err
		}
		if err := stmts.exec(`
			INSERT INTO messages (id, flow_id, frame_number, ts_micros,
			    from_client, opcode, payload_len, payload_ref, raw_ref)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			m.ID, flowID, int64(m.FrameNumber), m.TSUnixMicros,
			boolToInt(m.FromClient), m.Opcode, int64(len(m.Payload)),
			nullIfEmpty(ref), nullIfEmpty(rawRef)); err != nil {
			return err
		}
		for k, v := range m.Metadata {
			if err := stmts.exec(
				`INSERT OR REPLACE INTO message_metadata (message_id, key, value)
				 VALUES (?,?,?)`, m.ID, k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// InsertMessages writes a session's decoded frames into the bundle.
func (s *Store) InsertMessages(ctx context.Context, sessionID string, msgs []*decode.Message) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return 0, err
	}
	err = inTx(ctx, db, func(tx *sql.Tx) error {
		// Same reason as InsertFlows: a chatty WebSocket session is a lot of frames from
		// three distinct queries, so prepare each once and reuse it.
		stmts := newTxStmts(ctx, tx)
		defer stmts.close()
		return s.insertMessagesTx(stmts, sessionID, "", msgs)
	})
	if err != nil {
		return 0, err
	}
	return len(msgs), nil
}

// WSFlowRef identifies a stored HTTP WebSocket Upgrade flow for in-place redecoding.
type WSFlowRef struct {
	ID         string
	SrcAddr    string
	DstAddr    string
	Authority  string
	Path       string
	TSMicros   int64
	HadDecoded bool
}

// ListWSFlowRefs returns stored HTTP Upgrade flows (with WebSocket messages or 101 status)
// so RedecodeCustom can re-frame their messages in place without duplicating HTTP flows.
func (s *Store) ListWSFlowRefs(ctx context.Context, sessionID string) ([]WSFlowRef, error) {
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `
		SELECT f.id, COALESCE(f.src_addr,''), COALESCE(f.dst_addr,''),
		       COALESCE(f.authority,''), COALESCE(f.path,''), COALESCE(f.ts_micros,0),
		       EXISTS (SELECT 1 FROM messages m WHERE m.flow_id = f.id AND m.raw_ref IS NOT NULL)
		FROM flows f
		WHERE f.protocol IN ('HTTP/1.1', 'HTTP/2')
		  AND (f.status = 101 OR EXISTS (SELECT 1 FROM messages m WHERE m.flow_id = f.id))
		ORDER BY f.ts_micros, f.frame_number, f.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WSFlowRef
	for rows.Next() {
		var r WSFlowRef
		var had int
		if err := rows.Scan(&r.ID, &r.SrcAddr, &r.DstAddr, &r.Authority, &r.Path, &r.TSMicros, &had); err != nil {
			return nil, err
		}
		r.HadDecoded = had != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceFlowMessages atomically replaces a stored WebSocket flow's messages, raw bodies,
// and error string while keeping the parent Upgrade flow row and its annotations intact.
func (s *Store) ReplaceFlowMessages(ctx context.Context, sessionID, flowID string, msgs []*decode.Message, reqBody, respBody []byte, flowErr string) error {
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return err
	}
	return inTx(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM message_metadata WHERE message_id IN
			   (SELECT id FROM messages WHERE flow_id=?)`, flowID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE flow_id=?`, flowID); err != nil {
			return err
		}
		stmts := newTxStmts(ctx, tx)
		defer stmts.close()
		if err := s.insertMessagesTx(stmts, sessionID, flowID, msgs); err != nil {
			return err
		}
		reqRef, err := s.storeBlob(stmts, sessionID, reqBody, "")
		if err != nil {
			return err
		}
		respRef, err := s.storeBlob(stmts, sessionID, respBody, "")
		if err != nil {
			return err
		}
		return stmts.exec(`
			UPDATE flows
			SET req_body_ref=?, resp_body_ref=?, request_bytes=?, error=?
			WHERE id=?`,
			nullIfEmpty(reqRef), nullIfEmpty(respRef), int64(len(reqBody)), flowErr, flowID)
	})
}

// ListMessages returns the WebSocket frames of an Upgrade flow in timeline order,
// with small payloads inline and large payloads as object_refs (fetch via GetMessageBody).
func (s *Store) ListMessages(ctx context.Context, sessionID, flowID string) ([]*trafficv1.Message, error) {
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id, flow_id, frame_number, ts_micros, from_client, opcode, payload_ref, raw_ref
		FROM messages WHERE flow_id=? ORDER BY ts_micros, frame_number`, flowID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*trafficv1.Message
	for rows.Next() {
		var (
			id, flow           string
			frameNumber, ts    int64
			fromClient         int64
			opcode             sql.NullString
			payloadRef, rawRef sql.NullString
		)
		if err := rows.Scan(&id, &flow, &frameNumber, &ts, &fromClient, &opcode, &payloadRef, &rawRef); err != nil {
			return nil, err
		}
		m := &trafficv1.Message{
			Id:           id,
			SessionId:    sessionID,
			FlowId:       flow,
			FrameNumber:  uint64(frameNumber),
			TsUnixMicros: ts,
			FromClient:   fromClient != 0,
			Opcode:       opcode.String,
			Payload:      s.loadBody(ctx, db, payloadRef.String, ""),
		}
		if rawRef.Valid && rawRef.String != "" {
			m.Raw = s.loadBody(ctx, db, rawRef.String, "")
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	byID := make(map[string]*trafficv1.Message, len(out))
	for _, m := range out {
		byID[m.Id] = m
	}
	if err := s.attachAnnotations(ctx, db, msgRecords(byID)); err != nil {
		return nil, err
	}
	if err := attachMessageMetadata(ctx, db, byID); err != nil {
		return nil, err
	}
	return out, nil
}

// attachMessageMetadata fills each message's Metadata map from the message_metadata
// side table — the decoder's own header fields. One whole-table read rather than a join
// per row, the pattern attachMetadata already uses for flows.
func attachMessageMetadata(ctx context.Context, db *sql.DB, msgs map[string]*trafficv1.Message) error {
	if len(msgs) == 0 {
		return nil
	}
	rows, err := db.QueryContext(ctx, `SELECT message_id, key, value FROM message_metadata`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var mid, k, v string
		if err := rows.Scan(&mid, &k, &v); err != nil {
			return err
		}
		m := msgs[mid]
		if m == nil {
			continue
		}
		if m.Metadata == nil {
			m.Metadata = map[string]string{}
		}
		m.Metadata[k] = v
	}
	return rows.Err()
}

// GetMessage returns a single WebSocket/parsed message with its annotations attached — the
// message-side counterpart of GetFlow, used to refresh a row after an annotation change.
func (s *Store) GetMessage(ctx context.Context, sessionID, messageID string) (*trafficv1.Message, error) {
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	var (
		id, flow           string
		frameNumber, ts    int64
		fromClient         int64
		opcode             sql.NullString
		payloadRef, rawRef sql.NullString
	)
	err = db.QueryRowContext(ctx, `
		SELECT id, flow_id, frame_number, ts_micros, from_client, opcode, payload_ref, raw_ref
		FROM messages WHERE id=?`, messageID).
		Scan(&id, &flow, &frameNumber, &ts, &fromClient, &opcode, &payloadRef, &rawRef)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m := &trafficv1.Message{
		Id:           id,
		SessionId:    sessionID,
		FlowId:       flow,
		FrameNumber:  uint64(frameNumber),
		TsUnixMicros: ts,
		FromClient:   fromClient != 0,
		Opcode:       opcode.String,
		Payload:      s.loadBody(ctx, db, payloadRef.String, ""),
	}
	if rawRef.Valid && rawRef.String != "" {
		m.Raw = s.loadBody(ctx, db, rawRef.String, "")
	}
	if err := s.attachAnnotations(ctx, db, msgRecords(map[string]*trafficv1.Message{m.Id: m})); err != nil {
		return nil, err
	}
	if err := attachMessageMetadata(ctx, db, map[string]*trafficv1.Message{m.Id: m}); err != nil {
		return nil, err
	}
	return m, nil
}

// GetMessageBody returns the full payload bytes of one WebSocket message. When raw is
// true it returns the original undecoded bytes instead (available when a custom decoder
// produced the message).
func (s *Store) GetMessageBody(ctx context.Context, sessionID, messageID string, raw bool) ([]byte, error) {
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	col := "payload_ref"
	if raw {
		col = "raw_ref"
	}
	var ref sql.NullString
	switch err := db.QueryRowContext(ctx,
		`SELECT `+col+` FROM messages WHERE id=?`, messageID).Scan(&ref); {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNotFound
	case err != nil:
		return nil, err
	}
	if !ref.Valid || ref.String == "" {
		return nil, ErrNotFound
	}
	var b []byte
	var ct string
	var ext sql.NullString
	if err := db.QueryRowContext(ctx,
		`SELECT bytes, content_type, external_path FROM blobs WHERE sha256=?`, ref.String).
		Scan(&b, &ct, &ext); err != nil {
		return nil, err
	}
	if ext.Valid && ext.String != "" {
		return os.ReadFile(filepath.Join(s.dataRoot, ext.String))
	}
	return b, nil
}

// attachMessageCounts sets Websocket + MessageCount on the given flows from one grouped
// scan over messages (cheap; the bundle is one session).
func (s *Store) attachMessageCounts(ctx context.Context, db *sql.DB, flows map[string]*trafficv1.Flow) error {
	if len(flows) == 0 {
		return nil
	}
	rows, err := db.QueryContext(ctx,
		`SELECT flow_id, COUNT(*) FROM messages GROUP BY flow_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var fid string
		var n int64
		if err := rows.Scan(&fid, &n); err != nil {
			return err
		}
		if f := flows[fid]; f != nil {
			f.Websocket = true
			f.MessageCount = uint32(n)
		}
	}
	return rows.Err()
}

// DeleteCustomProtocolFlows removes a session's synthetic custom-protocol flows — those
// whose protocol is a registered decoder's name — along with the rows deleteFlowRows
// removes with them. HTTP flows are untouched.
//
// This is what makes `redecode` re-decoding rather than decoding again: the command used
// to append a second copy of every custom flow each time it ran, so a decoder fixed twice
// left three MAX connections in a session that had one.
func (s *Store) DeleteCustomProtocolFlows(ctx context.Context, sessionID string, protocols []string) (int, error) {
	if len(protocols) == 0 {
		return 0, nil
	}
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return 0, err
	}
	placeholders := "?" + strings.Repeat(",?", len(protocols)-1)
	args := make([]any, len(protocols))
	for i, p := range protocols {
		args[i] = p
	}

	var ids []string
	rows, err := db.QueryContext(ctx,
		`SELECT id FROM flows WHERE UPPER(protocol) IN (`+placeholders+`)`, args...)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	err = inTx(ctx, db, func(tx *sql.Tx) error {
		return deleteFlowRows(ctx, tx, ids)
	})
	if err != nil {
		return 0, err
	}
	return len(ids), nil
}

// deleteFlowRows removes a set of flows and everything that hangs off them. Extracted so
// every caller that deletes flows deletes the same rows — a new table referencing flow_id
// has one place to be added, not several.
//
// Blobs are deliberately left: they are content-addressed, so an orphan costs space and
// nothing else, and a body may be shared with a flow that is staying.
func deleteFlowRows(ctx context.Context, tx *sql.Tx, ids []string) error {
	for _, fid := range ids {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM message_metadata WHERE message_id IN
			   (SELECT id FROM messages WHERE flow_id=?)`, fid); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM messages WHERE flow_id=?`,
			`DELETE FROM flow_headers WHERE flow_id=?`,
			`DELETE FROM flow_metadata WHERE flow_id=?`,
			`DELETE FROM flow_client_hellos WHERE flow_id=?`,
			`DELETE FROM flows WHERE id=?`,
		} {
			if _, err := tx.ExecContext(ctx, q, fid); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeleteFlowsByConnection removes the flows whose connection is one of `conns`, and
// reports how many went. Used to narrow a per-process capture's flow list the same way
// its packets were narrowed: the caller passes the connections it proved belonged to
// another process.
//
// A connection is matched in either direction and against the proxy when there is one —
// a tunnelled flow records the *target* in dst_addr, so matching that against a packet's
// endpoints would never fire and the flow would silently survive.
func (s *Store) DeleteFlowsByConnection(ctx context.Context, sessionID string, conns [][2]string) (int, error) {
	if len(conns) == 0 {
		return 0, nil
	}
	db, err := s.sessionDB(ctx, sessionID)
	if err != nil {
		return 0, err
	}

	// The endpoint a flow was really talking to: the proxy when it went through one,
	// otherwise the destination it names.
	const peer = `COALESCE(NULLIF(proxy_addr,''), dst_addr)`
	clause := `(src_addr=? AND ` + peer + `=?) OR (src_addr=? AND ` + peer + `=?)`
	where := "(" + clause + ")" + strings.Repeat(" OR ("+clause+")", len(conns)-1)
	args := make([]any, 0, len(conns)*4)
	for _, c := range conns {
		args = append(args, c[0], c[1], c[1], c[0])
	}

	var ids []string
	rows, err := db.QueryContext(ctx, `SELECT id FROM flows WHERE `+where, args...)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if err := inTx(ctx, db, func(tx *sql.Tx) error {
		return deleteFlowRows(ctx, tx, ids)
	}); err != nil {
		return 0, err
	}
	return len(ids), nil
}
