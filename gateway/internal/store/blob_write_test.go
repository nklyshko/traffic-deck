package store

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
)

func TestSharedLargeRawBufferWritesSpilledFileOnce(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	writes := 0
	st.writeBlobFile = func(abs string, body []byte) error {
		writes++
		return writeSpilledBlobAtomic(abs, body)
	}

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
		{ID: fid, Protocol: "BIN", HasMessages: true},
	}); err != nil {
		t.Fatal(err)
	}

	sharedRaw := bytes.Repeat([]byte("R"), InlineBlobMax+1024)
	batch := make([]*decode.Message, 50)
	for i := range batch {
		batch[i] = &decode.Message{
			ID:           uuid.NewString(),
			FlowID:       fid,
			TSUnixMicros: int64(100 + i),
			FromClient:   true,
			Opcode:       "binary",
			ContentType:  "application/json",
			Payload:      []byte(`{"n":1}`),
			Raw:          sharedRaw,
		}
	}
	if _, err := st.InsertMessages(ctx, sid, batch); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Fatalf("spilled file writes for 50 messages sharing one raw buffer = %d, want 1", writes)
	}

	// A separate batch with a distinct slice holding identical bytes must not rewrite the file.
	copiedRaw := append([]byte(nil), sharedRaw...)
	extraID := uuid.NewString()
	if _, err := st.InsertMessages(ctx, sid, []*decode.Message{{
		ID:           extraID,
		FlowID:       fid,
		TSUnixMicros: 999,
		FromClient:   false,
		Opcode:       "binary",
		ContentType:  "application/json",
		Payload:      []byte(`{"n":2}`),
		Raw:          copiedRaw,
	}}); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Fatalf("spilled file writes after duplicate raw batch = %d, want 1", writes)
	}

	for _, id := range []string{batch[0].ID, batch[len(batch)-1].ID, extraID} {
		got, err := st.GetMessageBody(ctx, sid, id, true)
		if err != nil {
			t.Fatalf("GetMessageBody(%s, raw=true): %v", id, err)
		}
		if !bytes.Equal(got, sharedRaw) {
			t.Fatalf("GetMessageBody(%s, raw=true) len=%d, want %d", id, len(got), len(sharedRaw))
		}
	}
}
