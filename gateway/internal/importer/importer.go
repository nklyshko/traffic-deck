// Package importer implements the "import a pre-captured pcap + key.log" flow:
// copy the artifacts into the session bundle, batch-decode them (the native in-process
// Go engine by default, or deprecated tshark via Options.Engine), and persist the
// session/analysis/flows to the per-session SQLite DB.
package importer

import (
	"context"
	"fmt"
	"log"
	"os"
	"path"

	"github.com/google/uuid"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

type Options struct {
	PcapPath   string
	KeylogPath string // optional
	Label      string
	TsharkPath string
	// Engine selects the batch decode engine: decode.EngineNative (default) runs the in-process
	// Go pipeline; decode.EngineTshark (deprecated for capture/import) orchestrates tshark.
	// "" means native.
	Engine string
}

type Result struct {
	SessionID string
	FlowCount int
}

// Import copies the capture into the session bundle, decodes it, and persists flows.
// The raw pcap + key.log are the canonical inputs.
func Import(ctx context.Context, st *store.Store, obj objstore.Store, opts Options) (*Result, error) {
	sessionID := uuid.NewString()
	pcapKey := path.Join("sessions", sessionID, "capture.pcap")
	keylogKey := path.Join("sessions", sessionID, "key.log")

	pcapBytes, err := copyIn(ctx, obj, pcapKey, opts.PcapPath)
	if err != nil {
		return nil, fmt.Errorf("store pcap: %w", err)
	}
	var keylogBytes int64
	hasKeylog := opts.KeylogPath != ""
	if hasKeylog {
		if keylogBytes, err = copyIn(ctx, obj, keylogKey, opts.KeylogPath); err != nil {
			return nil, fmt.Errorf("store key.log: %w", err)
		}
	}

	if err := st.CreateSession(ctx, store.NewSession{
		ID:          sessionID,
		Label:       opts.Label,
		Source:      "import",
		Status:      trafficv1.SessionStatus_SESSION_STATUS_DECODING,
		PcapBytes:   pcapBytes,
		KeylogBytes: keylogBytes,
	}); err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	// Decode from the stored canonical copies (fall back to inputs if non-local).
	pcapLocal := localOr(obj, pcapKey, opts.PcapPath)
	keylogLocal := ""
	if hasKeylog {
		keylogLocal = localOr(obj, keylogKey, opts.KeylogPath)
	}
	return Finalize(ctx, st, opts.Engine, opts.TsharkPath, sessionID, pcapLocal, keylogLocal)
}

// Finalize batch-decodes a session's already-stored pcap (+ optional key.log) with the
// named engine (decode.EngineNative or deprecated decode.EngineTshark; "" = native),
// persists the analysis + flows, and marks the session closed. Shared by the `import`
// CLI and IngestService.CloseSession.
func Finalize(ctx context.Context, st *store.Store, engine, tsharkPath, sessionID, pcapPath, keylogPath string) (*Result, error) {
	ds, err := decodeBatch(ctx, engine, tsharkPath, pcapPath, keylogPath)
	if err != nil {
		_ = st.FinishSession(ctx, sessionID, trafficv1.SessionStatus_SESSION_STATUS_ERROR, 0)
		return nil, fmt.Errorf("decode: %w", err)
	}

	analysisID := uuid.NewString()
	if err := st.CreateAnalysis(ctx, store.NewAnalysis{
		ID:            analysisID,
		SessionID:     sessionID,
		Engine:        ds.Engine,
		TLSKeyLogUsed: ds.TLSKeyLogUsed,
	}); err != nil {
		return nil, fmt.Errorf("create analysis: %w", err)
	}

	n, err := st.InsertFlows(ctx, sessionID, analysisID, ds.Flows)
	if err != nil {
		_ = st.FinishSession(ctx, sessionID, trafficv1.SessionStatus_SESSION_STATUS_ERROR, 0)
		return nil, fmt.Errorf("insert flows: %w", err)
	}

	if _, err := st.InsertMessages(ctx, sessionID, ds.Messages); err != nil {
		_ = st.FinishSession(ctx, sessionID, trafficv1.SessionStatus_SESSION_STATUS_ERROR, 0)
		return nil, fmt.Errorf("insert ws messages: %w", err)
	}
	// Evidence, not the record: an index that could not be kept costs the import nothing.
	// Only the native engine builds a complete index; tshark only records undecoded or
	// failed custom streams it inspected, so an empty tshark slice is not a zero count.
	if ds.Engine == decode.EngineNative || len(ds.Undecoded) > 0 {
		if err := st.RecordUndecoded(ctx, sessionID, ds.Undecoded); err != nil {
			log.Printf("session %s: undecoded connections not recorded: %v", sessionID, err)
		}
	}

	if err := st.FinishSession(ctx, sessionID, trafficv1.SessionStatus_SESSION_STATUS_CLOSED, n); err != nil {
		return nil, err
	}
	return &Result{SessionID: sessionID, FlowCount: n}, nil
}

// decodeBatch runs a whole-pcap decode with the selected engine. tsharkPath is used only
// by the tshark engine; native reads the file entirely in-process.
func decodeBatch(ctx context.Context, engine, tsharkPath, pcapPath, keylogPath string) (*decode.Dataset, error) {
	switch engine {
	case decode.EngineNative, "":
		return decode.DecodeNative(ctx, pcapPath, keylogPath)
	case decode.EngineTshark:
		return decode.Decode(ctx, tsharkPath, pcapPath, keylogPath)
	default:
		return nil, fmt.Errorf("unknown decode engine %q (want %q or %q)", engine, decode.EngineNative, decode.EngineTshark)
	}
}

func copyIn(ctx context.Context, obj objstore.Store, key, srcPath string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stop()
	n, err := obj.Put(key, f)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	return n, err
}

func localOr(obj objstore.Store, key, fallback string) string {
	if p, ok := obj.LocalPath(key); ok {
		return p
	}
	return fallback
}
