// Package importer implements the "import a pre-captured pcap + key.log" flow:
// copy the artifacts into the session bundle, batch-decode them (tshark by default, or
// the native in-process Go engine via Options.Engine), and persist the
// session/analysis/flows to the per-session SQLite DB.
package importer

import (
	"context"
	"fmt"
	"log"
	"os"
	"path"
	"strings"

	"github.com/google/uuid"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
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
	// Engine selects the batch decoder: decode.EngineTshark (default) orchestrates tshark;
	// decode.EngineNative runs the in-process Go pipeline. "" means tshark.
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

	pcapBytes, err := copyIn(obj, pcapKey, opts.PcapPath)
	if err != nil {
		return nil, fmt.Errorf("store pcap: %w", err)
	}
	var keylogBytes int64
	hasKeylog := opts.KeylogPath != ""
	if hasKeylog {
		if keylogBytes, err = copyIn(obj, keylogKey, opts.KeylogPath); err != nil {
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
// named engine (decode.EngineTshark or decode.EngineNative; "" = tshark), persists the
// analysis + flows, and marks the session closed. Shared by the `import` CLI and
// IngestService.CloseSession.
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
	// Only the native engine builds one; tshark's absence of an index is not zero counts.
	if ds.Engine == decode.EngineNative {
		if err := st.RecordUndecoded(ctx, sessionID, ds.Undecoded); err != nil {
			log.Printf("session %s: undecoded connections not recorded: %v", sessionID, err)
		}
	}

	if err := st.FinishSession(ctx, sessionID, trafficv1.SessionStatus_SESSION_STATUS_CLOSED, n); err != nil {
		return nil, err
	}
	return &Result{SessionID: sessionID, FlowCount: n}, nil
}

// RedecodeCustom re-runs decode over a stored capture and updates custom-protocol output:
// raw-TCP synthetic protocol flows (replaced) and WebSocket Upgrade flows whose frames
// are (or previously were) reframed by a WebSocket decoder (messages replaced in place,
// preserving the HTTP Upgrade flow row and its annotations). Any decoder_failed outcomes
// are persisted to the session's undecoded index.
//
// engine selects the decode pipeline ("native" or "tshark"). Native matters here: it is
// what the live capture path uses, so a session decoded live — an Android capture, whose
// NFLOG frames tshark's follow,tls,raw does not reassemble the same way — is reproduced
// rather than coming back empty.
func RedecodeCustom(ctx context.Context, st *store.Store, engine, tsharkPath, sessionID, pcapPath, keylogPath string) (int, error) {
	ds, err := decodeBatch(ctx, engine, tsharkPath, pcapPath, keylogPath)
	if err != nil {
		return 0, fmt.Errorf("decode: %w", err)
	}
	custom := map[string]bool{}
	var protocols []string
	for _, d := range decoders.All() {
		proto := strings.ToUpper(d.Name())
		if !custom[proto] {
			custom[proto] = true
			protocols = append(protocols, proto)
		}
	}
	msgsByFlow := map[string][]*decode.Message{}
	for _, m := range ds.Messages {
		msgsByFlow[m.FlowID] = append(msgsByFlow[m.FlowID], m)
	}
	var flows []*decode.Flow
	var msgs []*decode.Message
	var wsFlows []*decode.Flow
	for _, f := range ds.Flows {
		if custom[f.Protocol] {
			flows = append(flows, f)
			msgs = append(msgs, msgsByFlow[f.ID]...)
		} else if f.Websocket {
			wsFlows = append(wsFlows, f)
		}
	}
	if len(flows) > 0 {
		if n, err := st.DeleteCustomProtocolFlows(ctx, sessionID, protocols); err != nil {
			return 0, fmt.Errorf("replace previous custom flows: %w", err)
		} else if n > 0 {
			log.Printf("redecode: replacing %d previously decoded custom-protocol flow(s)", n)
		}
		analysisID := uuid.NewString()
		if err := st.CreateAnalysis(ctx, store.NewAnalysis{ID: analysisID, SessionID: sessionID, Engine: decode.EngineDecoders}); err != nil {
			return 0, fmt.Errorf("create analysis: %w", err)
		}
		if _, err := st.InsertFlows(ctx, sessionID, analysisID, flows); err != nil {
			return 0, fmt.Errorf("insert flows: %w", err)
		}
		if _, err := st.InsertMessages(ctx, sessionID, msgs); err != nil {
			return 0, fmt.Errorf("insert custom messages: %w", err)
		}
	}

	reframedWS := 0
	if len(wsFlows) > 0 {
		existing, err := st.ListWSFlowRefs(ctx, sessionID)
		if err != nil {
			return 0, fmt.Errorf("list existing ws flows: %w", err)
		}
		used := make([]bool, len(existing))
		for _, f := range wsFlows {
			idx := matchWSFlowRef(existing, used, f)
			if idx < 0 {
				continue
			}
			used[idx] = true
			fMsgs := msgsByFlow[f.ID]
			freshDecoded := f.Error != ""
			for _, m := range fMsgs {
				if m.DecoderName != "" {
					freshDecoded = true
					break
				}
			}
			if !freshDecoded && !existing[idx].HadDecoded {
				continue
			}
			if err := st.ReplaceFlowMessages(ctx, sessionID, existing[idx].ID, fMsgs, f.RequestBody, f.ResponseBody, f.Error); err != nil {
				return 0, fmt.Errorf("replace ws messages for %s: %w", existing[idx].ID, err)
			}
			reframedWS++
		}
	}

	var failures []*decode.UndecodedConn
	for _, u := range ds.Undecoded {
		if u.Reason == decode.UndecodedDecoderFailed {
			failures = append(failures, u)
		}
	}
	if len(failures) > 0 {
		if err := st.InsertUndecoded(ctx, sessionID, failures); err != nil {
			return 0, fmt.Errorf("record decoder failures: %w", err)
		}
	}
	return len(flows) + reframedWS, nil
}

func matchWSFlowRef(refs []store.WSFlowRef, used []bool, f *decode.Flow) int {
	for i, r := range refs {
		if !used[i] && r.SrcAddr == f.SrcAddr && r.DstAddr == f.DstAddr &&
			r.Authority == f.Authority && r.Path == f.Path && r.TSMicros == f.TSUnixMicros {
			return i
		}
	}
	for i, r := range refs {
		if !used[i] && r.SrcAddr == f.SrcAddr && r.DstAddr == f.DstAddr && r.Path == f.Path {
			return i
		}
	}
	return -1
}

// decodeBatch runs a whole-pcap decode with the selected engine. tsharkPath is used only
// by the tshark engine; native reads the file entirely in-process.
func decodeBatch(ctx context.Context, engine, tsharkPath, pcapPath, keylogPath string) (*decode.Dataset, error) {
	switch engine {
	case decode.EngineNative:
		return decode.DecodeNative(ctx, pcapPath, keylogPath)
	case decode.EngineTshark, "":
		return decode.Decode(ctx, tsharkPath, pcapPath, keylogPath)
	default:
		return nil, fmt.Errorf("unknown decode engine %q (want %q or %q)", engine, decode.EngineTshark, decode.EngineNative)
	}
}

func copyIn(obj objstore.Store, key, srcPath string) (int64, error) {
	f, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return obj.Put(key, f)
}

func localOr(obj objstore.Store, key, fallback string) string {
	if p, ok := obj.LocalPath(key); ok {
		return p
	}
	return fallback
}
