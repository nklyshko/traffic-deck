package server

import (
	"context"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/filter"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

const (
	tcpPendingByteLimit  = 16 << 20
	tcpPendingFrameLimit = 4096
)

// Keys a capture source sets on a pushed flow's metadata (capture/capture_mitmproxy):
// the TLS SNI the client sent, where the flow's authority came from, and — for a
// connection nothing decoded — why.
const (
	tlsSNIKey         = "tls.sni"
	hostnameSourceKey = "hostname.source"
	connOutcomeKey    = filter.ConnOutcomeKey
	connBytesUpKey    = "conn.bytes_up"
	connBytesDownKey  = "conn.bytes_down"
)

// A single stream owns the recording, so flow IDs are unique within these maps.
type pushedRecording struct {
	st           *store.Store
	live         *liveSession
	tcpStates    map[string]*tcpPushState
	wsStates     map[string]*wsPushState
	closingFlows map[string]bool // A retried end must not overwrite a final body with an empty one.
}

func newPushedRecording(st *store.Store, live *liveSession) *pushedRecording {
	return &pushedRecording{
		st: st, live: live,
		tcpStates:    make(map[string]*tcpPushState),
		wsStates:     make(map[string]*wsPushState),
		closingFlows: make(map[string]bool),
	}
}

type tcpPushState struct {
	dec          *decoders.Decoder
	sess         decoders.Session
	meta         decoders.ConnMeta
	flow         *decode.Flow
	decided      bool
	dirty        bool
	pending      []*decode.Message
	pendingBytes int
	peek         []byte
	err          error
}

// WebSocket frames arrive across batches, so each flow retains
// its decoder session and buffered server-first frames here until close.
type wsPushState struct {
	state decode.WSDecoderState
	flow  *decode.Flow
	dirty bool
}

// isPushedWebSocket reports whether a pushed flow represents an upgraded WebSocket
// connection rather than another message-bearing transport (raw TCP, UDP, etc.).
func isPushedWebSocket(pf *trafficv1.Flow) bool {
	if !pf.GetHasMessages() {
		return false
	}
	proto := strings.ToUpper(pf.GetProtocol())
	return strings.HasPrefix(proto, "HTTP/") || proto == "WS" || proto == "WSS"
}

// Raw-TCP and UDP flows carry has_messages for the message timeline, not WebSocket
// decoding; only upgraded connections need a WebSocket descriptor match on their
// delivered data frames.
func (i *pushedRecording) recordWSMeta(pf *trafficv1.Flow) {
	if !isPushedWebSocket(pf) {
		return
	}
	key := pf.GetId()
	if i.tcpStates[key] != nil {
		return
	}
	st := i.wsStates[key]
	if st == nil {
		st = &wsPushState{state: decode.WSDecoderState{Meta: pushedConnMeta(pf, decoders.WS)}, flow: protoToDecodeFlow(pf)}
		i.wsStates[key] = st
	}
	st.flow = mergePushedFlow(st.flow, pf)
	st.dirty = true
}

func hasHiddenOutcome(meta map[string]string) bool {
	return len(meta) > 0 && slices.Contains(filter.HiddenOutcomes, meta[connOutcomeKey])
}

func (i *pushedRecording) claimPushedTCP(pf *trafficv1.Flow) {
	key := pf.GetId()
	st, ok := i.tcpStates[key]
	if !ok {
		if pf.GetProtocol() != "TCP" {
			return
		}
		if hasHiddenOutcome(pf.GetMetadata()) {
			return
		}
		st = &tcpPushState{meta: pushedConnMeta(pf, decoders.TCP), flow: protoToDecodeFlow(pf)}
		i.tcpStates[key] = st
	}
	st.flow = mergePushedFlow(st.flow, pf)
	st.dirty = true
}

// An authority inferred from an IP is not a hostname. Keep the source's provenance
// and actual endpoint separate so host rules cannot accidentally match an address.
func pushedConnMeta(pf *trafficv1.Flow, transport decoders.Transport) decoders.ConnMeta {
	m := decoders.ConnMeta{Transport: decoders.TCP, ClientAddr: pf.GetSrcAddr()}
	if sni := pf.GetMetadata()[tlsSNIKey]; sni != "" {
		m.Names = append(m.Names, decoders.Name{Value: sni, Source: decoders.NameSourceSNI})
	}
	if host, port, err := net.SplitHostPort(pf.GetDstAddr()); err == nil {
		if net.ParseIP(host) != nil {
			m.ServerIP = host
		}
		n, _ := strconv.ParseUint(port, 10, 16)
		m.ServerPort = uint32(n)
	}
	if src := pf.GetMetadata()[hostnameSourceKey]; src != "" && src != decoders.NameSourceIP {
		host := pf.GetAuthority()
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "" && net.ParseIP(host) == nil && !(src == decoders.NameSourceSNI && host == pf.GetMetadata()[tlsSNIKey]) {
			m.Names = append(m.Names, decoders.Name{Value: host, Source: src})
		}
	}
	if transport == decoders.WS {
		return decode.WSConnMeta(m, pf.GetPath(), pf.GetAuthority())
	}
	return m
}

func pushedDecoded(pm *decode.Message, frames []decoders.Message, decoderName string) []*decode.Message {
	var out []*decode.Message
	for _, fr := range frames {
		m := decode.DecodedTCPMessage(pm.FlowID, decoderName, fr)
		m.FrameNumber = pm.FrameNumber
		out = append(out, m)
	}
	return out
}

func mergePushedFlow(old *decode.Flow, pf *trafficv1.Flow) *decode.Flow {
	f := protoToDecodeFlow(pf)
	// The source re-pushes final status/headers, but owns none of the decoder's raw
	// bodies. Never overwrite accumulated bytes with that later partial record.
	if len(old.RequestBody) > 0 {
		f.RequestBody, f.RequestBytes = old.RequestBody, old.RequestBytes
	}
	if len(old.ResponseBody) > 0 {
		f.ResponseBody = old.ResponseBody
	}
	if f.Error == "" && old.Error != "" {
		f.Error = old.Error
	}
	f.Metadata = maps.Clone(f.Metadata)
	return f
}

func (st *tcpPushState) release() []*decode.Message {
	if !st.decided {
		if len(st.pending) == 0 || hasHiddenOutcome(st.flow.Metadata) {
			st.decided = true
		} else {
			st.meta.FirstClientBytes = st.peek
			st.dec, st.sess, st.err = decode.OpenTCPSession(st.meta)
			st.decided = true
		}
	}
	var out []*decode.Message
	for _, pm := range st.pending {
		if st.dec == nil || st.err != nil {
			out = append(out, pm)
			continue
		}
		frames, err := st.sess.Feed(decoders.Turn{FromClient: pm.FromClient, Data: pm.Payload, TSUnixMicros: pm.TSUnixMicros}, "")
		out = append(out, pushedDecoded(pm, frames, st.dec.Name())...)
		if err != nil {
			st.err = err
			_ = st.sess.Close()
			st.sess = nil
			out = append(out, pm)
		}
	}
	st.pending = nil
	st.pendingBytes = 0
	if st.dec != nil {
		st.flow.Protocol = decoders.ProtocolLabel(st.dec.Name())
		delete(st.flow.Metadata, connOutcomeKey)
	}
	return out
}

func (st *wsPushState) emitResults(results []decode.WSFrameResult) []*decode.Message {
	var out []*decode.Message
	if st.state.EmitResults(st.flow, results, func(m *decode.Message) { out = append(out, m) }) {
		st.dirty = true
	}
	return out
}

func (i *pushedRecording) decodePushedMessage(pm *decode.Message) []*decode.Message {
	if pm.ID == "" {
		pm.ID = uuid.NewString()
	}
	tcpSt := i.tcpStates[pm.FlowID]
	if tcpSt != nil {
		tcpSt.dirty = true
		tcpSt.flow.AppendBody(pm.FromClient, pm.Payload)
		tcpSt.pending = append(tcpSt.pending, pm)
		tcpSt.pendingBytes += len(pm.Payload)
		if !tcpSt.decided && pm.FromClient {
			n := min(len(pm.Payload), decoders.MaxPeek-len(tcpSt.peek))
			tcpSt.peek = append(tcpSt.peek, pm.Payload[:n]...)
		}
		var out []*decode.Message
		withinBudget := len(tcpSt.pending) <= tcpPendingFrameLimit &&
			tcpSt.pendingBytes <= tcpPendingByteLimit
		waitForServerFirst := withinBudget && !pm.FromClient && len(tcpSt.peek) == 0 &&
			decoders.NeedsClientBytes(tcpSt.meta)
		needMoreClient := withinBudget && pm.FromClient && len(tcpSt.peek) < decode.PeekBytes()
		if tcpSt.decided || (!waitForServerFirst && !needMoreClient) {
			out = tcpSt.release()
		}
		return out
	}
	wsSt := i.wsStates[pm.FlowID]
	if wsSt == nil {
		return []*decode.Message{pm}
	}
	results := wsSt.state.Feed(decoders.Turn{FromClient: pm.FromClient, Data: pm.Payload, TSUnixMicros: pm.TSUnixMicros}, pm.Opcode, decode.WSFrameTag{Original: pm})
	return wsSt.emitResults(results)
}

func collectBatchFlowIDs(flows []*trafficv1.Flow, msgs []*trafficv1.Message, closingFlows map[string]bool, closedIDs []string) []string {
	n := len(flows) + len(msgs) + len(closedIDs)
	if n == 0 {
		return nil
	}
	if n == 1 {
		switch {
		case len(flows) == 1:
			return []string{flows[0].GetId()}
		case len(msgs) == 1:
			if closingFlows[msgs[0].GetFlowId()] {
				return nil
			}
			return []string{msgs[0].GetFlowId()}
		default:
			return []string{closedIDs[0]}
		}
	}
	seen := make(map[string]struct{}, n)
	out := make([]string, 0, n)
	add := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, pf := range flows {
		add(pf.GetId())
	}
	for _, pm := range msgs {
		if !closingFlows[pm.GetFlowId()] {
			add(pm.GetFlowId())
		}
	}
	for _, id := range closedIDs {
		add(id)
	}
	return out
}

type tcpPersistWork struct {
	st      *tcpPushState
	closing bool
}

type wsPersistWork struct {
	st      *wsPushState
	closing bool
}

func (i *pushedRecording) detachPushedDecoders() ([]tcpPersistWork, []wsPersistWork) {
	var tcpItems []tcpPersistWork
	var wsItems []wsPersistWork
	for _, st := range i.tcpStates {
		tcpItems = append(tcpItems, tcpPersistWork{st: st, closing: true})
	}
	clear(i.tcpStates)
	for _, st := range i.wsStates {
		wsItems = append(wsItems, wsPersistWork{st: st, closing: true})
	}
	clear(i.wsStates)
	return tcpItems, wsItems
}

// Decoder sessions outlive batches until the source closes their flow or the stream ends.
func (i *pushedRecording) persistPushedDecoders(ctx context.Context, touchedFlowIDs, closedFlowIDs []string, extraMsgs ...*decode.Message) error {
	var tcpItems []tcpPersistWork
	var wsItems []wsPersistWork
	var closed map[string]bool
	if len(closedFlowIDs) > 0 {
		closed = make(map[string]bool, len(closedFlowIDs))
		for _, id := range closedFlowIDs {
			closed[id] = true
		}
	}
	lookupIDs := touchedFlowIDs
	if len(lookupIDs) == 0 {
		lookupIDs = closedFlowIDs
	}
	for _, flowID := range lookupIDs {
		closing := closed[flowID]
		if st := i.tcpStates[flowID]; st != nil {
			tcpItems = append(tcpItems, tcpPersistWork{st: st, closing: closing})
			if closing {
				delete(i.tcpStates, flowID)
			}
		}
		if st := i.wsStates[flowID]; st != nil {
			wsItems = append(wsItems, wsPersistWork{st: st, closing: closing})
			if closing {
				delete(i.wsStates, flowID)
			}
		}
	}
	return i.persistPushedItems(ctx, tcpItems, wsItems, extraMsgs...)
}

func (i *pushedRecording) persistPushedItems(ctx context.Context, tcpItems []tcpPersistWork, wsItems []wsPersistWork, extraMsgs ...*decode.Message) error {
	ls := i.live
	sid, aid := ls.sessionID, ls.analysisID
	var writes []store.FlowWrite
	msgs := slices.Clone(extraMsgs)
	var failures []*decode.UndecodedConn
	collect := func(f *decode.Flow, dirty *bool, closing bool) {
		bodies := store.BodiesPending
		if closing {
			bodies = store.BodiesFinal
			i.closingFlows[f.ID] = true
		}
		if *dirty || closing {
			snapshot := copyFlow(f)
			snapshot.Metadata = maps.Clone(f.Metadata)
			writes = append(writes, store.FlowWrite{Flow: snapshot, Bodies: bodies})
			*dirty = false
		}
	}
	// Intentional trade-off: runtime decoder failures are logged immediately by the Python
	// host, while flow.Error and TCP UndecodedConn rows are attached once on connection close
	// so they compose cleanly with any final source error without duplicating across updates.
	processTCP := func(st *tcpPushState, closing bool) {
		if !st.dirty && !closing {
			return
		}
		if closing {
			msgs = append(msgs, st.release()...)
			if st.sess != nil {
				if err := st.sess.Close(); err != nil && st.err == nil {
					st.err = err
				}
				st.sess = nil
			}
			if st.err != nil {
				u := decode.DecoderFailure(st.flow, st.dec.Name(), st.err)
				u.SNI = st.meta.SNI()
				failures = append(failures, u)
			}
		}
		collect(st.flow, &st.dirty, closing)
	}
	processWS := func(st *wsPushState, closing bool) {
		if !st.dirty && !closing {
			return
		}
		if closing {
			results, err := st.state.Close()
			msgs = append(msgs, st.emitResults(results)...)
			if err != nil {
				decode.SetDecoderError(st.flow, st.state.Dec.Name(), err)
			}
		}
		collect(st.flow, &st.dirty, closing)
	}
	for _, item := range tcpItems {
		processTCP(item.st, item.closing)
	}
	for _, item := range wsItems {
		processWS(item.st, item.closing)
	}
	pctx, cancel := persistenceContext(ctx)
	defer cancel()
	if len(writes) > 0 {
		if _, err := i.st.InsertFlowWrites(pctx, sid, aid, writes); err != nil {
			return err
		}
		for _, w := range writes {
			if w.Bodies == store.BodiesPending {
				ls.onFlow(w.Flow, false)
				continue
			}
			ls.publish(flowToProto(w.Flow), false)
			ls.mu.Lock()
			delete(ls.dflows, w.Flow.ID)
			ls.mu.Unlock()
		}
	}
	if len(msgs) > 0 {
		if _, err := i.st.InsertMessages(pctx, sid, msgs); err != nil {
			return err
		}
		for _, m := range msgs {
			ls.publishMessage(wsMsgToProto(m))
		}
	}
	if len(failures) > 0 {
		if err := i.st.RecordUndecoded(pctx, sid, failures); err != nil {
			return err
		}
	}
	return nil
}
