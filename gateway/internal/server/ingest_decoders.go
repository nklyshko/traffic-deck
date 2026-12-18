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

// pushFlowKey scopes pushed decoder state to a single capture session so two open
// sessions that reuse a flow ID never share bodies or decoder lifetimes.
type pushFlowKey struct {
	sid    string
	flowID string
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

// WebSocket frames arrive across separate PushFlows RPCs, so each flow retains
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
func (i *Ingest) recordWSMeta(pf *trafficv1.Flow, sessionID string) {
	if !isPushedWebSocket(pf) {
		return
	}
	key := pushFlowKey{sid: sessionID, flowID: pf.GetId()}
	i.tcpDecMu.Lock()
	_, rawTCP := i.tcpStates[key]
	i.tcpDecMu.Unlock()
	if rawTCP {
		return
	}
	i.wsDecMu.Lock()
	defer i.wsDecMu.Unlock()
	if i.wsStates == nil {
		i.wsStates = map[pushFlowKey]*wsPushState{}
	}
	if _, ok := i.wsStates[key]; !ok {
		i.wsStates[key] = &wsPushState{state: decode.WSDecoderState{Meta: pushedConnMeta(pf, decoders.WS)}, flow: protoToDecodeFlow(pf)}
	}
	st := i.wsStates[key]
	st.flow = mergePushedFlow(st.flow, pf)
	st.dirty = true
}

func hasHiddenOutcome(meta map[string]string) bool {
	return len(meta) > 0 && slices.Contains(filter.HiddenOutcomes, meta[connOutcomeKey])
}

// The source re-pushes final status as TCP. Preserve a binding decoder decision
// without re-matching, but leave undecided connections' protocol and outcome alone.
func (i *Ingest) claimPushedTCP(pf *trafficv1.Flow, sessionID string) {
	if pf.GetProtocol() != "TCP" {
		return
	}
	key := pushFlowKey{sid: sessionID, flowID: pf.GetId()}
	i.tcpDecMu.Lock()
	defer i.tcpDecMu.Unlock()
	if i.tcpStates == nil {
		i.tcpStates = map[pushFlowKey]*tcpPushState{}
	}
	st, ok := i.tcpStates[key]
	if !ok {
		if hasHiddenOutcome(pf.GetMetadata()) {
			return
		}
		st = &tcpPushState{meta: pushedConnMeta(pf, decoders.TCP), flow: protoToDecodeFlow(pf)}
		i.tcpStates[key] = st
	}
	if st.dec != nil {
		pf.Protocol = decoders.ProtocolLabel(st.dec.Name())
		delete(pf.Metadata, connOutcomeKey)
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

func (i *Ingest) decodePushedMessage(sessionID string, pm *decode.Message) []*decode.Message {
	if pm.ID == "" {
		pm.ID = uuid.NewString()
	}
	key := pushFlowKey{sid: sessionID, flowID: pm.FlowID}
	// Map locks protect map access only; per-session pushBatchMu (under the session gate)
	// serializes state mutations and remote decoder calls for a given session.
	i.tcpDecMu.Lock()
	tcpSt := i.tcpStates[key]
	i.tcpDecMu.Unlock()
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
	i.wsDecMu.Lock()
	wsSt := i.wsStates[key]
	i.wsDecMu.Unlock()
	if wsSt == nil {
		return []*decode.Message{pm}
	}
	results := wsSt.state.Feed(decoders.Turn{FromClient: pm.FromClient, Data: pm.Payload, TSUnixMicros: pm.TSUnixMicros}, pm.Opcode, decode.WSFrameTag{Original: pm})
	return wsSt.emitResults(results)
}

func (i *Ingest) dropPushState(sid string) {
	gate := i.acquirePushGate(sid, true)
	if gate != nil {
		gate.mu.Lock()
	}
	i.pushMu.Lock()
	if i.closedPush == nil {
		i.closedPush = map[string]bool{}
	}
	i.closedPush[sid] = true
	delete(i.pushAnalyses, sid)
	i.pushMu.Unlock()
	tcpItems, wsItems := i.detachPushedDecoders(sid)
	if gate != nil {
		gate.mu.Unlock()
		i.releasePushGate(sid, gate)
	}
	for _, item := range tcpItems {
		if item.st.sess != nil {
			_ = item.st.sess.Close()
			item.st.sess = nil
		}
	}
	for _, item := range wsItems {
		_, _ = item.st.state.Close()
	}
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
	key     pushFlowKey
	st      *tcpPushState
	closing bool
}

type wsPersistWork struct {
	key     pushFlowKey
	st      *wsPushState
	closing bool
}

func (i *Ingest) detachPushedDecoders(sid string) ([]tcpPersistWork, []wsPersistWork) {
	var tcpItems []tcpPersistWork
	var wsItems []wsPersistWork
	i.tcpDecMu.Lock()
	for key, st := range i.tcpStates {
		if key.sid == sid {
			tcpItems = append(tcpItems, tcpPersistWork{key: key, st: st, closing: true})
			delete(i.tcpStates, key)
		}
	}
	i.tcpDecMu.Unlock()
	i.wsDecMu.Lock()
	for key, st := range i.wsStates {
		if key.sid == sid {
			wsItems = append(wsItems, wsPersistWork{key: key, st: st, closing: true})
			delete(i.wsStates, key)
		}
	}
	i.wsDecMu.Unlock()
	return tcpItems, wsItems
}

// A push RPC is often only one frame long. Decoder sessions outlive individual push
// batches, close immediately when the capture source reports their flow id in
// closedFlowIDs, and are detached on session finalization via detachPushedDecoders.
func (i *Ingest) persistPushedDecoders(ctx context.Context, sid, aid string, ls *liveSession, touchedFlowIDs, closedFlowIDs []string, extraMsgs ...*decode.Message) error {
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
	if len(lookupIDs) > 0 {
		i.tcpDecMu.Lock()
		for _, flowID := range lookupIDs {
			key := pushFlowKey{sid: sid, flowID: flowID}
			if st := i.tcpStates[key]; st != nil {
				closing := closed[flowID]
				tcpItems = append(tcpItems, tcpPersistWork{key: key, st: st, closing: closing})
				if closing {
					delete(i.tcpStates, key)
				}
			}
		}
		i.tcpDecMu.Unlock()
		i.wsDecMu.Lock()
		for _, flowID := range lookupIDs {
			key := pushFlowKey{sid: sid, flowID: flowID}
			if st := i.wsStates[key]; st != nil {
				closing := closed[flowID]
				wsItems = append(wsItems, wsPersistWork{key: key, st: st, closing: closing})
				if closing {
					delete(i.wsStates, key)
				}
			}
		}
		i.wsDecMu.Unlock()
	}
	return i.persistPushedItems(ctx, sid, aid, ls, tcpItems, wsItems, extraMsgs...)
}

func (i *Ingest) persistPushedItems(ctx context.Context, sid, aid string, ls *liveSession, tcpItems []tcpPersistWork, wsItems []wsPersistWork, extraMsgs ...*decode.Message) error {
	var writes []store.FlowWrite
	msgs := slices.Clone(extraMsgs)
	var failures []*decode.UndecodedConn
	collect := func(key pushFlowKey, f *decode.Flow, dirty *bool, closing bool) {
		bodies := store.BodiesPending
		if closing {
			bodies = store.BodiesFinal
			if ls != nil {
				if ls.closingFlows == nil {
					ls.closingFlows = make(map[string]bool)
				}
				ls.closingFlows[key.flowID] = true
			}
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
	processTCP := func(key pushFlowKey, st *tcpPushState, closing bool) {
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
		collect(key, st.flow, &st.dirty, closing)
	}
	processWS := func(key pushFlowKey, st *wsPushState, closing bool) {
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
		collect(key, st.flow, &st.dirty, closing)
	}
	for _, item := range tcpItems {
		processTCP(item.key, item.st, item.closing)
	}
	for _, item := range wsItems {
		processWS(item.key, item.st, item.closing)
	}
	pctx, cancel := pushPersistContext(ctx)
	defer cancel()
	if len(writes) > 0 {
		if _, err := i.st.InsertFlowWrites(pctx, sid, aid, writes); err != nil {
			return err
		}
		for _, w := range writes {
			if ls == nil {
				continue
			}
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
			if ls != nil {
				ls.publishMessage(wsMsgToProto(m))
			}
		}
	}
	if len(failures) > 0 {
		if err := i.st.RecordUndecoded(pctx, sid, failures); err != nil {
			return err
		}
	}
	return nil
}
