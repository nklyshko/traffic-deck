// Package server wires the gRPC services onto the gateway's dependencies:
// the read-side ViewerService and the IngestService (capture upload).
package server

import (
	"context"
	"errors"
	"log"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/filter"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/sourcemgr"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
	"github.com/nklyshko/traffic-deck/gateway/internal/updates"
)

// Viewer implements trafficv1.ViewerServiceServer backed by the store + live hub.
type Viewer struct {
	trafficv1.UnimplementedViewerServiceServer
	st  *store.Store
	hub *liveHub
	obj objstore.Store // where a session's capture is read back from; nil in tests
}

func NewViewer(st *store.Store, hub *liveHub) *Viewer { return &Viewer{st: st, hub: hub} }

// storeStatus maps a store error to a gRPC status. ErrSchemaOutdated and ErrSchemaNewer
// become FailedPrecondition carrying their message, so any client can tell a bundle it
// must re-import, or a newer gateway's bundle, apart from a transient server fault; everything
// else is Internal. Callers handle ErrNotFound first when they want a specific message.
func storeStatus(err error, action string) error {
	if errors.Is(err, store.ErrSchemaOutdated) || errors.Is(err, store.ErrSchemaNewer) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return status.Errorf(codes.Internal, "%s: %v", action, err)
}

func (v *Viewer) ListSessions(ctx context.Context, req *trafficv1.ListSessionsRequest) (*trafficv1.SessionList, error) {
	sessions, err := v.st.ListSessions(ctx, int(req.GetLimit()), int(req.GetOffset()))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list sessions: %v", err)
	}
	// The catalog's flow_count is only written on close, so a still-open session would
	// report a stale 0. Surface the live hub's running count for open sessions instead,
	// so the count grows as flows arrive (notably the pushed mitmproxy path).
	for _, s := range sessions {
		if s.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
			continue
		}
		if n, ok := v.hub.liveFlowCount(s.GetId()); ok {
			s.FlowCount = uint32(n)
		}
	}
	return &trafficv1.SessionList{Sessions: sessions}, nil
}

func (v *Viewer) GetFlow(ctx context.Context, req *trafficv1.GetFlowRequest) (*trafficv1.Flow, error) {
	pending := v.pendingPush(req.GetSessionId(), req.GetFlowId())
	f, err := v.st.GetFlow(ctx, req.GetSessionId(), req.GetFlowId())
	if errors.Is(err, store.ErrNotFound) {
		// A live native-decode flow isn't persisted to the store until the session closes,
		// so serve it from the hub with the bundle's annotations attached — otherwise an
		// annotation set during capture (a comment, mark, tag) wouldn't be visible until
		// the session is closed and reopened.
		if lf := v.liveFlow(ctx, req.GetSessionId(), req.GetFlowId()); lf != nil {
			return lf, nil
		}
		return nil, status.Error(codes.NotFound, "flow not found")
	}
	if err != nil {
		return nil, storeStatus(err, "get flow")
	}
	if pending != nil {
		if f.RequestBody == nil {
			f.RequestBody = liveBody(pending.RequestBody, contentType(pending.RequestHeaders), pending.RequestBodyEncoding)
		}
		if f.ResponseBody == nil {
			f.ResponseBody = liveBody(pending.ResponseBody, contentType(pending.ResponseHeaders), pending.ResponseBodyEncoding)
		}
	}
	return f, nil
}

// liveFlow returns the in-progress (unpersisted) flow from the live hub with the session
// bundle's annotations folded in, or nil if it isn't live. Annotation attach is best-effort:
// the flow itself is still worth returning if that read fails.
func (v *Viewer) liveFlow(ctx context.Context, sessionID, flowID string) *trafficv1.Flow {
	ls := v.hub.get(sessionID)
	if ls == nil {
		return nil
	}
	f := ls.flow(flowID)
	if f == nil {
		return nil
	}
	_ = v.st.AttachFlowAnnotations(ctx, sessionID, f)
	return f
}

// StreamFlows carries a session's live flow events — no stored rows, no snapshot — when
// follow is set, until the session closes or the client disconnects. Without follow it
// returns at once.
func (v *Viewer) StreamFlows(req *trafficv1.StreamFlowsRequest, srv grpc.ServerStreamingServer[trafficv1.FlowEvent]) error {
	sid := req.GetSessionId()
	pred, err := v.compileFilter(srv.Context(), sid, req.GetFilter())
	if err != nil {
		return err
	}
	tagNames, groupNames, _ := v.st.AnnotationNames(srv.Context(), sid)

	// The filter is evaluated here, in the subscription's own goroutine, rather than on
	// the publish path: a per-subscriber predicate on publish would put that work behind
	// the mutex the decoder publishes through, which is the one place it must not go.
	matches := func(f *trafficv1.Flow) bool {
		ff := filterFlowFromProto(f, tagNames, groupNames)
		if !req.GetIncludeHidden() && filter.Hidden(&ff) {
			return false
		}
		return pred == nil || pred.Match(&ff)
	}
	// shown tracks what this subscription has been told about, which is what makes a
	// retraction possible: only the gateway can see that an update pushed a flow out of
	// a filtered view, since the viewer no longer holds the predicate (ADR-0012 §6).
	shown := map[string]bool{}
	send := func(ev *trafficv1.FlowEvent) error {
		var f *trafficv1.Flow
		switch e := ev.GetEvent().(type) {
		case *trafficv1.FlowEvent_FlowAdded:
			f = e.FlowAdded
		case *trafficv1.FlowEvent_FlowUpdated:
			f = e.FlowUpdated
		default:
			return srv.Send(ev) // session events and progress are not filtered
		}
		id := f.GetId()
		switch {
		case matches(f):
			if !shown[id] {
				// First time this subscription sees it — an update that brought a flow
				// *into* the view is an add for a viewer that never had the row.
				shown[id] = true
				return srv.Send(&trafficv1.FlowEvent{
					Event: &trafficv1.FlowEvent_FlowAdded{FlowAdded: f}})
			}
			return srv.Send(&trafficv1.FlowEvent{
				Event: &trafficv1.FlowEvent_FlowUpdated{FlowUpdated: f}})
		case shown[id]:
			delete(shown, id)
			return srv.Send(&trafficv1.FlowEvent{
				Event: &trafficv1.FlowEvent_FlowUnmatched{FlowUnmatched: id}})
		}
		return nil // never shown and still not matching: nothing to say
	}

	// StreamFlows is liveness, nothing else: QueryFlows serves the rows a viewer displays,
	// so replaying a session here would hand a paging client the whole thing back and undo
	// the paging (ADR-0012 §4). Without follow there is nothing for this call to do.
	if !req.GetFollow() {
		return nil
	}
	// A session event says why the stream is ending, so a viewer can tell "this capture is
	// over" from "this subscription broke" — it reconnects on the second and must not on
	// the first. Silence used to mean both.
	endedEvent := func(st trafficv1.SessionStatus) *trafficv1.FlowEvent {
		if st == trafficv1.SessionStatus_SESSION_STATUS_OPEN || st == trafficv1.SessionStatus_SESSION_STATUS_UNSPECIFIED {
			st = trafficv1.SessionStatus_SESSION_STATUS_CLOSED
		}
		return &trafficv1.FlowEvent{Event: &trafficv1.FlowEvent_SessionEvent{
			SessionEvent: &trafficv1.SessionEvent{SessionId: sid, Status: st}}}
	}
	ls := v.waitForLive(srv.Context(), sid)
	if ls == nil {
		// Not live, and it will not become live: waitForLive only gives up once the
		// session has stopped being open.
		s, err := v.st.GetSession(srv.Context(), sid)
		if err != nil {
			return nil // the session is gone; the stream ending is all we can say
		}
		return srv.Send(endedEvent(s.GetStatus()))
	}
	_, sub, cancel := ls.subscribe()
	defer cancel()
	if sub == nil {
		return srv.Send(endedEvent(ls.finalStatus()))
	}
	// Tell the viewer its subscription is live. Without a marker it cannot know when the
	// gap closes: a flow published between its QueryFlows and this subscribe is in neither
	// result, and the only fix available to it — query again — has to happen *after* this
	// point to be worth anything. The status doubles as what a session event always meant.
	openEvent := &trafficv1.FlowEvent{Event: &trafficv1.FlowEvent_SessionEvent{
		SessionEvent: &trafficv1.SessionEvent{
			SessionId: sid, Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN},
	}}
	if err := srv.Send(openEvent); err != nil {
		return err
	}
	// The subscription snapshot is skipped for the same reason stored flows are not
	// replayed: it is the hub's whole session, and replaying it would hand a paging viewer
	// everything.
	// A flow arriving between the viewer's QueryFlows and this subscribe is therefore not
	// reported until it next queries — the gap ADR-0012 §8 flags, whose buffer-then-replay
	// fix belongs with bounding the hub's own row map rather than here.
	//
	// A resync is owed when publish had to drop events for this subscriber (see flowSub):
	// repeating the "subscription live" event says query again, which is the only way the
	// viewer can find out what it missed. Rate-limited, since a burst that overruns the
	// buffer once tends to do it repeatedly and each marker costs the viewer a query.
	var lastResync time.Time
	const resyncEvery = 500 * time.Millisecond
	for {
		select {
		case <-srv.Context().Done():
			return nil
		case ev, ok := <-sub.ch:
			if !ok {
				// The hub closed the live session (and its queued terminal event was
				// dropped on a full buffer): send the authoritative terminal status once
				// so the viewer knows whether the capture ended cleanly or errored.
				return srv.Send(endedEvent(ls.finalStatus()))
			}
			if se := ev.GetSessionEvent(); se != nil && finalized(se.GetStatus()) {
				return srv.Send(endedEvent(se.GetStatus()))
			}
			if err := send(ev); err != nil {
				return err
			}
			if sub.missed.Load() && time.Since(lastResync) >= resyncEvery {
				sub.missed.Store(false)
				lastResync = time.Now()
				log.Printf("session %s: viewer fell behind; asking it to resync", sid)
				if err := srv.Send(openEvent); err != nil {
					return err
				}
			}
		}
	}
}

// waitForLive returns the live-hub session for sessionID, waiting out the race between
// OpenSession (the session row is created) and the first UploadBegin (which registers the
// hub session and starts live decode). Without this, a viewer that subscribes in that
// window sees hub.get==nil and gets no live flows even though the session is live. Returns nil once the session is no longer open, or gone.
//
// The wait is bounded by the session staying open, not by a clock: how long the race
// lasts is the source's business (a device capture registers on its first upload, which
// waits on adb, on the interface coming up, on traffic existing at all), and a deadline
// short enough to be a deadline was short enough to lose it. Hanging up mid-capture is
// the expensive mistake — the viewer cannot tell that from a quiet session.
func (v *Viewer) waitForLive(ctx context.Context, sessionID string) *liveSession {
	// Poll tightly at first, since the usual wait is the width of one upload round trip,
	// then back off: a session that stays open without a live decode (live decode off, an
	// upload-on-close capture) holds one of these per follower until it closes.
	poll, maxPoll := 50*time.Millisecond, time.Second
	for {
		if ls := v.hub.get(sessionID); ls != nil {
			return ls
		}
		s, err := v.st.GetSession(ctx, sessionID)
		if err != nil || s.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
		if poll < maxPoll {
			poll = min(2*poll, maxPoll)
		}
	}
}

// Pin the immutable snapshot before checking storage: a close can commit and
// release it between a store miss and a subsequent hub lookup.
func (v *Viewer) pendingPush(sid, id string) *decode.Flow {
	ls := v.hub.get(sid)
	if ls == nil || ls.pw != nil {
		return nil
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.dflows[id]
}

func (v *Viewer) GetBody(req *trafficv1.GetBodyRequest, srv grpc.ServerStreamingServer[trafficv1.BodyChunk]) error {
	if f := v.pendingPush(req.GetSessionId(), req.GetFlowId()); f != nil {
		data := f.RequestBody
		if req.GetResponse() {
			data = f.ResponseBody
		}
		if len(data) > 0 {
			return streamBytes(srv, data)
		}
	}
	body, _, err := v.st.GetBodyBytes(srv.Context(), req.GetSessionId(), req.GetFlowId(), req.GetResponse())
	if errors.Is(err, store.ErrNotFound) {
		// Like GetFlow: an unpersisted live flow's body is served from the hub.
		if ls := v.hub.get(req.GetSessionId()); ls != nil {
			if data, ok := ls.bodyBytes(req.GetFlowId(), req.GetResponse()); ok {
				return streamBytes(srv, data)
			}
		}
		return status.Error(codes.NotFound, "body not found")
	}
	if err != nil {
		return storeStatus(err, "get body")
	}
	return streamBytes(srv, body)
}

func (v *Viewer) ListMessages(ctx context.Context, req *trafficv1.ListMessagesRequest) (*trafficv1.MessageList, error) {
	pred, err := v.compileMessageFilter(ctx, req.GetSessionId(), req.GetFilter())
	if err != nil {
		return nil, err
	}
	msgs, err := v.st.ListMessages(ctx, req.GetSessionId(), req.GetFlowId())
	if err != nil {
		return nil, storeStatus(err, "list messages")
	}
	if len(msgs) == 0 {
		// Nothing stored: the frames of an open session live only in the hub until close,
		// so serve those (with their annotations) — otherwise a live WebSocket timeline
		// reads as empty. GetMessage/StreamMessages already have this fallback.
		if ls := v.hub.get(req.GetSessionId()); ls != nil {
			msgs = ls.messagesForFlow(req.GetFlowId())
			_ = v.st.AttachMessageAnnotations(ctx, req.GetSessionId(), msgs...)
		}
	}
	// Filtered after both sources are gathered, not inside either, so the stored frames and
	// the live tail are answered by the one predicate.
	match := v.messageMatcher(ctx, req.GetSessionId(), pred)
	kept := msgs[:0]
	for _, m := range msgs {
		if match(m) {
			kept = append(kept, m)
		}
	}
	return &trafficv1.MessageList{
		Messages: kept,
		Hints:    filter.MessageHints(req.GetFilter()),
	}, nil
}

func (v *Viewer) GetMessage(ctx context.Context, req *trafficv1.GetMessageRequest) (*trafficv1.Message, error) {
	m, err := v.st.GetMessage(ctx, req.GetSessionId(), req.GetMessageId())
	if errors.Is(err, store.ErrNotFound) {
		// Like GetFlow: a live WebSocket/parsed message isn't persisted until close, so
		// serve it from the hub with its annotations attached — so an annotation set on a
		// message during capture reflects immediately in the message timeline.
		if lm := v.liveMessage(ctx, req.GetSessionId(), req.GetMessageId()); lm != nil {
			return lm, nil
		}
		return nil, status.Error(codes.NotFound, "message not found")
	}
	if err != nil {
		return nil, storeStatus(err, "get message")
	}
	return m, nil
}

// liveMessage is the message-side counterpart of liveFlow: the in-progress message from the
// live hub with the bundle's annotations folded in, or nil if it isn't live.
func (v *Viewer) liveMessage(ctx context.Context, sessionID, messageID string) *trafficv1.Message {
	ls := v.hub.get(sessionID)
	if ls == nil {
		return nil
	}
	m := ls.message(messageID)
	if m == nil {
		return nil
	}
	_ = v.st.AttachMessageAnnotations(ctx, sessionID, m)
	return m
}

// StreamMessages replays an Upgrade flow's stored frames, then — if follow is set and
// the session is live — streams newly decoded frames until the session closes or the
// client disconnects (the live WebSocket timeline).
func (v *Viewer) StreamMessages(req *trafficv1.StreamMessagesRequest, srv grpc.ServerStreamingServer[trafficv1.MessageEvent]) error {
	pred, err := v.compileMessageFilter(srv.Context(), req.GetSessionId(), req.GetFilter())
	if err != nil {
		return err
	}
	match := v.messageMatcher(srv.Context(), req.GetSessionId(), pred)
	send := func(m *trafficv1.Message) error {
		if !match(m) {
			return nil
		}
		return srv.Send(&trafficv1.MessageEvent{Event: &trafficv1.MessageEvent_MessageAdded{MessageAdded: m}})
	}
	// Hints first, before any frame: they describe the subscription, and a viewer that
	// renders them beside the results wants them as it starts drawing, not at the end.
	if h := filter.MessageHints(req.GetFilter()); len(h) > 0 {
		if err := srv.Send(&trafficv1.MessageEvent{Event: &trafficv1.MessageEvent_FilterHints{
			FilterHints: &trafficv1.FilterHints{Hints: h}}}); err != nil {
			return err
		}
	}

	// Subscribe *before* reading the store, so a frame the flusher moves from the hub to
	// the bundle mid-read lands in one of the two rather than falling between them. The
	// cost is that a frame can appear in both, which the id set below drops — a duplicate
	// is recoverable, a gap in a live timeline is not.
	var (
		ls       *liveSession
		snapshot []*trafficv1.Message
		ch       chan *trafficv1.Message
	)
	if req.GetFollow() {
		if ls = v.waitForLive(srv.Context(), req.GetSessionId()); ls != nil {
			var cancel func()
			snapshot, ch, cancel = ls.subscribeMessages(req.GetFlowId())
			defer cancel()
		}
	}

	// Backfill from the store: everything already flushed, plus the whole session once
	// it is closed.
	stored, err := v.st.ListMessages(srv.Context(), req.GetSessionId(), req.GetFlowId())
	if err != nil {
		return storeStatus(err, "list messages")
	}
	sent := make(map[string]bool, len(stored))
	for _, m := range stored {
		if err := send(m); err != nil {
			return err
		}
		sent[m.GetId()] = true
	}

	if !req.GetFollow() || ls == nil {
		return nil // not live; the backfill is all there is
	}
	for _, m := range snapshot {
		if sent[m.GetId()] {
			continue // already served from the bundle
		}
		if err := send(m); err != nil {
			return err
		}
		sent[m.GetId()] = true
	}
	for {
		select {
		case <-srv.Context().Done():
			return nil
		case m, ok := <-ch:
			if !ok {
				_ = srv.Send(&trafficv1.MessageEvent{Event: &trafficv1.MessageEvent_SessionEvent{
					SessionEvent: &trafficv1.SessionEvent{
						SessionId: req.GetSessionId(),
						Status:    trafficv1.SessionStatus_SESSION_STATUS_CLOSED,
					}}})
				return nil
			}
			if m.GetFlowId() != req.GetFlowId() {
				continue // other flows share the channel; only forward this flow's frames
			}
			if sent[m.GetId()] {
				continue // already served from the bundle or the snapshot
			}
			if err := send(m); err != nil {
				return err
			}
			sent[m.GetId()] = true
		}
	}
}

func (v *Viewer) GetMessageBody(req *trafficv1.GetMessageBodyRequest, srv grpc.ServerStreamingServer[trafficv1.BodyChunk]) error {
	body, err := v.st.GetMessageBody(srv.Context(), req.GetSessionId(), req.GetMessageId(), req.GetRaw())
	if errors.Is(err, store.ErrNotFound) {
		// Unpersisted live frame: its payload (and raw bytes) are inline in the hub. Frames
		// are small and kept whole, so nothing here is ever a prefix.
		if ls := v.hub.get(req.GetSessionId()); ls != nil {
			if data, ok := ls.messageBody(req.GetMessageId(), req.GetRaw()); ok {
				return streamBytes(srv, data)
			}
		}
		return status.Error(codes.NotFound, "message body not found")
	}
	if err != nil {
		return storeStatus(err, "get message body")
	}
	return streamBytes(srv, body)
}

func streamBytes(srv grpc.ServerStreamingServer[trafficv1.BodyChunk], body []byte) error {
	const chunk = 64 << 10
	for off := 0; off < len(body); off += chunk {
		end := min(off+chunk, len(body))
		if err := srv.Send(&trafficv1.BodyChunk{Payload: body[off:end]}); err != nil {
			return err
		}
	}
	return nil
}

// Register attaches all implemented services to s, sharing one live hub between the ingest
// (producer) and viewer (subscriber) sides. gatewayAddr is where spawned capture sources
// connect back for ingest. Returns the source manager so the caller can reap it on shutdown.
func Register(s *grpc.Server, st *store.Store, obj objstore.Store, tshark, gatewayAddr string, liveDecode, tsharkVerify, updateCheck bool, decoderHost *sourcemgr.DecoderHost) (*sourcemgr.Manager, *sourcemgr.Services) {
	hub := newLiveHub()
	dataRoot, _ := obj.LocalPath("") // FSStore root; session bundles live here
	// Built-in registries, then merge in any third-party modules from plugins/ (their
	// processes become auto-start services; a [control] block a dial-only capture source).
	srcSpecs := sourcemgr.DefaultSpecs()
	svcSpecs := sourcemgr.DefaultServices()
	sourcemgr.ApplyManifests(sourcemgr.PluginsDir(), srcSpecs, svcSpecs)
	mgr := sourcemgr.New(gatewayAddr, srcSpecs)
	svcs := sourcemgr.NewServices(gatewayAddr, svcSpecs)
	// A module's processes (adapter, web UI) start on first use of its capture source, not
	// now; only services with no owning capture type auto-start at launch.
	mgr.SetModuleStarter(svcs.StartModule)
	svcs.StartAuto()
	ingest := NewIngest(st, obj, tshark, hub, liveDecode, tsharkVerify)
	// Incremental persistence (ADR-0011): the hub's flushers write through the store,
	// take their analysis from the ingest side, and end the capture if a write fails.
	ingest.stopCapture = mgr.StopCapture
	hub.setPersistence(st, ingest.liveAnalysis, ingest.onFlushError)
	viewer := NewViewer(st, hub)
	viewer.obj = obj
	trafficv1.RegisterViewerServiceServer(s, viewer)
	trafficv1.RegisterIngestServiceServer(s, ingest)
	control := NewControl(st, obj, dataRoot, tshark, mgr, svcs, newUpdateChecker(updateCheck))
	control.decoders = decoderHost
	trafficv1.RegisterControlServiceServer(s, control)
	return mgr, svcs
}

// newUpdateChecker builds the update checker and fills its cache once, in the background, so
// a viewer's first paint usually has a warm answer without waiting on a network round trip.
// That launch check is the only schedule the gateway keeps: the viewers own the cadence, and
// the component that knows when a notification is *due* is the one that knows whether it has
// already shown it (ADR-0014). Returns nil when checking is off.
func newUpdateChecker(enabled bool) *updates.Checker {
	if !enabled {
		return nil
	}
	c := updates.NewChecker(updates.List)
	go func() {
		for _, r := range c.Refresh(context.Background()).Components {
			switch {
			case r.Err != "":
				log.Printf("update check: %s: %s", r.Name, r.Err)
			case r.Available:
				log.Printf("update available: %s is at %s, %s is published — %s",
					r.Name, r.LocalRev, r.RemoteRev, r.UpdateHint)
			}
		}
	}()
	return c
}
