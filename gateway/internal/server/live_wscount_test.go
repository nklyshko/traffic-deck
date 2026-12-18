package server

import (
	"context"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

// A pushed WebSocket flow is re-published whole as it progresses (mitmproxy re-pushes on
// response and again on websocket_end), and those re-pushes carry MessageCount=0 — the
// hub accumulates the count from frames (publishMessage). A re-publish must not reset the
// live ⇅ count the flow row shows: regression where the websocket_end re-push zeroed it.
func TestPublishPreservesAccumulatedMessageCount(t *testing.T) {
	ls := &liveSession{
		flows:   map[string]*trafficv1.Flow{},
		subs:    map[int]*flowSub{},
		msgSubs: map[int]chan *trafficv1.Message{},
	}

	const fid = "ws-flow"
	ls.publish(&trafficv1.Flow{Id: fid, HasMessages: true}, true)
	for i := 0; i < 6; i++ {
		ls.publishMessage(&trafficv1.Message{Id: "m", FlowId: fid, Opcode: "text"})
	}
	if got := ls.flows[fid].GetMessageCount(); got != 6 {
		t.Fatalf("after 6 frames, live count = %d, want 6", got)
	}

	// The websocket_end re-push: whole flow again, no count (build_flow never sets it).
	ls.publish(&trafficv1.Flow{Id: fid, HasMessages: true, DurationMicros: 1234}, false)

	f := ls.flows[fid]
	if got := f.GetMessageCount(); got != 6 {
		t.Fatalf("after re-push, live count = %d, want 6 (must not reset)", got)
	}
	if !f.GetHasMessages() {
		t.Fatal("Websocket flag lost on re-push")
	}
	if f.GetDurationMicros() != 1234 {
		t.Fatal("re-push should still apply its own fields (duration)")
	}
}

func TestPublishMessageDoesNotMutateEarlierEvents(t *testing.T) {
	ls := &liveSession{
		flows:   map[string]*trafficv1.Flow{},
		subs:    map[int]*flowSub{},
		msgSubs: map[int]chan *trafficv1.Message{},
	}
	_, sub, cancel := ls.subscribe()
	defer cancel()

	const fid = "ws-immut"
	ls.publish(&trafficv1.Flow{Id: fid, Authority: "example.com"}, true)
	addedEv := <-sub.ch
	addedFlow := addedEv.GetFlowAdded()
	if addedFlow == nil {
		t.Fatalf("first event = %T, want FlowAdded", addedEv.GetEvent())
	}

	ls.publishMessage(&trafficv1.Message{Id: "m1", FlowId: fid, Opcode: "text"})
	upd1 := (<-sub.ch).GetFlowUpdated()
	if upd1 == nil {
		t.Fatal("expected FlowUpdated after first message")
	}

	ls.publishMessage(&trafficv1.Message{Id: "m2", FlowId: fid, Opcode: "text"})
	upd2 := (<-sub.ch).GetFlowUpdated()
	if upd2 == nil {
		t.Fatal("expected FlowUpdated after second message")
	}

	if addedFlow.GetHasMessages() || addedFlow.GetMessageCount() != 0 {
		t.Fatalf("earlier FlowAdded mutated: has_messages=%v count=%d", addedFlow.GetHasMessages(), addedFlow.GetMessageCount())
	}
	if !upd1.GetHasMessages() || upd1.GetMessageCount() != 1 {
		t.Fatalf("earlier FlowUpdated mutated: has_messages=%v count=%d, want true/1", upd1.GetHasMessages(), upd1.GetMessageCount())
	}
	if !upd2.GetHasMessages() || upd2.GetMessageCount() != 2 {
		t.Fatalf("latest FlowUpdated: has_messages=%v count=%d, want true/2", upd2.GetHasMessages(), upd2.GetMessageCount())
	}
}

type marshalingFlowStream struct {
	grpc.ServerStream
	ctx   context.Context
	onEvt func(*trafficv1.FlowEvent)
}

func (s *marshalingFlowStream) Context() context.Context { return s.ctx }
func (s *marshalingFlowStream) Send(ev *trafficv1.FlowEvent) error {
	if _, err := proto.Marshal(ev); err != nil {
		return err
	}
	if s.onEvt != nil {
		s.onEvt(ev)
	}
	return nil
}

func TestPublishMessageConcurrentStreamFlowsNoRace(t *testing.T) {
	ctx := context.Background()
	st, hub, sid := openSession(t, trafficv1.SessionStatus_SESSION_STATUS_OPEN)
	v := NewViewer(st, hub)
	ls := hub.startPassive(sid)

	const fid = "ws-race"
	ls.publish(&trafficv1.Flow{
		Id:        fid,
		Protocol:  "HTTP/1.1",
		Authority: "ws.example.com",
		ResponseBody: &trafficv1.Body{
			Size:    5,
			Content: &trafficv1.Body_Inline{Inline: []byte("hello")},
		},
	}, true)

	const numSubs = 4
	var ready, done sync.WaitGroup
	ready.Add(numSubs)
	done.Add(numSubs)
	for n := range numSubs {
		filterExpr := ""
		if n%2 == 1 {
			filterExpr = "~d ws.example.com"
		}
		go func(expr string) {
			defer done.Done()
			var opened sync.Once
			srv := &marshalingFlowStream{
				ctx: ctx,
				onEvt: func(ev *trafficv1.FlowEvent) {
					if se := ev.GetSessionEvent(); se != nil && se.GetStatus() == trafficv1.SessionStatus_SESSION_STATUS_OPEN {
						opened.Do(ready.Done)
					}
				},
			}
			if err := v.StreamFlows(&trafficv1.StreamFlowsRequest{
				SessionId: sid,
				Follow:    true,
				Filter:    expr,
			}, srv); err != nil {
				t.Errorf("StreamFlows(%q): %v", expr, err)
			}
		}(filterExpr)
	}
	ready.Wait()

	for i := 0; i < 64; i++ {
		ls.publishMessage(&trafficv1.Message{Id: "m", FlowId: fid, Opcode: "text"})
		if i == 32 {
			ls.mu.Lock()
			ls.releaseBodiesLocked(fid)
			ls.mu.Unlock()
		}
	}
	hub.stop(sid)
	done.Wait()
}
