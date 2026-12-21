package server

import (
	"context"
	"testing"

	"github.com/google/uuid"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

func sessionByID(list *trafficv1.SessionList, id string) *trafficv1.Session {
	for _, s := range list.GetSessions() {
		if s.GetId() == id {
			return s
		}
	}
	return nil
}

// TestListSessionsLiveFlowCount checks an open (pushed) session reports the live hub's
// running flow count — the catalog flow_count is only written on close, so without this
// the count would stay 0 until the session closes (the mitmproxy symptom).
func TestListSessionsLiveFlowCount(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	ing, st := env.ing, env.st
	viewer := NewViewer(st, env.hub)

	sid := openPushed(t, ing)

	// Before any flow: open session, count 0.
	list, err := viewer.ListSessions(ctx, &trafficv1.ListSessionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if s := sessionByID(list, sid); s == nil || s.GetFlowCount() != 0 {
		t.Fatalf("initial: %+v", s)
	}

	// Push two flows across two batches — the count must reflect them while still open.
	push := func(flows ...*trafficv1.Flow) {
		if err := sendBatch(ctx, ing, sid, &trafficv1.FlowBatch{Flows: flows}); err != nil {
			t.Fatalf("sendBatch: %v", err)
		}
	}
	push(&trafficv1.Flow{Id: uuid.NewString(), Protocol: "HTTP/1.1", Authority: "a.test"})
	push(&trafficv1.Flow{Id: uuid.NewString(), Protocol: "HTTP/1.1", Authority: "b.test"})

	list, err = viewer.ListSessions(ctx, &trafficv1.ListSessionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	s := sessionByID(list, sid)
	if s == nil {
		t.Fatal("session missing from list")
	}
	if s.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
		t.Fatalf("status = %v, want OPEN", s.GetStatus())
	}
	if s.GetFlowCount() != 2 {
		t.Fatalf("live flow_count = %d, want 2", s.GetFlowCount())
	}
}
