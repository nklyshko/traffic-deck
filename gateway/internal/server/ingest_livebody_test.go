package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

func TestPushedLiveBodyHandoff(t *testing.T) {
	for _, transport := range []trafficv1.DecoderTransport{trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP} {
		t.Run(transport.String(), func(t *testing.T) {
			installPushedPipeline(t, transport, &pushedPipelineSession{buffer: true}, &decoders.ConnMeta{}, false)
			ctx := context.Background()
			st, _ := queryTestStore(t)
			defer st.Close()
			hub := newLiveHub()
			v := NewViewer(st, hub)
			ing := NewIngest(st, nil, "", hub, true, false)
			sid := openPushed(t, ing)
			f := pushedTCP("live", "fake.test", "203.0.113.1:443", nil)
			if transport == trafficv1.DecoderTransport_DECODER_TRANSPORT_WS {
				f.Protocol, f.HasMessages = "HTTP/1.1", true
			}
			push := func(batch *trafficv1.FlowBatch) {
				t.Helper()
				if err := sendBatch(ctx, ing, sid, batch); err != nil {
					t.Fatal(err)
				}
			}
			push(&trafficv1.FlowBatch{Flows: []*trafficv1.Flow{f}})
			var up, down string
			check := func() {
				t.Helper()
				detail, err := v.GetFlow(ctx, &trafficv1.GetFlowRequest{SessionId: sid, FlowId: f.Id})
				if err != nil {
					t.Fatal(err)
				}
				for response, want := range map[bool]string{false: up, true: down} {
					srv := &fakeBodyStream{ctx: ctx}
					err := v.GetBody(&trafficv1.GetBodyRequest{SessionId: sid, FlowId: f.Id, Response: response}, srv)
					if err != nil || string(srv.data) != want {
						t.Fatalf("response=%v: got %d bytes, want %d: %v", response, len(srv.data), len(want), err)
					}
					body := detail.RequestBody
					if response {
						body = detail.ResponseBody
					}
					if body.GetSize() != uint64(len(want)) {
						t.Fatalf("response=%v: detail size %d, want %d", response, body.GetSize(), len(want))
					}
				}
			}
			for n, chunk := range []string{"MAGIC!", strings.Repeat("x", store.InlineBlobMax), "latest"} {
				up += chunk
				down += "server" + chunk
				push(&trafficv1.FlowBatch{Messages: []*trafficv1.Message{
					pushPipelineMessage(f.Id, "binary", chunk, int64(n+1), true),
					pushPipelineMessage(f.Id, "binary", "server"+chunk, int64(n+1), false),
				}})
				check()
			}
			if _, _, err := st.GetBodyBytes(ctx, sid, f.Id, true); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("body persisted before close: %v", err)
			}
			ids, err := v.QueryFlows(ctx, &trafficv1.QueryFlowsRequest{SessionId: sid, Filter: "~bs serverlatest", Limit: 10})
			if err != nil || len(ids.GetFlows()) != 1 || ids.Flows[0].Id != f.Id {
				t.Fatalf("search matched %v", ids)
			}
			push(&trafficv1.FlowBatch{ClosedFlowIds: []string{f.Id}})
			if _, ok := hub.get(sid).bodyBytes(f.Id, true); ok {
				t.Fatal("hub still holds large body after close")
			}
			check()
		})
	}
}
