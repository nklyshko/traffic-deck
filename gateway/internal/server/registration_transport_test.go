package server

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

type carrierTestSession struct{ carrier string }

func (s carrierTestSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	return []decoders.Message{{FromClient: turn.FromClient, Payload: turn.Data, TSUnixMicros: turn.TSUnixMicros,
		Fields: map[string]string{"carrier": s.carrier}}}, nil
}
func (carrierTestSession) Close() error { return nil }

type orderedWSSession struct {
	carrierTestSession
	feeds int
}

func (s *orderedWSSession) Feed(turn decoders.Turn, frame string) ([]decoders.Message, error) {
	if s.feeds == 0 && !turn.FromClient {
		return nil, fmt.Errorf("reply before first client frame")
	}
	messages, err := s.carrierTestSession.Feed(turn, frame)
	// Viewer sorting can hide an out-of-order call into a stateful decoder.
	messages[0].Fields["feed"] = strconv.Itoa(s.feeds)
	s.feeds++
	return messages, err
}

func TestWebSocketCapturePreservesCompletionTimes(t *testing.T) {
	pcap, err := os.ReadFile("testdata/ws-timing.pcap")
	if err != nil {
		t.Fatal(err)
	}
	installPushedDecoder(t, &trafficv1.DecoderDescriptor{
		Name: "demo", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
		Match: []*trafficv1.DecoderMatchRules{{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("TDDEMO")}}}},
	}, func(decoders.ConnMeta) decoders.Session {
		return &orderedWSSession{carrierTestSession: carrierTestSession{carrier: "ws"}}
	})
	// A later client packet must not move the fragmented first Message past the server reply.
	want := []struct {
		micros  int64
		client  bool
		payload string
	}{
		{732, true, "TDDEMO\x00\x01\x00\x00\x00\x03abc"},
		{820, false, "TDDEMO\x00\x01\x00\x00\x00\x04xyz!"},
		{908, true, "TDDEMO\x00\x01\x00\x00\x00\x03def"},
	}
	for _, mode := range []trafficv1.CaptureMode{trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE, trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx := t.Context()
			env := newPushErrorTestEnv(t)
			stream := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{captureBegin(mode), packetChunk(pcap), captureEnd()}}
			if err := env.ing.Capture(stream); err != nil {
				t.Fatal(err)
			}
			sid := stream.opened.GetSessionId()
			v := NewViewer(env.st, env.hub)
			page, err := v.QueryFlows(ctx, &trafficv1.QueryFlowsRequest{SessionId: sid})
			if err != nil || len(page.GetFlows()) != 1 {
				t.Fatalf("flows = %v, err = %v", page, err)
			}
			if page.Flows[0].Error != "" {
				t.Fatal(page.Flows[0].Error)
			}
			list, err := v.ListMessages(ctx, &trafficv1.ListMessagesRequest{SessionId: sid, FlowId: page.Flows[0].Id})
			if err != nil || len(list.GetMessages()) != len(want) {
				t.Fatalf("messages = %v, err = %v", list, err)
			}
			for i, m := range list.Messages {
				if m.TsUnixMicros != 1_700_000_000_000_000+want[i].micros || m.FromClient != want[i].client ||
					string(m.Payload.GetInline()) != want[i].payload || m.Metadata["carrier"] != "ws" || m.Metadata["feed"] != strconv.Itoa(i) {
					t.Errorf("message %d = %v, want %+v", i, m, want[i])
				}
			}
		})
	}
}

func TestPushedRoutesSameNameRegistrationsByTransport(t *testing.T) {
	var registrations []decoders.RemoteRegistration
	for transport, carrier := range map[trafficv1.DecoderTransport]string{
		trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP: "tcp",
		trafficv1.DecoderTransport_DECODER_TRANSPORT_WS:  "ws",
	} {
		registrations = append(registrations, decoders.RemoteRegistration{
			Descriptor: &trafficv1.DecoderDescriptor{Name: "shared", Transport: transport,
				Match: []*trafficv1.DecoderMatchRules{{Host: []string{"shared.test"},
					Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("MAGIC!")}}, Combine: trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL}}},
			NewSession: func(decoders.ConnMeta) decoders.Session { return carrierTestSession{carrier: carrier} },
		})
	}
	if err := decoders.ReplaceRemote(registrations); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { decoders.ReplaceRemote(nil) })
	restore := decoders.OnlyDecoder("shared")
	defer restore()
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	ing, st := env.ing, env.st
	sid := openPushed(t, ing)
	tcp := pushedTCP("tcp", "shared.test", "192.0.2.44:443", map[string]string{tlsSNIKey: "shared.test"})
	ws := &trafficv1.Flow{Id: "ws", Protocol: "HTTP/1.1", Authority: "shared.test", HasMessages: true}
	if err := sendBatches(ctx, ing, sid, []*trafficv1.FlowBatch{
		{Flows: []*trafficv1.Flow{tcp, ws}},
		{Messages: []*trafficv1.Message{
			pushPipelineMessage("tcp", "binary", "MAGIC!payload", 10, true),
			pushPipelineMessage("ws", "binary", "MAGIC!payload", 20, true),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, carrier := range []string{"tcp", "ws"} {
		messages, err := st.ListMessages(ctx, sid, carrier)
		if err != nil || len(messages) != 1 || messages[0].GetMetadata()["carrier"] != carrier || string(messages[0].GetPayload().GetInline()) != "MAGIC!payload" {
			t.Fatalf("%s registration routed incorrectly: messages=%v error=%v", carrier, messages, err)
		}
	}
}
