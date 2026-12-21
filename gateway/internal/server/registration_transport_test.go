package server

import (
	"context"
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
