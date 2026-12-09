package importer

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
)

type testPcap struct {
	buf bytes.Buffer
	w   *pcapgo.Writer
	ts  time.Time
}

func newTestPcap(t *testing.T) *testPcap {
	t.Helper()
	p := &testPcap{ts: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	p.w = pcapgo.NewWriter(&p.buf)
	if err := p.w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *testPcap) tcp(t *testing.T, src, dst net.IP, sport, dport uint16, seq uint32, payload []byte) {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, PSH: true, ACK: true}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	sb := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(sb, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	raw := sb.Bytes()
	ci := gopacket.CaptureInfo{Timestamp: p.ts, CaptureLength: len(raw), Length: len(raw)}
	p.ts = p.ts.Add(time.Millisecond)
	if err := p.w.WritePacket(ci, raw); err != nil {
		t.Fatal(err)
	}
}

func wsBinaryFrame(payload []byte, masked bool) []byte {
	var out []byte
	out = append(out, 0x82) // FIN + binary
	b1 := byte(len(payload))
	if masked {
		b1 |= 0x80
	}
	out = append(out, b1)
	if masked {
		mask := [4]byte{1, 2, 3, 4}
		out = append(out, mask[:]...)
		for i, b := range payload {
			out = append(out, b^mask[i%4])
		}
	} else {
		out = append(out, payload...)
	}
	return out
}

type fakeSession struct {
	fail bool
}

func (s *fakeSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	if s.fail {
		return nil, errors.New("boom\ndetail")
	}
	return []decoders.Message{{
		FromClient:   turn.FromClient,
		Payload:      append([]byte("D:"), turn.Data...),
		ContentType:  "application/octet-stream",
		TSUnixMicros: turn.TSUnixMicros,
		Fields:       map[string]string{"proto.len": string(rune('0' + len(turn.Data)))},
	}}, nil
}

func (s *fakeSession) Close() error { return nil }

func TestRedecodeCustomReframesWSAndPersistsFailures(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	st, err := store.Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	obj, err := objstore.NewFSStore(root)
	if err != nil {
		t.Fatal(err)
	}

	initPayload := []byte{0x0a, 0x00, 0x00, 0x01, 0x00, 0x06, 'o', 'k'}
	srvPayload := []byte{0x0a, 0x01, 0x00, 0x01, 0x00, 0x06, 'h', 'i'}

	p := newTestPcap(t)
	cli, srv := net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}
	// Connection 1: HTTP/1.1 WebSocket Upgrade to api.oneme.ru carrying MAX binary frames.
	wsReq := "GET /websocket HTTP/1.1\r\nHost: api.oneme.ru\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	wsResp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
	p.tcp(t, cli, srv, 40001, 80, 1000, []byte(wsReq))
	p.tcp(t, srv, cli, 80, 40001, 2000, []byte(wsResp))
	cFrame := wsBinaryFrame(initPayload, true)
	sFrame := wsBinaryFrame(srvPayload, false)
	p.tcp(t, cli, srv, 40001, 80, 1000+uint32(len(wsReq)), cFrame)
	p.tcp(t, srv, cli, 80, 40001, 2000+uint32(len(wsResp)), sFrame)

	// Connection 2: Raw TCP MAX connection.
	p.tcp(t, cli, srv, 40002, 4430, 3000, initPayload)
	p.tcp(t, srv, cli, 4430, 40002, 4000, srvPayload)

	pcapPath := filepath.Join(t.TempDir(), "capture.pcap")
	if err := os.WriteFile(pcapPath, p.buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Initial native import with no decoders registered: WS frames are raw, TCP is undecoded.
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	_ = decoders.ReplaceRemote(nil)
	res, err := Import(ctx, st, obj, Options{PcapPath: pcapPath, Label: "ws+tcp", Engine: decode.EngineNative})
	if err != nil {
		t.Fatal(err)
	}
	sid := res.SessionID
	flows, err := st.ListFlows(ctx, sid)
	if err != nil || len(flows) != 1 || flows[0].Protocol != "HTTP/1.1" {
		t.Fatalf("initial flows=%+v err=%v", flows, err)
	}
	wsFlowID := flows[0].Id
	rawMsgs, err := st.ListMessages(ctx, sid, wsFlowID)
	if err != nil || len(rawMsgs) != 2 || len(rawMsgs[0].Raw.GetInline()) != 0 {
		t.Fatalf("initial WS messages should be raw: %+v err=%v", rawMsgs, err)
	}

	// 2. Register same-name TCP + WS decoders and run RedecodeCustom:
	//    - TCP custom flow is added
	//    - WS messages on existing wsFlowID are reframed in place (no duplicate HTTP flow)
	prefix := []*trafficv1.DecoderPrefix{{
		Magic: []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06},
		Mask:  []byte{0xff, 0xff, 0x00, 0x00, 0xff, 0xff},
	}}
	register := func(fail bool) {
		t.Helper()
		err := decoders.ReplaceRemote([]decoders.RemoteRegistration{
			{
				Descriptor: &trafficv1.DecoderDescriptor{
					Name:      "max",
					Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
					Match:     []*trafficv1.DecoderMatchRules{{Prefix: prefix}},
				},
				NewSession: func(decoders.ConnMeta) decoders.Session { return &fakeSession{fail: fail} },
			},
			{
				Descriptor: &trafficv1.DecoderDescriptor{
					Name:      "max",
					Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
					WsFrames:  []string{"binary"},
					Match: []*trafficv1.DecoderMatchRules{{
						Combine: trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
						Host:    []string{"oneme.ru"},
						Prefix:  prefix,
					}},
				},
				NewSession: func(decoders.ConnMeta) decoders.Session { return &fakeSession{fail: fail} },
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	register(false)

	n, err := RedecodeCustom(ctx, st, decode.EngineNative, "", sid, pcapPath, "")
	if err != nil || n != 2 {
		t.Fatalf("RedecodeCustom=%d err=%v, want 2 (1 TCP + 1 WS)", n, err)
	}
	flows, err = st.ListFlows(ctx, sid)
	if err != nil || len(flows) != 2 {
		t.Fatalf("flows after redecode=%d (%+v) err=%v", len(flows), flows, err)
	}
	decodedMsgs, err := st.ListMessages(ctx, sid, wsFlowID)
	if err != nil || len(decodedMsgs) != 2 {
		t.Fatalf("reframed WS msgs=%+v err=%v", decodedMsgs, err)
	}
	if !bytes.Equal(decodedMsgs[0].Payload.GetInline(), append([]byte("D:"), initPayload...)) ||
		!bytes.Equal(decodedMsgs[0].Raw.GetInline(), initPayload) {
		t.Fatalf("WS msg 0 not reframed: %+v", decodedMsgs[0])
	}

	// Re-running RedecodeCustom stays idempotent (still 2 flows, no duplicate TCP flows).
	if n, err = RedecodeCustom(ctx, st, decode.EngineNative, "", sid, pcapPath, ""); err != nil || n != 2 {
		t.Fatalf("second RedecodeCustom=%d err=%v", n, err)
	}
	flows, err = st.ListFlows(ctx, sid)
	if err != nil || len(flows) != 2 {
		t.Fatalf("duplicate flows after second redecode: %d", len(flows))
	}

	// 3. Failing decoder persists decoder_failed to undecoded_connections.
	register(true)
	if _, err := RedecodeCustom(ctx, st, decode.EngineNative, "", sid, pcapPath, ""); err != nil {
		t.Fatal(err)
	}
	undecoded, err := st.ListUndecoded(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	failedCount := 0
	for _, u := range undecoded {
		if u.Reason == decode.UndecodedDecoderFailed {
			failedCount++
		}
	}
	if failedCount == 0 {
		t.Fatalf("expected decoder_failed persisted in undecoded_connections, got %+v", undecoded)
	}

	// 4. Removing decoders and running RedecodeCustom restores raw WS frames in place.
	_ = decoders.ReplaceRemote(nil)
	if _, err := RedecodeCustom(ctx, st, decode.EngineNative, "", sid, pcapPath, ""); err != nil {
		t.Fatal(err)
	}
	restoredMsgs, err := st.ListMessages(ctx, sid, wsFlowID)
	if err != nil || len(restoredMsgs) != 2 {
		t.Fatalf("restored WS msgs=%+v err=%v", restoredMsgs, err)
	}
	if !bytes.Equal(restoredMsgs[0].Payload.GetInline(), initPayload) || len(restoredMsgs[0].Raw.GetInline()) != 0 {
		t.Fatalf("WS msg 0 not restored to raw: %+v", restoredMsgs[0])
	}
}
