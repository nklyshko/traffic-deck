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

func TestImportReframesWSAndPersistsDecoderOutcomes(t *testing.T) {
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

	undecodedByReason := func(t *testing.T, sid string) map[string][]*decode.UndecodedConn {
		t.Helper()
		rows, err := st.ListUndecoded(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]*decode.UndecodedConn{}
		for _, u := range rows {
			out[u.Reason] = append(out[u.Reason], u)
		}
		return out
	}

	// 1. Native import with no decoders registered: WS frames are raw, TCP is unparsed.
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	_ = decoders.ReplaceRemote(nil)
	res, err := Import(ctx, st, obj, Options{PcapPath: pcapPath, Label: "no-decoders", Engine: decode.EngineNative})
	if err != nil {
		t.Fatal(err)
	}
	if byReason := undecodedByReason(t, res.SessionID); len(byReason[decode.UndecodedUnparsed]) != 1 || len(byReason[decode.UndecodedDecoderFailed]) != 0 {
		t.Fatalf("expected 1 unparsed connection, got %+v", byReason)
	}
	flows, err := st.ListFlows(ctx, res.SessionID)
	if err != nil || len(flows) != 1 || flows[0].Protocol != "HTTP/1.1" {
		t.Fatalf("initial flows=%+v err=%v", flows, err)
	}
	rawMsgs, err := st.ListMessages(ctx, res.SessionID, flows[0].Id)
	if err != nil || len(rawMsgs) != 2 || len(rawMsgs[0].Raw.GetInline()) != 0 {
		t.Fatalf("initial Messages on the WebSocket Flow should be raw: %+v err=%v", rawMsgs, err)
	}

	// 2. Register same-name TCP + WS decoders and import into a new session:
	//    - TCP connection produces a decoded Flow
	//    - WS Upgrade Flow has reframed Messages with raw bytes preserved
	//    - undecoded index is empty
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

	resDecoded, err := Import(ctx, st, obj, Options{PcapPath: pcapPath, Label: "with-decoders", Engine: decode.EngineNative})
	if err != nil {
		t.Fatal(err)
	}
	if byReason := undecodedByReason(t, resDecoded.SessionID); len(byReason) != 0 {
		t.Fatalf("expected no undecoded rows when decoded, got %+v", byReason)
	}
	flows, err = st.ListFlows(ctx, resDecoded.SessionID)
	if err != nil || len(flows) != 2 {
		t.Fatalf("flows with decoders=%d (%+v) err=%v", len(flows), flows, err)
	}
	var wsFlowID string
	for _, f := range flows {
		if f.Protocol == "HTTP/1.1" {
			wsFlowID = f.Id
		}
	}
	if wsFlowID == "" {
		t.Fatalf("missing HTTP/1.1 WS flow in %+v", flows)
	}
	decodedMsgs, err := st.ListMessages(ctx, resDecoded.SessionID, wsFlowID)
	if err != nil || len(decodedMsgs) != 2 {
		t.Fatalf("reframed WS msgs=%+v err=%v", decodedMsgs, err)
	}
	if !bytes.Equal(decodedMsgs[0].Payload.GetInline(), append([]byte("D:"), initPayload...)) ||
		!bytes.Equal(decodedMsgs[0].Raw.GetInline(), initPayload) ||
		decodedMsgs[0].Payload.GetContentType() != "application/octet-stream" {
		t.Fatalf("WS msg 0 not reframed: %+v", decodedMsgs[0])
	}

	// 3. Failing decoders: TCP connection records decoder_failed alongside the errored Flow,
	//    and WS records the error on its Upgrade Flow.
	register(true)
	resFailed, err := Import(ctx, st, obj, Options{PcapPath: pcapPath, Label: "failing-decoders", Engine: decode.EngineNative})
	if err != nil {
		t.Fatal(err)
	}
	if byReason := undecodedByReason(t, resFailed.SessionID); len(byReason[decode.UndecodedDecoderFailed]) != 1 || len(byReason[decode.UndecodedUnparsed]) != 0 {
		t.Fatalf("expected 1 decoder_failed and 0 unparsed, got %+v", byReason)
	}
	flows, err = st.ListFlows(ctx, resFailed.SessionID)
	if err != nil || len(flows) != 2 {
		t.Fatalf("expected HTTP/1.1 WS flow + errored MAX flow, got flows=%+v err=%v", flows, err)
	}
	for _, f := range flows {
		if f.Error != "max: boom" {
			t.Fatalf("flow %s (%s) error = %q, want %q", f.Id, f.Protocol, f.Error, "max: boom")
		}
	}
}

func TestImportDefaultsToNativeEngine(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	p := newTestPcap(t)
	cli, srv := net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2)
	p.tcp(t, cli, srv, 41000, 9000, 100, []byte("UNRECOGNIZED_PROTO\x00\x01"))
	pcapPath := filepath.Join(t.TempDir(), "default-native.pcap")
	if err := os.WriteFile(pcapPath, p.buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	_ = decoders.ReplaceRemote(nil)
	// Empty Engine + invalid TsharkPath proves default import runs native in-process.
	res, err := Import(ctx, st, obj, Options{PcapPath: pcapPath, Label: "default-native", TsharkPath: "/nonexistent/tshark"})
	if err != nil {
		t.Fatalf("default Import failed: %v", err)
	}
	undecoded, err := st.ListUndecoded(ctx, res.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(undecoded) != 1 || undecoded[0].Reason != decode.UndecodedUnparsed {
		t.Fatalf("undecoded = %+v, want 1 unparsed record from native default", undecoded)
	}
}
