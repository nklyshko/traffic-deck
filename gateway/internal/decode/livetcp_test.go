package decode

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	gplayers "github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlsdecrypt"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlstest"
)

func installEchoDecoder(t *testing.T) {
	t.Helper()
	installPipelineDecoder(t, &trafficv1.DecoderDescriptor{Name: "echotest",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
		Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"svc.echo.test", "svc.echo.nflog", "fixture.echo.test", "svc.echo.pktap", "svc.echo.pktapng"}}}},
		func(decoders.ConnMeta) decoders.Session { return &echoSession{bufs: map[bool][]byte{}} })
}

type echoSession struct{ bufs map[bool][]byte }

func (s *echoSession) Close() error { return nil }
func (s *echoSession) Feed(turn decoders.Turn, _ string) ([]decoders.Message, error) {
	fromClient := turn.FromClient
	buf := append(s.bufs[fromClient], turn.Data...)
	var out []decoders.Message
	for len(buf) >= 2 {
		l := int(binary.BigEndian.Uint16(buf[:2]))
		if len(buf) < 2+l {
			break
		}
		out = append(out, decoders.Message{FromClient: fromClient,
			Fields:  map[string]string{"echo.op": "echo"},
			Payload: append([]byte(nil), buf[2:2+l]...)})
		buf = buf[2+l:]
	}
	s.bufs[fromClient] = buf
	return out, nil
}

func frameMsg(p []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)
}

// TestLiveDecodeEndToEnd runs a real TLS 1.3 exchange of the echo protocol over
// localhost, writes the wire bytes into a synthetic Ethernet/IPv4/TCP pcap, and runs
// LiveDecode over it (gopacket reassembly + Go TLS decryption + decoder), asserting
// the decoded messages match what was sent.
func TestLiveDecodeEndToEnd(t *testing.T) {
	installEchoDecoder(t)

	clientMsgs := [][]byte{[]byte("alpha"), []byte("beta"), []byte("gamma")}
	serverMsgs := [][]byte{[]byte("RESP-1"), bytes.Repeat([]byte("Z"), 40000)} // multi-record

	var clientApp, serverApp []byte
	for _, m := range clientMsgs {
		clientApp = append(clientApp, frameMsg(m)...)
	}
	for _, m := range serverMsgs {
		serverApp = append(serverApp, frameMsg(m)...)
	}

	c2s, s2c, keylog := tlstest.Exchange(t, "svc.echo.test", clientApp, serverApp)

	dir := t.TempDir()
	klPath := filepath.Join(dir, "key.log")
	if err := os.WriteFile(klPath, keylog, 0o644); err != nil {
		t.Fatal(err)
	}
	pcap := buildPcap(t, c2s, s2c)

	var mu sync.Mutex
	var flows []*Flow
	var got [][2]string // {direction, payload}
	err := liveDecodeFlows(bytes.NewReader(pcap), klPath,
		func(f *Flow, isNew bool) {
			if isNew {
				mu.Lock()
				flows = append(flows, f)
				mu.Unlock()
			}
		},
		func(m *Message) {
			mu.Lock()
			d := "S"
			if m.FromClient {
				d = "C"
			}
			got = append(got, [2]string{d, string(m.Payload)})
			mu.Unlock()
		})
	if err != nil {
		t.Fatalf("liveDecodeFlows: %v", err)
	}

	if len(flows) != 1 || flows[0].Protocol != "ECHOTEST" || flows[0].Authority != "svc.echo.test" {
		t.Fatalf("flow = %+v", flows)
	}
	// A raw/custom connection freezes its "duration" at the first server byte, so the
	// viewer's stopwatch stops instead of ticking for the connection's lifetime.
	if flows[0].DurationMicros == 0 {
		t.Errorf("custom flow duration not set (would tick forever in the viewer)")
	}
	want := [][2]string{
		{"C", "alpha"}, {"C", "beta"}, {"C", "gamma"},
		{"S", "RESP-1"}, {"S", string(serverMsgs[1])},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d messages, want %d: %+v", len(got), len(want), summarize(got))
	}
	for i := range want {
		if got[i][0] != want[i][0] || got[i][1] != want[i][1] {
			t.Fatalf("msg %d = {%s,%dB}, want {%s,%dB}", i, got[i][0], len(got[i][1]), want[i][0], len(want[i][1]))
		}
	}
}

func summarize(got [][2]string) []string {
	out := make([]string, len(got))
	for i, g := range got {
		out[i] = g[0]
	}
	return out
}

// buildPcap wraps the two directional byte streams into Ethernet/IPv4/TCP packets
// (segmented at ~1200 bytes) and writes a classic pcap. Client packets are emitted
// first so reassembly treats the connecting side as the client.
func buildPcap(t *testing.T, c2s, s2c []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := pcapgo.NewWriter(&out)
	if err := w.WriteFileHeader(65535, gplayers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	cli := net.IP{10, 0, 0, 1}
	srv := net.IP{10, 0, 0, 2}
	emit := func(payload []byte, src, dst net.IP, sport, dport gplayers.TCPPort, seq uint32) {
		for off := 0; off < len(payload); off += 1200 {
			end := off + 1200
			if end > len(payload) {
				end = len(payload)
			}
			seg := payload[off:end]
			eth := &gplayers.Ethernet{SrcMAC: net.HardwareAddr{1, 1, 1, 1, 1, 1}, DstMAC: net.HardwareAddr{2, 2, 2, 2, 2, 2}, EthernetType: gplayers.EthernetTypeIPv4}
			ip := &gplayers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: gplayers.IPProtocolTCP, SrcIP: src, DstIP: dst}
			tcp := &gplayers.TCP{SrcPort: sport, DstPort: dport, Seq: seq + uint32(off), ACK: true, PSH: true, Window: 65535}
			_ = tcp.SetNetworkLayerForChecksum(ip)
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
				eth, ip, tcp, gopacket.Payload(seg)); err != nil {
				t.Fatal(err)
			}
			data := buf.Bytes()
			if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(data), Length: len(data)}, data); err != nil {
				t.Fatal(err)
			}
		}
	}
	emit(c2s, cli, srv, 40000, 443, 1000)
	emit(s2c, srv, cli, 443, 40000, 5000)
	return out.Bytes()
}

// TestLiveDecodeNFLOG is the Android path: the same TLS 1.3 echo exchange wrapped in
// LINKTYPE_NFLOG records (as `tcpdump -i nflog:` produces), decoded by LiveDecode.
func TestLiveDecodeNFLOG(t *testing.T) {
	installEchoDecoder(t)
	clientApp := frameMsg([]byte("ping"))
	serverApp := append(frameMsg([]byte("pong")), frameMsg(bytes.Repeat([]byte("Q"), 20000))...)
	c2s, s2c, keylog := tlstest.Exchange(t, "svc.echo.nflog", clientApp, serverApp)

	dir := t.TempDir()
	klPath := filepath.Join(dir, "key.log")
	if err := os.WriteFile(klPath, keylog, 0o644); err != nil {
		t.Fatal(err)
	}

	var got [][2]string
	err := liveDecodeFlows(bytes.NewReader(buildNflogPcap(t, c2s, s2c)), klPath,
		func(*Flow, bool) {},
		func(m *Message) {
			d := "S"
			if m.FromClient {
				d = "C"
			}
			got = append(got, [2]string{d, string(m.Payload)})
		})
	if err != nil {
		t.Fatalf("liveDecodeFlows: %v", err)
	}
	want := [][2]string{{"C", "ping"}, {"S", "pong"}, {"S", string(bytes.Repeat([]byte("Q"), 20000))}}
	if len(got) != len(want) {
		t.Fatalf("got %d messages, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("msg %d = {%s,%dB}, want {%s,%dB}", i, got[i][0], len(got[i][1]), want[i][0], len(want[i][1]))
		}
	}
}

// TestLiveDecodePlaintextHTTP decodes a cleartext (non-TLS) HTTP/1.1 exchange straight
// off the pcap — the tshark-free path for plaintext traffic. The connection never begins
// with a TLS handshake, so it must be parsed as HTTP rather than dropped, and marked
// http:// / not-decrypted.
func TestLiveDecodePlaintextHTTP(t *testing.T) {
	req := []byte("GET /hello?x=1 HTTP/1.1\r\nHost: plain.example.com\r\n" +
		"User-Agent: probe/1\r\n\r\n")
	resp := []byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n" +
		"Content-Length: 9\r\n\r\nnot found")
	pcap := buildPcap(t, req, resp)

	var mu sync.Mutex
	latest := map[string]*Flow{}
	err := liveDecodeFlows(bytes.NewReader(pcap), "",
		func(f *Flow, _ bool) { mu.Lock(); snap := *f; latest[f.ID] = &snap; mu.Unlock() },
		func(*Message) {})
	if err != nil {
		t.Fatalf("liveDecodeFlows: %v", err)
	}

	// The HTTP parser runs in a goroutine that finishes draining after FlushAll closes the
	// stream; wait for the response to land.
	var f *Flow
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, x := range latest {
			if x.Status != 0 {
				f = x
			}
		}
		mu.Unlock()
		if f != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if f == nil {
		t.Fatal("no plaintext HTTP flow with a response decoded")
	}
	if f.Protocol != "HTTP/1.1" || f.Method != "GET" || f.Path != "/hello" || f.Query != "x=1" {
		t.Errorf("req: proto=%q method=%q path=%q query=%q", f.Protocol, f.Method, f.Path, f.Query)
	}
	if f.Authority != "plain.example.com" || f.Scheme != "http" || f.TLSDecrypted {
		t.Errorf("meta: authority=%q scheme=%q tls=%v; want plain.example.com/http/false",
			f.Authority, f.Scheme, f.TLSDecrypted)
	}
	if f.Status != 404 || string(f.ResponseBody) != "not found" {
		t.Errorf("resp: status=%d body=%q", f.Status, f.ResponseBody)
	}
	// The connection this rode on, numbered in first-seen order; this pcap has just the one.
	if f.ConnectionID != "0" {
		t.Errorf("tcp stream=%q, want %q (the first connection)", f.ConnectionID, "0")
	}
}

// TestSkippedFateNamesTheWayBack covers the diagnostic promise: nothing re-decodes a
// skipped connection on close, so the message must say it is gone — not defer it to a
// pass that will never run, nor to `redecode`, which re-runs only the custom-protocol
// decoders. A dropped connection names the import that can recover it; a partial loss,
// which nothing can recover, names nothing.
func TestSkippedFateNamesTheWayBack(t *testing.T) {
	for _, fate := range []string{skippedFate, partialFate} {
		if !strings.Contains(fate, "missing") && !strings.Contains(fate, "dropped") {
			t.Errorf("fate = %q, want it to say what is lost", fate)
		}
		if strings.Contains(fate, "on close") || strings.Contains(fate, "redecode") {
			t.Errorf("fate = %q, must not promise a recovery that won't happen", fate)
		}
	}
	if !strings.Contains(skippedFate, "import --engine tshark") {
		t.Errorf("skippedFate = %q, want the import that can recover it", skippedFate)
	}
	if strings.Contains(partialFate, "import") {
		t.Errorf("partialFate = %q offers a recovery for bytes the capture never had", partialFate)
	}
}

// TestLiveConnIDNumbersConnectionsInOrder covers the identity that makes HTTP/2
// multiplexing legible: connections are numbered in first-seen order (as tshark's
// tcp.stream index does), and a QUIC connection is namespaced so it can't be taken for
// a TCP one of the same number.
func TestLiveConnIDNumbersConnectionsInOrder(t *testing.T) {
	lt := &liveTCP{}
	for i, want := range []string{"0", "1", "2"} {
		if got := lt.connID(); got != want {
			t.Errorf("connID #%d = %q, want %q", i, got, want)
		}
	}
	if got := "quic:" + lt.connID(); got != "quic:3" {
		t.Errorf("quic conn id = %q, want %q", got, "quic:3")
	}
}

// TestLiveDecodePlaintextHTTPReset covers the TCP-reset failure signal: a request with
// no response whose connection ends in a RST is marked "connection reset (TCP RST)".
func TestLiveDecodePlaintextHTTPReset(t *testing.T) {
	req := []byte("GET /gone HTTP/1.1\r\nHost: plain.example.com\r\n\r\n")

	var out bytes.Buffer
	w := pcapgo.NewWriter(&out)
	if err := w.WriteFileHeader(65535, gplayers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	cli, srv := net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}
	writePkt := func(payload []byte, src, dst net.IP, sport, dport gplayers.TCPPort, seq uint32, rst bool) {
		eth := &gplayers.Ethernet{SrcMAC: net.HardwareAddr{1, 1, 1, 1, 1, 1}, DstMAC: net.HardwareAddr{2, 2, 2, 2, 2, 2}, EthernetType: gplayers.EthernetTypeIPv4}
		ip := &gplayers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: gplayers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		tcp := &gplayers.TCP{SrcPort: sport, DstPort: dport, Seq: seq, ACK: true, PSH: len(payload) > 0, RST: rst, Window: 65535}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
			eth, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Fatal(err)
		}
	}
	writePkt(req, cli, srv, 40000, 443, 1000, false) // client request
	writePkt(nil, srv, cli, 443, 40000, 5000, true)  // server RST, no response

	var mu sync.Mutex
	latest := map[string]*Flow{}
	if err := liveDecodeFlows(bytes.NewReader(out.Bytes()), "",
		func(f *Flow, _ bool) { mu.Lock(); snap := *f; latest[f.ID] = &snap; mu.Unlock() },
		func(*Message) {}); err != nil {
		t.Fatalf("liveDecodeFlows: %v", err)
	}

	var f *Flow
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, x := range latest {
			if x.Error != "" {
				f = x
			}
		}
		mu.Unlock()
		if f != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if f == nil {
		t.Fatal("no flow flagged with a reset error")
	}
	if f.Method != "GET" || f.Path != "/gone" || f.Status != 0 {
		t.Errorf("flow: method=%q path=%q status=%d", f.Method, f.Path, f.Status)
	}
	if f.Error != "connection reset (TCP RST)" {
		t.Errorf("error = %q, want connection reset (TCP RST)", f.Error)
	}
}

// TestClassifyPrefersHTTPOverHostCustomDecoder is the regression for the live-vs-batch
// gap: a host that matches a raw-TCP protocol decoder also serves plain HTTP/2 and HTTP/1.1
// on other connections. Those must classify as HTTP (and emit flows), not be committed to
// the protocol decoder — which would frame none of their bytes and drop the flow.
func TestClassifyPrefersHTTPOverHostCustomDecoder(t *testing.T) {
	installPipelineDecoder(t, &trafficv1.DecoderDescriptor{Name: "hostecho",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
		Match:     []*trafficv1.DecoderMatchRules{{IpPrefix: []string{"203.0.113.9"}}}},
		func(decoders.ConnMeta) decoders.Session { return &echoSession{bufs: map[bool][]byte{}} })
	newStream := func() *tcpStream {
		return &tcpStream{
			lt:         &liveTCP{onFlow: func(*Flow, bool) {}, onMsg: func(*Message) {}},
			serverHost: "203.0.113.9", // matches hostEchoDecoder by host
			serverPort: "443",
			clientAddr: "198.51.100.2:52000",
			conn:       tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), nil),
		}
	}

	// HTTP/2 preface on a protocol-decoder host → HTTP/2, not the protocol decoder.
	s := newStream()
	s.classify([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	if s.matched || !s.isH2 {
		t.Errorf("h2 preface: matched=%v isH2=%v isHTTP=%v; want isH2", s.matched, s.isH2, s.isHTTP)
	}
	s.h2Sess.close()

	// HTTP/1.1 request (e.g. a WebSocket upgrade) on a protocol-decoder host → HTTP/1.1.
	s = newStream()
	s.classify([]byte("GET /websocket HTTP/1.1\r\nHost: a\r\n\r\n"))
	if s.matched || !s.isHTTP {
		t.Errorf("h1 request: matched=%v isHTTP=%v; want isHTTP", s.matched, s.isHTTP)
	}
	s.httpSess.close()

	// Genuinely binary bytes (a raw custom-protocol frame) on that host → protocol decoder.
	s = newStream()
	s.classify([]byte{0x01, 0x00, 0x12, 0x00, 0xff})
	if !s.matched {
		t.Errorf("binary frame: matched=%v; want matched (protocol decoder)", s.matched)
	}
	// The custom flow must carry a timestamp, or it persists with time 0 and sorts to the
	// top of the flows list with a blank time column.
	if s.flow == nil || s.flow.TSUnixMicros == 0 {
		t.Errorf("custom flow timestamp not set: %+v", s.flow)
	}
}

// buildNflogPcap wraps the directional streams in IPv4/TCP packets inside NFLOG records
// (no Ethernet), as the Android per-app capture produces.
func buildNflogPcap(t *testing.T, c2s, s2c []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := pcapgo.NewWriter(&out)
	if err := w.WriteFileHeader(65535, linkTypeNFLOG); err != nil {
		t.Fatal(err)
	}
	cli := net.IP{10, 0, 0, 1}
	srv := net.IP{10, 0, 0, 2}
	emit := func(payload []byte, src, dst net.IP, sport, dport gplayers.TCPPort, seq uint32) {
		for off := 0; off < len(payload); off += 1200 {
			end := off + 1200
			if end > len(payload) {
				end = len(payload)
			}
			ip := &gplayers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: gplayers.IPProtocolTCP, SrcIP: src, DstIP: dst}
			tcp := &gplayers.TCP{SrcPort: sport, DstPort: dport, Seq: seq + uint32(off), ACK: true, PSH: true, Window: 65535}
			_ = tcp.SetNetworkLayerForChecksum(ip)
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
				ip, tcp, gopacket.Payload(payload[off:end])); err != nil {
				t.Fatal(err)
			}
			rec := nflogWrap(buf.Bytes())
			if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(rec), Length: len(rec)}, rec); err != nil {
				t.Fatal(err)
			}
		}
	}
	emit(c2s, cli, srv, 40000, 443, 1000)
	emit(s2c, srv, cli, 443, 40000, 5000)
	return out.Bytes()
}

// nflogWrap builds one NFLOG record (AF_INET) carrying ipPacket as NFULA_PAYLOAD.
func nflogWrap(ipPacket []byte) []byte {
	rec := []byte{2, 0, 0, 0} // family=AF_INET, version=0, resource_id=0
	tlv := make([]byte, 4)
	binary.LittleEndian.PutUint16(tlv[0:2], uint16(4+len(ipPacket)))
	binary.LittleEndian.PutUint16(tlv[2:4], 9) // NFULA_PAYLOAD
	rec = append(rec, tlv...)
	rec = append(rec, ipPacket...)
	for len(rec)%4 != 0 { // 4-byte align
		rec = append(rec, 0)
	}
	return rec
}

// TestLiveDecodePKTAP is the macOS per-process path: the same TLS 1.3 echo exchange
// wrapped in LINKTYPE_PKTAP records (as `tcpdump -i pktap,en0 -Q 'proc = "…"'` produces),
// decoded by LiveDecode.
func TestLiveDecodePKTAP(t *testing.T) {
	installEchoDecoder(t)
	clientApp := frameMsg([]byte("ping"))
	serverApp := append(frameMsg([]byte("pong")), frameMsg(bytes.Repeat([]byte("Q"), 20000))...)
	c2s, s2c, keylog := tlstest.Exchange(t, "svc.echo.pktap", clientApp, serverApp)

	dir := t.TempDir()
	klPath := filepath.Join(dir, "key.log")
	if err := os.WriteFile(klPath, keylog, 0o644); err != nil {
		t.Fatal(err)
	}

	var got [][2]string
	err := liveDecodeFlows(bytes.NewReader(buildPktapPcap(t, c2s, s2c)), klPath,
		func(*Flow, bool) {},
		func(m *Message) {
			d := "S"
			if m.FromClient {
				d = "C"
			}
			got = append(got, [2]string{d, string(m.Payload)})
		})
	if err != nil {
		t.Fatalf("liveDecodeFlows: %v", err)
	}
	want := [][2]string{{"C", "ping"}, {"S", "pong"}, {"S", string(bytes.Repeat([]byte("Q"), 20000))}}
	if len(got) != len(want) {
		t.Fatalf("got %d messages, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("msg %d = {%s,%dB}, want {%s,%dB}", i, got[i][0], len(got[i][1]), want[i][0], len(want[i][1]))
		}
	}
}

// buildPktapPcap wraps the Ethernet frames of buildPcap in pktap_headers and declares the
// file as LINKTYPE_PKTAP. pcapgo cannot write that header itself — WriteFileHeader takes a
// layers.LinkType (uint8), and 258 does not fit — which is the whole reason the decoder
// reads the raw link type instead of trusting the reader's. So the file header is written
// as Ethernet and its link-type field overwritten in place, exactly as tcpdump emits it.
func buildPktapPcap(t *testing.T, c2s, s2c []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := pcapgo.NewWriter(&out)
	if err := w.WriteFileHeader(65535, gplayers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	cli := net.IP{10, 0, 0, 1}
	srv := net.IP{10, 0, 0, 2}
	emit := func(payload []byte, src, dst net.IP, sport, dport gplayers.TCPPort, seq uint32) {
		for off := 0; off < len(payload); off += 1200 {
			end := off + 1200
			if end > len(payload) {
				end = len(payload)
			}
			eth := &gplayers.Ethernet{SrcMAC: net.HardwareAddr{1, 1, 1, 1, 1, 1}, DstMAC: net.HardwareAddr{2, 2, 2, 2, 2, 2}, EthernetType: gplayers.EthernetTypeIPv4}
			ip := &gplayers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: gplayers.IPProtocolTCP, SrcIP: src, DstIP: dst}
			tcp := &gplayers.TCP{SrcPort: sport, DstPort: dport, Seq: seq + uint32(off), ACK: true, PSH: true, Window: 65535}
			_ = tcp.SetNetworkLayerForChecksum(ip)
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
				eth, ip, tcp, gopacket.Payload(payload[off:end])); err != nil {
				t.Fatal(err)
			}
			rec := pktapWrap(buf.Bytes())
			if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(rec), Length: len(rec)}, rec); err != nil {
				t.Fatal(err)
			}
		}
	}
	emit(c2s, cli, srv, 40000, 443, 1000)
	emit(s2c, srv, cli, 443, 40000, 5000)

	b := out.Bytes()
	binary.LittleEndian.PutUint32(b[20:24], linkTypePKTAP) // the field pcapgo narrowed
	return b
}

// pktapWrap prefixes an Ethernet frame with a pktap_header: pth_length, pth_type_next,
// pth_dlt, then the process metadata the real capture filtered on (pth_ifname at 12,
// pth_pid at 108, pth_comm at 112) — carried here at full size so the decoder is exercised
// against a header longer than the 12 bytes it actually reads.
func pktapWrap(frame []byte) []byte {
	const hdrLen = 156 // sizeof(struct pktap_header) as macOS writes it
	hdr := make([]byte, hdrLen)
	binary.LittleEndian.PutUint32(hdr[0:4], hdrLen)
	binary.LittleEndian.PutUint32(hdr[4:8], 1) // PTH_TYPE_PACKET
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(gplayers.LinkTypeEthernet))
	copy(hdr[12:], "en0")
	binary.LittleEndian.PutUint32(hdr[108:112], 1166)
	copy(hdr[112:], "Google Chrome He")
	return append(hdr, frame...)
}

// TestLiveDecodePKTAPNg is what the macOS per-process source actually produces:
// pcap-**ng** carrying DLT_PKTAP. tcpdump(1) gives no choice — the metadata filter the
// capture relies on "is meaningful only with capture files in the Pcap-ng file format or
// for interfaces supporting the PKTAP data link type" — so this format is the live path,
// and the classic-pcap case above is only for imported files.
func TestLiveDecodePKTAPNg(t *testing.T) {
	installEchoDecoder(t)
	clientApp := frameMsg([]byte("ping"))
	serverApp := append(frameMsg([]byte("pong")), frameMsg(bytes.Repeat([]byte("Q"), 20000))...)
	c2s, s2c, keylog := tlstest.Exchange(t, "svc.echo.pktapng", clientApp, serverApp)

	dir := t.TempDir()
	klPath := filepath.Join(dir, "key.log")
	if err := os.WriteFile(klPath, keylog, 0o644); err != nil {
		t.Fatal(err)
	}

	var got [][2]string
	err := liveDecodeFlows(bytes.NewReader(buildPktapNgPcap(t, c2s, s2c)), klPath,
		func(*Flow, bool) {},
		func(m *Message) {
			d := "S"
			if m.FromClient {
				d = "C"
			}
			got = append(got, [2]string{d, string(m.Payload)})
		})
	if err != nil {
		t.Fatalf("liveDecodeFlows: %v", err)
	}
	want := [][2]string{{"C", "ping"}, {"S", "pong"}, {"S", string(bytes.Repeat([]byte("Q"), 20000))}}
	if len(got) != len(want) {
		t.Fatalf("got %d messages, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("msg %d = {%s,%dB}, want {%s,%dB}", i, got[i][0], len(got[i][1]), want[i][0], len(want[i][1]))
		}
	}
}

// buildPktapNgPcap writes the pktap-wrapped frames as pcap-ng declaring DLT_PKTAP. pcapgo's
// NgWriter cannot declare it either (NgInterface.LinkType is a layers.LinkType, a uint8),
// so the IDB's LinkType field is patched in place afterwards — which is exactly the
// narrowing pcapngLinkType exists to see past.
func buildPktapNgPcap(t *testing.T, c2s, s2c []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := pcapgo.NewNgWriter(&out, gplayers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	cli := net.IP{10, 0, 0, 1}
	srv := net.IP{10, 0, 0, 2}
	emit := func(payload []byte, src, dst net.IP, sport, dport gplayers.TCPPort, seq uint32) {
		for off := 0; off < len(payload); off += 1200 {
			end := off + 1200
			if end > len(payload) {
				end = len(payload)
			}
			eth := &gplayers.Ethernet{SrcMAC: net.HardwareAddr{1, 1, 1, 1, 1, 1}, DstMAC: net.HardwareAddr{2, 2, 2, 2, 2, 2}, EthernetType: gplayers.EthernetTypeIPv4}
			ip := &gplayers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: gplayers.IPProtocolTCP, SrcIP: src, DstIP: dst}
			tcp := &gplayers.TCP{SrcPort: sport, DstPort: dport, Seq: seq + uint32(off), ACK: true, PSH: true, Window: 65535}
			_ = tcp.SetNetworkLayerForChecksum(ip)
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
				eth, ip, tcp, gopacket.Payload(payload[off:end])); err != nil {
				t.Fatal(err)
			}
			rec := pktapWrap(buf.Bytes())
			if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(rec), Length: len(rec)}, rec); err != nil {
				t.Fatal(err)
			}
		}
	}
	emit(c2s, cli, srv, 40000, 443, 1000)
	emit(s2c, srv, cli, 443, 40000, 5000)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}

	b := out.Bytes()
	// Patch the first IDB's LinkType (uint16 after its type+length) to DLT_PKTAP, the way
	// tcpdump writes it. The SHB's total length says where that block starts.
	shbLen := binary.LittleEndian.Uint32(b[4:8])
	if binary.LittleEndian.Uint32(b[shbLen:shbLen+4]) != 1 {
		t.Fatalf("second block is not an IDB")
	}
	binary.LittleEndian.PutUint16(b[shbLen+8:shbLen+10], uint16(linkTypePKTAP))
	return b
}

// liveDecodeFlows is LiveDecode without the undecoded-connection index, which most tests
// here do not look at.
func liveDecodeFlows(r io.Reader, keylogPath string, onFlow func(*Flow, bool), onMsg func(*Message)) error {
	return LiveDecode(r, keylogPath, Sinks{OnFlow: onFlow, OnMsg: onMsg})
}

func TestFragmentedTLSHandshakeNeverReachesProtocolDecoder(t *testing.T) {
	c2s, s2c, keylogBytes := tlstest.Exchange(t, "svc.tls.test", []byte("SECRET_CLIENT"), []byte("SECRET_SERVER"))
	if len(c2s) < 6 || c2s[0] != 0x16 || c2s[1] != 0x03 {
		t.Fatalf("unexpected TLS ClientHello prefix: %x", c2s[:min(len(c2s), 6)])
	}

	makeStream := func(kl *tlsdecrypt.Keylog, msgs *[]*Message, failures *[]*UndecodedConn) *tcpStream {
		lt := &liveTCP{
			onFlow:      func(*Flow, bool) {},
			onMsg:       func(m *Message) { *msgs = append(*msgs, m) },
			onUndecoded: func(u *UndecodedConn) { *failures = append(*failures, u) },
		}
		s := &tcpStream{
			lt:         lt,
			connID:     "21",
			serverHost: "192.0.2.44",
			serverPort: "443",
			clientAddr: "192.0.2.1:1234",
			httpFlows:  new(atomic.Int32),
		}
		s.conn = tlsdecrypt.NewConn(kl, s.onApp)
		return s
	}

	// Unkeyed TLS split at every record-header byte boundary (1..5) and byte-by-byte:
	// encrypted bytes must never reach a port-only protocol decoder.
	for _, split := range []int{1, 2, 3, 4, 5, -1} {
		name := "byte-by-byte"
		if split > 0 {
			name = "split-" + string(rune('0'+split))
		}
		t.Run("unkeyed/"+name, func(t *testing.T) {
			calls, opens := 0, 0
			d := &trafficv1.DecoderDescriptor{
				Name:      "port443",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{443}, NeedsRpc: true}},
			}
			if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
				Descriptor: d,
				MatchRPC:   func(decoders.ConnMeta) bool { calls++; return true },
				NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} },
			}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { decoders.ReplaceRemote(nil) })

			var msgs []*Message
			var failures []*UndecodedConn
			s := makeStream(tlsdecrypt.NewKeylog(""), &msgs, &failures)
			ts := time.Unix(1700000100, 0)
			if split < 0 {
				for i := 0; i < 5; i++ {
					s.reassembled(true, c2s[i:i+1], ts)
				}
				s.reassembled(true, c2s[5:], ts)
			} else {
				s.reassembled(true, c2s[:split], ts)
				s.reassembled(true, c2s[split:], ts)
			}
			s.reassembled(false, s2c, ts)
			s.ReassemblyComplete(nil)
			s.lt.wg.Wait()

			if calls != 0 || opens != 0 || s.matched {
				t.Fatalf("fragmented TLS reached protocol decoder: calls=%d opens=%d matched=%v", calls, opens, s.matched)
			}
			if s.transport.kind != transportTLS {
				t.Fatalf("stream misclassified: transport=%v", s.transport.kind)
			}
			if len(failures) != 1 || failures[0].Reason != UndecodedNoKey {
				t.Fatalf("failures = %+v, want 1 UndecodedNoKey", failures)
			}
		})
	}

	// Keyed TLS split after the first byte (0x16) still decrypts and hands only
	// plaintext application data to the protocol decoder.
	t.Run("keyed/split-1", func(t *testing.T) {
		var sess *pipelineSession
		d := &trafficv1.DecoderDescriptor{
			Name:      "port443",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{443}}},
		}
		installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session {
			sess = &pipelineSession{}
			return sess
		})
		kl := tlsdecrypt.NewKeylog("")
		kl.AddBytes(keylogBytes)
		var msgs []*Message
		var failures []*UndecodedConn
		s := makeStream(kl, &msgs, &failures)
		ts := time.Unix(1700000100, 0)
		s.reassembled(true, c2s[:1], ts)
		s.reassembled(true, c2s[1:], ts)
		s.reassembled(false, s2c, ts)
		s.ReassemblyComplete(nil)
		s.lt.wg.Wait()

		if sess == nil || len(sess.turns) == 0 {
			t.Fatal("keyed fragmented TLS did not reach protocol decoder with plaintext")
		}
		var clientPlain []byte
		for _, turn := range sess.turns {
			if turn.FromClient {
				clientPlain = append(clientPlain, turn.Data...)
			}
		}
		if string(clientPlain) != "SECRET_CLIENT" {
			t.Fatalf("client plaintext = %q, want %q", clientPlain, "SECRET_CLIENT")
		}
	})

	// Single 0x16 byte followed by EOF and fragmented midstream TLS (0x17 then 0x03...)
	// must never reach a protocol decoder.
	for _, tc := range []struct {
		name   string
		chunks [][]byte
	}{
		{"single-0x16-eof", [][]byte{{0x16}}},
		{"midstream-tls-split-1", [][]byte{{0x17}, {0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, opens := 0, 0
			d := &trafficv1.DecoderDescriptor{
				Name:      "port443",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{443}, NeedsRpc: true}},
			}
			if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
				Descriptor: d,
				MatchRPC:   func(decoders.ConnMeta) bool { calls++; return true },
				NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} },
			}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { decoders.ReplaceRemote(nil) })

			var msgs []*Message
			var failures []*UndecodedConn
			s := makeStream(tlsdecrypt.NewKeylog(""), &msgs, &failures)
			ts := time.Unix(1700000100, 0)
			for _, c := range tc.chunks {
				s.reassembled(true, c, ts)
			}
			s.ReassemblyComplete(nil)
			s.lt.wg.Wait()

			if calls != 0 || opens != 0 || s.matched {
				t.Fatalf("%s reached protocol decoder: calls=%d opens=%d", tc.name, calls, opens)
			}
		})
	}

	// Non-TLS binary protocol starting with 0x16 followed by non-0x03 still delivers all bytes.
	t.Run("non-tls-0x16-binary", func(t *testing.T) {
		var sess *pipelineSession
		d := &trafficv1.DecoderDescriptor{
			Name:      "port443",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{443}}},
		}
		installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session {
			sess = &pipelineSession{}
			return sess
		})
		var msgs []*Message
		var failures []*UndecodedConn
		s := makeStream(tlsdecrypt.NewKeylog(""), &msgs, &failures)
		ts := time.Unix(1700000100, 0)
		s.reassembled(true, []byte{0x16}, ts)
		s.reassembled(true, []byte{0x99, 0x01, 0x02}, ts)
		s.ReassemblyComplete(nil)
		s.lt.wg.Wait()

		if sess == nil {
			t.Fatal("non-TLS 0x16 binary protocol did not match protocol decoder")
		}
		var got []byte
		for _, turn := range sess.turns {
			got = append(got, turn.Data...)
		}
		if !bytes.Equal(got, []byte{0x16, 0x99, 0x01, 0x02}) {
			t.Fatalf("got %x, want 16990102", got)
		}
	})
}

func TestFragmentedTLSHandshakeAfterTunnelNeverReachesProtocolDecoder(t *testing.T) {
	c2s, s2c, _ := tlstest.Exchange(t, "svc.tunnel.test", []byte("TUNNEL_CLIENT"), []byte("TUNNEL_SERVER"))
	ts := time.Unix(1700000200, 0)

	socks5Req := []byte{
		0x05, 0x01, 0x00, 0x03, byte(len("svc.tunnel.test")),
	}
	socks5Req = append(socks5Req, []byte("svc.tunnel.test")...)
	socks5Req = append(socks5Req, 0x01, 0xbb) // port 443
	socks5Rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb}

	cases := []struct {
		name   string
		chunks []tunnelChunk
	}{
		{
			name: "HTTP-CONNECT-split-1",
			chunks: []tunnelChunk{
				{true, []byte("CONNECT svc.tunnel.test:443 HTTP/1.1\r\nHost: svc.tunnel.test:443\r\n\r\n"), ts},
				{false, []byte("HTTP/1.1 200 Connection Established\r\n\r\n"), ts},
				{true, c2s[:1], ts},
				{true, c2s[1:], ts},
				{false, s2c, ts},
			},
		},
		{
			name: "HTTP-CONNECT-fragmented-request-line",
			chunks: []tunnelChunk{
				{true, []byte("CONNECT svc.tunnel.test:443"), ts},
				{true, []byte(" HTTP/1.1\r\nHost: svc.tunnel.test:443\r\n\r\n"), ts},
				{false, []byte("HTTP/1.1 200 Connection Established\r\n\r\n"), ts},
				{true, c2s, ts},
				{false, s2c, ts},
			},
		},
		{
			name: "HTTP-CONNECT-fragmented-method",
			chunks: []tunnelChunk{
				{true, []byte("CON"), ts},
				{true, []byte("NECT svc.tunnel.test:443"), ts},
				{true, []byte(" HTTP/1.1\r\nHost: svc.tunnel.test:443\r\n\r\n"), ts},
				{false, []byte("HTTP/1.1 200 Connection Established\r\n\r\n"), ts},
				{true, c2s, ts},
				{false, s2c, ts},
			},
		},
		{
			name: "HTTP-CONNECT-piggybacked-0x16",
			chunks: []tunnelChunk{
				{true, append([]byte("CONNECT svc.tunnel.test:443 HTTP/1.1\r\nHost: svc.tunnel.test:443\r\n\r\n"), c2s[:1]...), ts},
				{false, []byte("HTTP/1.1 200 Connection Established\r\n\r\n"), ts},
				{true, c2s[1:], ts},
				{false, s2c, ts},
			},
		},
		{
			name: "SOCKS5-split-1",
			chunks: []tunnelChunk{
				{true, []byte{0x05, 0x01, 0x00}, ts},
				{false, []byte{0x05, 0x00}, ts},
				{true, socks5Req, ts},
				{false, socks5Rep, ts},
				{true, c2s[:1], ts},
				{true, c2s[1:], ts},
				{false, s2c, ts},
			},
		},
		{
			name: "SOCKS5-piggybacked-0x16",
			chunks: []tunnelChunk{
				{true, []byte{0x05, 0x01, 0x00}, ts},
				{false, []byte{0x05, 0x00}, ts},
				{true, append(append([]byte(nil), socks5Req...), c2s[:1]...), ts},
				{false, socks5Rep, ts},
				{true, c2s[1:], ts},
				{false, s2c, ts},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls, opens := 0, 0
			d := &trafficv1.DecoderDescriptor{
				Name:      "port443",
				Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
				Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{443}, NeedsRpc: true}},
			}
			if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
				Descriptor: d,
				MatchRPC:   func(decoders.ConnMeta) bool { calls++; return true },
				NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} },
			}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { decoders.ReplaceRemote(nil) })

			var failures []*UndecodedConn
			lt := &liveTCP{
				onFlow:      func(*Flow, bool) {},
				onMsg:       func(*Message) {},
				onUndecoded: func(u *UndecodedConn) { failures = append(failures, u) },
			}
			s := &tcpStream{
				lt:         lt,
				connID:     "22",
				serverHost: "10.0.0.9",
				serverPort: "8080",
				clientAddr: "10.0.0.1:55000",
				httpFlows:  new(atomic.Int32),
			}
			s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)
			for _, c := range tc.chunks {
				s.reassembled(c.fromClient, c.data, c.ts)
			}
			s.ReassemblyComplete(nil)
			s.lt.wg.Wait()

			if calls != 0 || opens != 0 || s.matched {
				t.Fatalf("tunnelled fragmented TLS reached protocol decoder: calls=%d opens=%d matched=%v", calls, opens, s.matched)
			}
			if s.transport.kind != transportTLS {
				t.Fatalf("tunnelled stream misclassified: transport=%v", s.transport.kind)
			}
			if len(failures) != 1 || failures[0].Reason != UndecodedNoKey {
				t.Fatalf("failures = %+v, want 1 UndecodedNoKey", failures)
			}
		})
	}
}

func TestFragmentedConnectLookalikeFallsBackToCleartext(t *testing.T) {
	ts := time.Unix(1700000300, 0)

	t.Run("custom_protocol_starting_with_CON", func(t *testing.T) {
		sess := &pipelineSession{}
		d := &trafficv1.DecoderDescriptor{
			Name:      "conflict-proto",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match: []*trafficv1.DecoderMatchRules{{
				Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("CONFLICT\x00")}},
			}},
		}
		if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
			Descriptor: d,
			NewSession: func(decoders.ConnMeta) decoders.Session { return sess },
		}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { decoders.ReplaceRemote(nil) })

		var msgs []*Message
		lt := &liveTCP{
			onFlow:      func(*Flow, bool) {},
			onMsg:       func(m *Message) { msgs = append(msgs, m) },
			onUndecoded: func(*UndecodedConn) {},
		}
		s := &tcpStream{
			lt:         lt,
			connID:     "23",
			serverHost: "10.0.0.9",
			serverPort: "9000",
			clientAddr: "10.0.0.1:55001",
			httpFlows:  new(atomic.Int32),
		}
		s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)
		s.reassembled(true, []byte("CON"), ts)
		s.reassembled(true, []byte("FLICT\x00payload"), ts.Add(time.Millisecond))
		s.ReassemblyComplete(nil)
		s.lt.wg.Wait()

		if !s.matched || s.inConnect {
			t.Fatalf("expected custom protocol match without CONNECT: matched=%v inConnect=%v", s.matched, s.inConnect)
		}
		var got bytes.Buffer
		for _, turn := range sess.turns {
			got.Write(turn.Data)
		}
		if got.String() != "CONFLICT\x00payload" {
			t.Fatalf("decoder received %q, want %q", got.String(), "CONFLICT\x00payload")
		}
	})

	t.Run("eof_on_incomplete_connect_prefix_flushes_cleanly", func(t *testing.T) {
		var undec []*UndecodedConn
		lt := &liveTCP{
			onFlow:      func(*Flow, bool) {},
			onMsg:       func(*Message) {},
			onUndecoded: func(u *UndecodedConn) { undec = append(undec, u) },
		}
		s := &tcpStream{
			lt:         lt,
			connID:     "24",
			serverHost: "10.0.0.9",
			serverPort: "8080",
			clientAddr: "10.0.0.1:55002",
			httpFlows:  new(atomic.Int32),
		}
		s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)
		s.reassembled(true, []byte("CONNECT api.example:443"), ts)
		s.ReassemblyComplete(nil)
		s.lt.wg.Wait()

		if s.connectPending || s.inConnect {
			t.Fatalf("connect peek not flushed on EOF: pending=%v inConnect=%v", s.connectPending, s.inConnect)
		}
		if len(undec) != 1 || undec[0].Reason != UndecodedUnparsed {
			t.Fatalf("undecoded = %+v, want 1 UndecodedUnparsed", undec)
		}
	})
}

type bufferingSession struct{ closes int }

func (*bufferingSession) Feed(decoders.Turn, string) ([]decoders.Message, error) { return nil, nil }
func (b *bufferingSession) Close() error                                         { b.closes++; return nil }

func TestLiveCustomZeroMessagesPublishesRawFlow(t *testing.T) {
	sess := &bufferingSession{}
	d := &trafficv1.DecoderDescriptor{
		Name:      "partial",
		Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
		Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{9000}}},
	}
	installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session { return sess })

	var flows []*Flow
	var isNew []bool
	var msgs []*Message
	var undecoded []*UndecodedConn
	lt := &liveTCP{
		onFlow:      func(f *Flow, created bool) { flows = append(flows, f); isNew = append(isNew, created) },
		onMsg:       func(m *Message) { msgs = append(msgs, m) },
		onUndecoded: func(u *UndecodedConn) { undecoded = append(undecoded, u) },
	}
	s := &tcpStream{
		lt:         lt,
		connID:     "30",
		serverHost: "10.0.0.2",
		serverPort: "9000",
		clientAddr: "10.0.0.1:54321",
		httpFlows:  new(atomic.Int32),
	}
	s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)

	ts := time.Unix(1700000000, 0)
	clientBytes := []byte{0x00, 0x01, 0x02, 0x03}
	serverBytes := []byte{0x04, 0x05}
	s.reassembled(true, clientBytes, ts)
	s.reassembled(false, serverBytes, ts.Add(time.Millisecond))
	s.ReassemblyComplete(nil)
	s.lt.wg.Wait()

	if !s.matched || sess.closes != 1 {
		t.Fatalf("matched=%v closes=%d, want true/1", s.matched, sess.closes)
	}
	if len(msgs) != 0 || len(undecoded) != 0 {
		t.Fatalf("msgs=%d undecoded=%+v, want 0/0", len(msgs), undecoded)
	}
	if len(flows) != 2 || !isNew[0] || isNew[1] {
		t.Fatalf("onFlow calls = %d isNew=%v, want 2 [true false]", len(flows), isNew)
	}
	f := flows[0]
	if f.Protocol != "PARTIAL" || f.MessageCount != 0 || !f.BodyDone || f.Error != "" {
		t.Fatalf("flow = %+v", f)
	}
	if string(f.RequestBody) != string(clientBytes) || string(f.ResponseBody) != string(serverBytes) {
		t.Fatalf("bodies req=%x resp=%x, want %x/%x", f.RequestBody, f.ResponseBody, clientBytes, serverBytes)
	}
}

func TestServerFirstTLSCiphertextBlockedFromDecoders(t *testing.T) {
	pad := func(prefix []byte, total int) []byte {
		out := make([]byte, total)
		copy(out, prefix)
		return out
	}
	replay := func(connID, serverPort string, lt *liveTCP, chunks [][]byte, clientAfter int, clientChunk []byte) *tcpStream {
		s := &tcpStream{
			lt:         lt,
			connID:     connID,
			serverHost: "10.0.0.2",
			serverPort: serverPort,
			clientAddr: "10.0.0.1:54321",
			httpFlows:  new(atomic.Int32),
		}
		s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)
		if clientChunk == nil {
			clientChunk = []byte{0, 0xaa}
		}

		ts := time.Unix(1700000000, 0)
		for i, chunk := range chunks {
			s.reassembled(false, chunk, ts)
			if clientAfter > 0 && i+1 == clientAfter {
				s.reassembled(true, clientChunk, ts)
			}
		}
		s.ReassemblyComplete(nil)
		s.lt.wg.Wait()
		return s
	}

	t.Run("buffered TLS never reaches decoder", func(t *testing.T) {
		cases := []struct {
			name        string
			chunks      [][]byte
			clientAfter int
		}{
			{
				name:        "server record then mid-record client bytes",
				chunks:      [][]byte{pad([]byte{0x17, 3, 3, 0, 32}, 37)},
				clientAfter: 1,
			},
			{
				name:        "client bytes interrupt fragmented server header",
				chunks:      [][]byte{{0x17}, {3, 3, 0, 2, 1, 2}},
				clientAfter: 1,
			},
			{
				name:   "eof application data",
				chunks: [][]byte{{0x17, 0x03, 0x03, 0x00, 0x20, 0xaa, 0xbb, 0xcc}},
			},
			{
				name:   "eof fragmented prefix",
				chunks: [][]byte{{0x17}, {0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}},
			},
			{
				name:   "eof byte3 collides with HTTP2 SETTINGS",
				chunks: [][]byte{{0x17, 0x03, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}},
			},
			{
				name: "peek limit multi-chunk",
				chunks: [][]byte{
					{0x17, 0x03, 0x03, 0x00, 0x20},
					pad([]byte{0xaa}, decoders.MaxPeek),
				},
			},
			{
				name:   "peek limit single chunk",
				chunks: [][]byte{pad([]byte{0x17, 0x03, 0x03, 0x00, 0x20}, decoders.MaxPeek)},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				calls, opens := 0, 0
				d := &trafficv1.DecoderDescriptor{
					Name:      "port443",
					Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
					Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{443}, NeedsRpc: true}},
				}
				if err := decoders.ReplaceRemote([]decoders.RemoteRegistration{{
					Descriptor: d,
					MatchRPC:   func(decoders.ConnMeta) bool { calls++; return true },
					NewSession: func(decoders.ConnMeta) decoders.Session { opens++; return &pipelineSession{} },
				}}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { decoders.ReplaceRemote(nil) })

				var flows int
				var undecoded []*UndecodedConn
				lt := &liveTCP{
					onFlow:      func(*Flow, bool) { flows++ },
					onMsg:       func(*Message) {},
					onUndecoded: func(u *UndecodedConn) { undecoded = append(undecoded, u) },
				}
				s := replay("31", "443", lt, tc.chunks, tc.clientAfter, nil)

				if calls != 0 || opens != 0 || s.matched || s.isHTTP || s.isH2 || flows != 0 {
					t.Fatalf("ciphertext reached decoder or native parser: calls=%d opens=%d matched=%v h1=%v h2=%v flows=%d",
						calls, opens, s.matched, s.isHTTP, s.isH2, flows)
				}
				if len(undecoded) != 1 || undecoded[0].Reason != UndecodedHandshake {
					t.Fatalf("undecoded = %+v, want 1 UndecodedHandshake", undecoded)
				}
			})
		}
	})

	t.Run("server-first plaintext still reaches decoder", func(t *testing.T) {
		cases := []struct {
			name        string
			chunks      [][]byte
			clientAfter int
			clientChunk []byte
		}{
			{
				name:   "eof banner",
				chunks: [][]byte{[]byte("220 banner.example ready\r\n")},
			},
			{
				name:   "eof non-TLS binary 0x17 0x01",
				chunks: [][]byte{{0x17, 0x01, 0x00, 0x04, 'p', 'i', 'n', 'g'}},
			},
			{
				name:        "eof incomplete 4-byte TLS prefix with client binary",
				chunks:      [][]byte{{0x17, 0x03, 0x03, 0x00}},
				clientAfter: 1,
			},
			{
				name:        "peek limit incomplete 4-byte TLS prefix with client binary",
				chunks:      [][]byte{{0x17, 0x03, 0x03, 0x00}},
				clientAfter: 1,
				clientChunk: pad([]byte{0x00, 0xaa}, decoders.MaxPeek),
			},
			{
				name:   "peek limit plaintext",
				chunks: [][]byte{pad([]byte("BANNER:"), decoders.MaxPeek)},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				d := &trafficv1.DecoderDescriptor{
					Name:      "banner",
					Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
					Match:     []*trafficv1.DecoderMatchRules{{Port: []uint32{9000}}},
				}
				installPipelineDecoder(t, d, func(decoders.ConnMeta) decoders.Session { return &pipelineSession{} })

				var msgs []*Message
				var undecoded []*UndecodedConn
				lt := &liveTCP{
					onFlow:      func(*Flow, bool) {},
					onMsg:       func(m *Message) { msgs = append(msgs, m) },
					onUndecoded: func(u *UndecodedConn) { undecoded = append(undecoded, u) },
				}
				s := replay("32", "9000", lt, tc.chunks, tc.clientAfter, tc.clientChunk)

				if !s.matched || len(msgs) == 0 || len(undecoded) != 0 {
					t.Fatalf("matched=%v msgs=%d undecoded=%+v, want matched with messages and 0 undecoded",
						s.matched, len(msgs), undecoded)
				}
			})
		}
	})
}

func TestConnectPeekCapFlushesOversizedPrefix(t *testing.T) {
	ts := time.Unix(1700000300, 0)
	lt := &liveTCP{onFlow: func(*Flow, bool) {}, onMsg: func(*Message) {}, onUndecoded: func(*UndecodedConn) {}}
	s := &tcpStream{
		lt: lt, connID: "40", serverHost: "10.0.0.9", serverPort: "8080",
		clientAddr: "10.0.0.1:55040", httpFlows: new(atomic.Int32),
	}
	s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)
	s.reassembled(true, []byte("CONNECT "), ts)
	if !s.connectPending {
		t.Fatal("expected connectPending after initial CONNECT prefix")
	}
	s.reassembled(false, bytes.Repeat([]byte("s"), 511-len(connectPrefix)), ts.Add(time.Millisecond))
	if !s.connectPending || string(s.connectClient) != "CONNECT " {
		t.Fatalf("server chunk altered connectClient: pending=%v client=%q", s.connectPending, s.connectClient)
	}
	s.reassembled(false, []byte("s"), ts.Add(2*time.Millisecond))
	if s.connectPending || s.inConnect {
		t.Fatalf("expected oversized CONNECT prefix to flush: pending=%v inConnect=%v", s.connectPending, s.inConnect)
	}
	s.ReassemblyComplete(nil)
	s.lt.wg.Wait()
}

func TestFragmentedConnectRetry(t *testing.T) {
	var statuses []uint32
	lt := &liveTCP{onFlow: func(f *Flow, first bool) {
		if first {
			statuses = append(statuses, f.Status)
		}
	}}
	s := &tcpStream{lt: lt, serverHost: "proxy", serverPort: "8080"}
	s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)
	feed := func(client bool, data string) {
		for i := range data {
			s.reassembled(client, []byte{data[i]}, time.Time{})
		}
	}
	feed(true, "CONNECT example.com:443 HTTP/1.1\r\nX-Long: "+strings.Repeat("x", 8192)+"\r\n\r\n")
	feed(false, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
	feed(true, "CONNECT example.com:443 HTTP/1.1\r\n\r\n")
	feed(false, "HTTP/1.1 200 OK\r\n\r\n")
	if len(statuses) != 2 || statuses[0] != 407 || statuses[1] != 200 || s.inConnect {
		t.Fatalf("CONNECT statuses = %v, inConnect = %v", statuses, s.inConnect)
	}
}

func TestNativeFragmentedRequestLine(t *testing.T) {
	line := []byte("CUSTOM /" + strings.Repeat("x", 32000) + " HTTP/1.")
	var turns []decoders.Turn
	for i := range line {
		turns = append(turns, decoders.Turn{FromClient: true, Data: line[i : i+1]})
		if i%100 == 0 {
			turns = append(turns, decoders.Turn{Data: []byte("x")})
		}
	}
	if got, prefix := nativeStreamResult(turns); got != nativeRecognized || !bytes.Equal(prefix, line) {
		t.Fatalf("result = %v after %d client bytes, want HTTP at %d", got, len(prefix), len(line))
	}
}

func BenchmarkConnectPeekFragmented(b *testing.B) {
	for size := 2; size <= 64; size *= 2 {
		b.Run(fmt.Sprintf("%dKiB", size), func(b *testing.B) {
			benchmarkConnectFragments(b, size*1024)
		})
	}
}

func benchmarkConnectFragments(b *testing.B, size int) {
	ts := time.Unix(1700000300, 0)
	payload := append([]byte("CONNECT "), bytes.Repeat([]byte("a"), size)...)
	b.ResetTimer()
	for range b.N {
		lt := &liveTCP{onFlow: func(*Flow, bool) {}, onMsg: func(*Message) {}, onUndecoded: func(*UndecodedConn) {}}
		s := &tcpStream{
			lt: lt, connID: "bench", serverHost: "10.0.0.9", serverPort: "8080",
			clientAddr: "10.0.0.1:55041", httpFlows: new(atomic.Int32),
		}
		s.conn = tlsdecrypt.NewConn(tlsdecrypt.NewKeylog(""), s.onApp)
		for i := range payload {
			s.reassembled(true, payload[i:i+1], ts)
		}
		s.ReassemblyComplete(nil)
		lt.wg.Wait()
	}
}
