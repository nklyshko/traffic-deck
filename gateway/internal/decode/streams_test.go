package decode

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// parseFollowRaw turns tshark follow output into directional turns.
func TestParseFollowRaw(t *testing.T) {
	c := frameMsg([]byte("hi")) // client->server (non-indented)
	s := frameMsg([]byte("yo")) // server->client (tab-indented)
	out := "\n" +
		"===================================================================\n" +
		"Follow: tls,raw\n" +
		"Filter: tls.stream eq 1\n" +
		"Node 0: 10.0.0.1:52000\n" +
		"Node 1: 155.212.1.1:443\n" +
		"===================================================================\n" +
		hex.EncodeToString(c) + "\n" +
		"\t" + hex.EncodeToString(s) + "\n"

	turns := parseFollowRaw(out)
	if len(turns) != 2 {
		t.Fatalf("want 2 turns, got %d", len(turns))
	}
	if !turns[0].FromClient || turns[1].FromClient {
		t.Fatalf("direction wrong: %+v", []bool{turns[0].FromClient, turns[1].FromClient})
	}
	if !bytesEqual(turns[0].Data, c) || !bytesEqual(turns[1].Data, s) {
		t.Fatalf("turn bytes wrong: %x / %x", turns[0].Data, turns[1].Data)
	}
}

// TestHTTPStreamSet is the regression for the batch false-positive: a raw-TCP decoder
// (e.g. MAX) matches by host, so on a host that also serves HTTP/2 it would fabricate a
// bogus flow from HTTP bytes. decodeCustomStreams must skip any tcp.stream already
// dissected as HTTP-family; httpStreamSet identifies them.
func TestHTTPStreamSet(t *testing.T) {
	ds := &Dataset{Flows: []*Flow{
		{Protocol: "HTTP/2", ConnectionID: "11"},                   // HTTP/2 to web.max.ru — skip custom
		{Protocol: "HTTP/1.1", ConnectionID: "8", HasMessages: true}, // WS upgrade — MAX via WS path
		{Protocol: "HTTP/3", ConnectionID: "quic:abcd"},            // h3 — not a tcp stream
		{Protocol: "MAX", ConnectionID: "9"},                       // a genuine raw-TLS custom flow
		{Protocol: "HTTP/2", ConnectionID: ""},                     // no stream id — ignored
	}}
	got := httpStreamSet(ds)
	if !got["11"] || !got["8"] {
		t.Errorf("HTTP-family streams missing: %v", got)
	}
	if got["9"] || got["quic:abcd"] || got[""] {
		t.Errorf("non-HTTP/tcp streams wrongly included: %v", got)
	}
	if len(got) != 2 {
		t.Errorf("set = %v, want exactly {8,11}", got)
	}
}

// TestCustomFlowCarriesStreamTimestamp guards the batch custom flow's timestamp: the
// follow,tls,raw transport has no per-frame times, so the flow must take the connection's
// ClientHello time from the stitcher, or it persists with time 0 (blank column, sorts to
// the top of the list).
func TestCustomFlowCarriesStreamTimestamp(t *testing.T) {
	info := &tlsStream{
		sni: "api.oneme.ru", serverHost: "1.2.3.4", serverPort: "443",
		clientAddr: "5.6.7.8:5000", tsMicros: 1783685313000000, frameNumber: 42,
	}
	f := customFlow(info, "9", "max")
	if f.TSUnixMicros != 1783685313000000 || f.FrameNumber != 42 {
		t.Fatalf("ts=%d frame=%d, want 1783685313000000/42", f.TSUnixMicros, f.FrameNumber)
	}
	if f.Protocol != "MAX" || f.Authority != "api.oneme.ru" || f.ConnectionID != "9" {
		t.Fatalf("flow = %+v", f)
	}
}

// Keep transport framing independent from the Python MAX implementation and its oracle.
func TestParsedTurnsDecodeCustomFixture(t *testing.T) {
	installEchoDecoder(t)
	frame := frameMsg([]byte(`{"hello":"world"}`))
	out := "Node 0: a\nNode 1: b\n" + hex.EncodeToString(frame) + "\n"
	turns := parseFollowRaw(out)

	meta := packetTCPConnMeta(tcpEndpoint{sni: "fixture.echo.test", serverHost: "192.0.2.10", serverPort: "443", clientAddr: "192.0.2.1:1234"})
	d := decoders.MatchFirst(meta)
	if d == nil {
		t.Fatal("fixture decoder not registered/matched")
	}
	sess := d.NewSession(meta)
	t.Cleanup(func() {
		if err := sess.Close(); err != nil {
			t.Error(err)
		}
	})
	var msgs []decoders.Message
	for _, turn := range turns {
		out, err := sess.Feed(turn, "")
		if err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, out...)
	}
	if len(msgs) != 1 {
		t.Fatalf("decode: n=%d", len(msgs))
	}
	if msgs[0].Fields["echo.op"] != "echo" || string(msgs[0].Payload) != `{"hello":"world"}` {
		t.Fatalf("msg = %+v", msgs[0])
	}
}

func TestDecodeCustomStreamTurnsIndexesUnresolvedAndUnclaimed(t *testing.T) {
	info := &tlsStream{
		sni: "mystery.example", serverHost: "192.0.2.10", serverPort: "443",
		clientAddr: "192.0.2.1:5000", tsMicros: 123456,
	}

	t.Run("unresolved NeedMore is indexed as unparsed", func(t *testing.T) {
		ds := &Dataset{}
		decodeCustomStreamTurns("7", info, []decoders.Turn{{FromClient: true, Data: []byte("GET")}}, ds)
		if len(ds.Flows) != 0 || len(ds.Undecoded) != 1 {
			t.Fatalf("flows=%d undecoded=%+v", len(ds.Flows), ds.Undecoded)
		}
		u := ds.Undecoded[0]
		if u.Reason != UndecodedUnparsed || u.ConnectionID != "7" || u.SNI != "mystery.example" || u.BytesUp != 3 || u.PcapOffset != -1 {
			t.Fatalf("undecoded = %+v", u)
		}
	})

	t.Run("unclaimed NotRecognized is indexed as unparsed", func(t *testing.T) {
		ds := &Dataset{}
		decodeCustomStreamTurns("8", info, []decoders.Turn{
			{FromClient: true, Data: []byte("\x00\x01\x02\x03")},
			{FromClient: false, Data: []byte("resp")},
		}, ds)
		if len(ds.Flows) != 0 || len(ds.Undecoded) != 1 {
			t.Fatalf("flows=%d undecoded=%+v", len(ds.Flows), ds.Undecoded)
		}
		u := ds.Undecoded[0]
		if u.Reason != UndecodedUnparsed || u.BytesUp != 4 || u.BytesDown != 4 {
			t.Fatalf("undecoded = %+v", u)
		}
	})

	t.Run("recognized native HTTP control-only stream is not indexed as unparsed", func(t *testing.T) {
		ds := &Dataset{}
		decodeCustomStreamTurns("9", info, []decoders.Turn{
			{FromClient: true, Data: []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")},
		}, ds)
		if len(ds.Flows) != 0 || len(ds.Undecoded) != 0 {
			t.Fatalf("flows=%d undecoded=%+v, want 0/0", len(ds.Flows), ds.Undecoded)
		}
	})

	t.Run("matched stream with zero messages publishes raw flow", func(t *testing.T) {
		installPipelineDecoder(t, &trafficv1.DecoderDescriptor{
			Name:      "partial",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"mystery.example"}}},
		}, func(decoders.ConnMeta) decoders.Session { return &bufferingSession{} })

		ds := &Dataset{}
		decodeCustomStreamTurns("10", info, []decoders.Turn{
			{FromClient: true, Data: []byte{0x00, 0x01, 0x02, 0x03}},
			{FromClient: false, Data: []byte("resp")},
		}, ds)
		if len(ds.Flows) != 1 || len(ds.Messages) != 0 || len(ds.Undecoded) != 0 {
			t.Fatalf("flows=%d msgs=%d undecoded=%+v, want 1/0/0", len(ds.Flows), len(ds.Messages), ds.Undecoded)
		}
		f := ds.Flows[0]
		if f.Protocol != "PARTIAL" || string(f.RequestBody) != "\x00\x01\x02\x03" || string(f.ResponseBody) != "resp" {
			t.Fatalf("flow = %+v", f)
		}
	})
}

type failingSession struct{}

func (failingSession) Feed(decoders.Turn, string) ([]decoders.Message, error) {
	return nil, errors.New("boom")
}
func (failingSession) Close() error { return nil }

func TestTsharkUndecodedTimestampsPreservePacketRetrieval(t *testing.T) {
	cli, srv := net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}
	p := newMultiPcap(t)
	firstTS := p.ts.Add(time.Second) // multiPcap advances ts by 1s before writing each packet
	p.tcp(cli, srv, 41000, 443, 1000, []byte("part1-"))
	p.ts = p.ts.Add(5 * time.Second) // > 2s ReadConnection slack past ClientHello
	lastTS := p.ts.Add(time.Second)
	p.tcp(cli, srv, 41000, 443, 1006, []byte("part2"))

	pcapPath := filepath.Join(t.TempDir(), "long.pcap")
	if err := os.WriteFile(pcapPath, p.out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	st := newStitcher(&Dataset{}, nil)
	st.addPacket(layers{
		fTCPStream:  {"4"},
		fTLSStream:  {"4"},
		fTLSSNI:     {"fail.example"},
		fIPSrc:      {cli.String()},
		fIPDst:      {srv.String()},
		fTCPSrcPort: {"41000"},
		fTCPDstPort: {"443"},
		fFrameTime:  {timeToEpochStr(firstTS)},
		fFrameNum:   {"1"},
	})
	st.addPacket(layers{
		fTCPStream: {"4"},
		fTLSStream: {"4"},
		fFrameTime: {timeToEpochStr(lastTS)},
		fFrameNum:  {"2"},
	})
	info := st.streamMeta["4"]
	if info == nil {
		t.Fatal("streamMeta[4] missing")
	}
	if info.tsMicros != firstTS.UnixMicro() || info.lastTSMicros != lastTS.UnixMicro() {
		t.Fatalf("streamMeta ts=%d..%d, want %d..%d", info.tsMicros, info.lastTSMicros, firstTS.UnixMicro(), lastTS.UnixMicro())
	}

	t.Run("unparsed connection >2s returns all packets", func(t *testing.T) {
		ds := &Dataset{}
		decodeCustomStreamTurns("4", info, []decoders.Turn{
			{FromClient: true, Data: []byte("\x00\x01\x02\x03")},
		}, ds)
		if len(ds.Undecoded) != 1 {
			t.Fatalf("undecoded = %+v, want 1", ds.Undecoded)
		}
		u := ds.Undecoded[0]
		if u.FirstTSMicros != firstTS.UnixMicro() || u.LastTSMicros != lastTS.UnixMicro() {
			t.Fatalf("ts = %d..%d, want %d..%d", u.FirstTSMicros, u.LastTSMicros, firstTS.UnixMicro(), lastTS.UnixMicro())
		}
		got, err := ReadConnection(pcapPath, u, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if string(got.Up) != "part1-part2" {
			t.Fatalf("ReadConnection Up = %q, want %q", got.Up, "part1-part2")
		}
	})

	t.Run("decoder failure >2s returns all packets", func(t *testing.T) {
		installPipelineDecoder(t, &trafficv1.DecoderDescriptor{
			Name:      "failtest",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"fail.example"}}},
		}, func(decoders.ConnMeta) decoders.Session { return failingSession{} })

		ds := &Dataset{}
		decodeCustomStreamTurns("4", info, []decoders.Turn{
			{FromClient: true, Data: []byte("\x00\x01\x02\x03")},
		}, ds)
		if len(ds.Undecoded) != 1 || ds.Undecoded[0].Reason != UndecodedDecoderFailed {
			t.Fatalf("undecoded = %+v, want 1 decoder_failed", ds.Undecoded)
		}
		u := ds.Undecoded[0]
		if u.FirstTSMicros != firstTS.UnixMicro() || u.LastTSMicros != lastTS.UnixMicro() || u.PcapOffset != -1 {
			t.Fatalf("undecoded = %+v", u)
		}
		got, err := ReadConnection(pcapPath, u, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if string(got.Up) != "part1-part2" {
			t.Fatalf("ReadConnection Up = %q, want %q", got.Up, "part1-part2")
		}
	})
}

func timeToEpochStr(ts time.Time) string {
	return fmt.Sprintf("%d.%06d", ts.Unix(), ts.Nanosecond()/1000)
}
