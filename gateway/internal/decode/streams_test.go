package decode

import (
	"encoding/hex"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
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
		{Protocol: "HTTP/1.1", ConnectionID: "8", Websocket: true}, // WS upgrade — MAX via WS path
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

	meta := tcpConnMeta("fixture.echo.test", "192.0.2.10", "443", "192.0.2.1:1234")
	d := decoders.Match(meta)
	if len(d) == 0 {
		t.Fatal("fixture decoder not registered/matched")
	}
	sess := d[0].NewSession(meta)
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
