package decode

// Custom raw-TCP decoding. After the PDML pass identifies TLS streams (SNI
// + tls.stream index), any stream a registered decoder claims is decrypted via tshark
// `follow,tls,raw` and handed to the decoder. We use follow because tshark only
// exposes the decrypted bytes of an *undissected* protocol through the follow output
// (they don't surface as a PDML field).

import (
	"context"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
)

// HasCustomDecoders reports whether any custom protocol decoders are registered, so
// callers can skip the live custom-decode pipeline entirely when there are none.
func HasCustomDecoders() bool { return len(decoders.All()) > 0 }

// decodeCustomStreams runs registered decoders over the matched TLS streams collected
// by the stitcher, appending each decoded connection (a synthetic Flow + its messages)
// to the dataset. Best-effort: a decoder or tshark error skips that stream.
func decodeCustomStreams(ctx context.Context, tsharkPath, pcapPath, keylogPath string, st *stitcher) {
	httpStreams := httpStreamSet(st.ds)
	for tcp, info := range st.streamMeta {
		if ctx.Err() != nil {
			return
		}
		if httpStreams[tcp] {
			// tshark already dissected this connection as HTTP/HTTP2/WebSocket. A raw-TCP
			// decoder claims connections by host (the mobile app's raw-TLS transport has no
			// HTTP to sniff), so on a shared host it would also grab these HTTP connections
			// and frame their bytes into a bogus flow — e.g. reading an HTTP/2 SETTINGS
			// frame as a MAX frame. Skip them; the live path skips them the same way
			// (HTTP-first classification), so the two decode paths agree. A WebSocket-carried
			// custom protocol is still decoded — on the HTTP/1.1 upgrade flow, via the WS path.
			continue
		}
		if info.tlsStreamIdx == "" {
			continue
		}
		turns, err := followTLSRaw(ctx, tsharkPath, pcapPath, keylogPath, info.tlsStreamIdx)
		if err != nil || len(turns) == 0 {
			continue
		}
		decodeCustomStreamTurns(tcp, info, turns, st.ds)
	}
}

func decodeCustomStreamTurns(tcp string, info *tlsStream, turns []decoders.Turn, ds *Dataset) {
	result, clientPeek := nativeStreamResult(turns)
	switch result {
	case nativeRecognized:
		return
	case nativeNeedMore:
		ds.Undecoded = append(ds.Undecoded, unparsedStream(tcp, info, turns))
		return
	}
	meta := packetTCPConnMeta(info.endpoint())
	meta.FirstClientBytes = clientPeek
	dec, sess, decErr := OpenTCPSession(meta)
	if dec == nil {
		ds.Undecoded = append(ds.Undecoded, unparsedStream(tcp, info, turns))
		return
	}
	var msgs []decoders.Message
	for _, turn := range CoalesceTurns(turns) {
		if decErr != nil {
			break
		}
		if turn.TSUnixMicros == 0 {
			turn.TSUnixMicros = info.tsMicros
		}
		out, err := sess.Feed(turn, "")
		msgs = append(msgs, out...)
		if err != nil {
			decErr = err
			break
		}
	}
	if sess != nil {
		if err := sess.Close(); decErr == nil {
			decErr = err
		}
	}
	f := customFlow(info, tcp, dec.Name())
	// Keep the raw (undecoded) directional streams on the flow body so the original
	// bytes remain queryable alongside the decoded messages.
	for _, tn := range turns {
		f.AppendBody(tn.FromClient, tn.Data)
	}
	if decErr != nil {
		u := DecoderFailure(f, dec.Name(), decErr)
		u.SNI = info.sni
		u.LastTSMicros = info.lastTS()
		ds.Undecoded = append(ds.Undecoded, u)
	}
	ds.Flows = append(ds.Flows, f)
	for _, m := range msgs {
		ds.Messages = append(ds.Messages, DecodedTCPMessage(f.ID, dec.Name(), m))
	}
}

func unparsedStream(tcp string, info *tlsStream, turns []decoders.Turn) *UndecodedConn {
	var up, down uint64
	for _, tn := range turns {
		if tn.FromClient {
			up += uint64(len(tn.Data))
		} else {
			down += uint64(len(tn.Data))
		}
	}
	return &UndecodedConn{
		ConnectionID:  tcp,
		Transport:     "tcp",
		Client:        info.clientAddr,
		Server:        addr(info.serverHost, "", info.serverPort),
		SNI:           info.sni,
		Reason:        UndecodedUnparsed,
		BytesUp:       up,
		BytesDown:     down,
		FirstTSMicros: info.tsMicros,
		LastTSMicros:  info.lastTS(),
		PcapOffset:    -1,
	}
}

// A native connection can contain only control frames and have no HTTP flow in
// tshark's index. Ask the native handlers for their verdict, not their flow count,
// and keep the accumulated client peek so batch and live matching see the same prefix.
func nativeStreamResult(turns []decoders.Turn) (nativeRecognition, []byte) {
	var acc peekAccumulator
	result := nativeNotRecognized
	for _, turn := range turns {
		acc.append(turn.FromClient, turn.Data)
		_, result = acc.recognizeNative(acc.client)
		if !holdNativePeek(result, turn.FromClient, len(acc.client), acc.total()) {
			return result, acc.client
		}
	}
	return result, acc.client
}

// httpStreamSet returns the tcp.stream ids tshark dissected as HTTP-family (HTTP/1.1 or
// HTTP/2, a WebSocket upgrade being an HTTP/1.1 flow). decodeCustomStreams uses it to
// leave those connections to their HTTP decode instead of double-claiming them with a
// host-matched raw-TCP decoder. HTTP/3 flows key on a "quic:" stream, never a bare tcp
// id, so they don't appear here and don't matter (custom decoding is TCP-only).
func httpStreamSet(ds *Dataset) map[string]bool {
	out := map[string]bool{}
	for _, f := range ds.Flows {
		if f.ConnectionID == "" {
			continue
		}
		if f.Protocol == "HTTP/1.1" || f.Protocol == "HTTP/2" {
			out[f.ConnectionID] = true
		}
	}
	return out
}

func (info *tlsStream) endpoint() tcpEndpoint {
	return tcpEndpoint{
		sni:        info.sni,
		serverHost: info.serverHost,
		serverPort: info.serverPort,
		clientAddr: info.clientAddr,
	}
}

// customFlowMeta builds the Flow for a connection claimed by a Protocol Decoder
// (shared by the batch and live Go paths). HasMessages=true so it opens in
// the message-timeline UI; on the stored path attachMessageCounts recomputes that on read.
func customFlowMeta(ep tcpEndpoint, name string) *Flow {
	host := ep.sni
	if host == "" {
		host = ep.serverHost
	}
	return &Flow{
		ID:           uuid.NewString(),
		Protocol:     decoders.ProtocolLabel(name),
		Authority:    host,
		SrcAddr:      ep.clientAddr,
		DstAddr:      addr(ep.serverHost, "", ep.serverPort),
		TLSDecrypted: true,
		HasMessages:  true,
	}
}

// customFlow is the batch variant: it also records the tcp.stream index and stamps the
// flow with the connection's ClientHello time (follow,tls,raw yields no per-frame times,
// so without this the flow would sort to the top of the list with a blank time column).
func customFlow(info *tlsStream, tcp, name string) *Flow {
	f := customFlowMeta(info.endpoint(), name)
	f.ConnectionID = tcp
	f.TSUnixMicros = info.tsMicros
	f.FrameNumber = info.frameNumber
	return f
}

// followTLSRaw extracts a TLS stream's decrypted, directional byte turns via
// `tshark -z follow,tls,raw,<tls.stream>`.
func followTLSRaw(ctx context.Context, tsharkPath, pcapPath, keylogPath, tlsStream string) ([]decoders.Turn, error) {
	args := []string{"-r", pcapPath}
	if keylogPath != "" {
		args = append(args, "-o", "tls.keylog_file:"+keylogPath)
	}
	args = append(args, "-q", "-z", "follow,tls,raw,"+tlsStream)
	out, err := tsharkCommand(ctx, tsharkPath, args...).Output()
	if err != nil {
		return nil, err
	}
	return parseFollowRaw(string(out)), nil
}

var hexLineRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// parseFollowRaw turns `follow,tls,raw` output into ordered turns. Non-indented hex
// lines are node0→node1 (client→server); tab-indented lines are node1→node0
// (server→client). Header lines (Follow:/Filter:/Node/===) aren't hex and are skipped.
func parseFollowRaw(out string) []decoders.Turn {
	var turns []decoders.Turn
	for _, line := range strings.Split(out, "\n") {
		fromClient := !strings.HasPrefix(line, "\t")
		h := strings.TrimSpace(line)
		if h == "" || !hexLineRe.MatchString(h) {
			continue
		}
		b := hexBytes(h)
		if len(b) == 0 {
			continue
		}
		turns = append(turns, decoders.Turn{FromClient: fromClient, Data: b})
	}
	return turns
}
