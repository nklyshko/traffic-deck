// Package decode turns a captured pcap + TLS key.log into HTTP flows. It holds two
// engines: the native in-process Go pipeline (LiveDecode / EngineNative), which is the
// default and the only one used for live capture (ADR-0009), and a batch tshark engine
// used for pcap import and verify. The tshark path parses per-frame PDML (not
// flat `-T ek`) and stitches the records into flows, so multiplexed HTTP/2 frames in one
// packet each keep their own stream id + fields.
package decode

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Engine names for a batch decode of a stored pcap. EngineTshark orchestrates tshark
// (Decode); EngineNative runs the in-process Go pipeline (DecodeNative). Persisted as the
// analysis engine label.
const (
	EngineTshark = "tshark"
	EngineNative = "native"
)

// Header is one HTTP header (order preserved, duplicates allowed).
type Header struct {
	Name  string
	Value string
}

// Flow is one decoded HTTP exchange (request + optional response).
type Flow struct {
	ID              string // stable per-flow id (assigned by the stitcher)
	FrameNumber     uint64
	TSUnixMicros    int64
	Method          string
	Scheme          string
	Authority       string
	Path            string
	Query           string
	Protocol        string
	Status          uint32
	SrcAddr         string
	DstAddr         string
	UserAgent       string
	ContentType     string
	RequestBytes    uint64
	TLSDecrypted    bool
	ConnectionID    string
	StreamID        string
	RequestHeaders  []Header
	ResponseHeaders []Header

	RequestBody  []byte
	ResponseBody []byte

	// RequestBodyEncoding / ResponseBodyEncoding name the transport encoding the body
	// bytes carried on the wire ("gzip", "br", …), set whenever the decoder saw one —
	// whether or not it could undo it (see contentencoding.go). The bytes above are
	// decoded where we support the encoding, so consumers trust these fields rather
	// than the content-encoding header, which may name an encoding the body was not
	// actually sent in. Empty when the body arrived plain.
	RequestBodyEncoding  string
	ResponseBodyEncoding string

	// BodyDone is the decoder's word that it will not change this flow's bodies again —
	// the response (or the stream, or the connection) has ended. A status alone does not
	// say that: HTTP/2 reports a flow on its response HEADERS and is silent until
	// END_STREAM. Persistence writes a live flow's bodies as final only once this is set.
	BodyDone bool

	// HasMessages is set when this flow owns Messages keyed by its ID: an HTTP Upgrade
	// carrying WebSocket frames, a protocol-decoded stream, or a raw TCP/UDP stream.
	HasMessages bool
	// MessageCount tracks frames seen so far (for the live flow proto; the stored
	// path recomputes it from messages via attachMessageCounts).
	MessageCount uint32

	// Proxy is set when this connection went through an HTTP CONNECT or SOCKS proxy,
	// detected from the captured handshake.
	Proxy *FlowProxy

	// Metadata is opaque key/value data attached by the capture source (e.g. proxy
	// provider), persisted verbatim and surfaced in the viewer. The decoders add one key of
	// their own, BodyTruncatedKey, when a body is cut at the decompression cap (noteBodyCut
	// replaces the map rather than writing into it).
	Metadata map[string]string

	// Error is the failure reason when the flow got no response or hit a transport/
	// protocol error (e.g. a TCP reset or HTTP/2 RST_STREAM); "" when it completed
	// normally. The live decoder derives it from the pcap; pushed sources set it directly.
	Error string

	// DecoderError holds only custom decoder failures recorded via SetDecoderError (e.g.
	// WebSocket feed/close failures), kept separate from unrelated transport errors in
	// Error so `decoders test` can fail on broken decoders without false positives.
	DecoderError string

	// DurationMicros is the request→response elapsed time in microseconds, set once the
	// response arrives; 0 while the request is still in flight.
	DurationMicros uint64

	// Http2Fingerprint is the client's HTTP/2 fingerprint (Akamai format) — the connection
	// SETTINGS, WINDOW_UPDATE, PRIORITY and the request's pseudo-header order. "" for
	// non-HTTP/2 flows.
	Http2Fingerprint string

	// TLS ClientHello fingerprints (empty for plaintext connections): JA3 (MD5), JA4, and
	// TLSClientHello — the readable ClientHello (JA3 string + offered ALPN) for export.
	JA3            string
	JA4            string
	TLSClientHello string

	// ClientHellos holds every ClientHello handshake message seen on the connection,
	// verbatim and in wire order (more than one only after a HelloRetryRequest). TLSHRR
	// records whether the server sent a HelloRetryRequest. Empty/false for plaintext flows.
	ClientHellos [][]byte
	TLSHRR       bool

	// internal: set once a reassembled (complete) body has been captured, so raw
	// per-frame chunks no longer append.
	reqBodyFinal  bool
	respBodyFinal bool
	// internal: live HTTP/3 path — whether the flow_added event has been emitted yet.
	emitted bool
}

func (f *Flow) AppendBody(fromClient bool, data []byte) {
	if fromClient {
		f.RequestBody = append(f.RequestBody, data...)
		f.RequestBytes = uint64(len(f.RequestBody))
	} else {
		f.ResponseBody = append(f.ResponseBody, data...)
	}
}

// FlowProxy describes a proxy a connection went through (detected from the wire).
type FlowProxy struct {
	Addr     string // proxy endpoint host:port (the connection's peer)
	Type     string // "http" (CONNECT) | "socks"
	Username string // credentials, if present in the capture
	Password string
}

// Message is one decoded frame — a WebSocket frame or one a custom decoder framed — a
// message-shaped record distinct from the request/response Flow model. It belongs to
// the flow on its connection (FlowID): the Upgrade flow for WebSocket.
type Message struct {
	ID           string
	FlowID       string // parent Upgrade flow
	FrameNumber  uint64
	TSUnixMicros int64
	FromClient   bool   // direction: true = client→server
	Opcode      string // text|binary|close|ping|pong|continuation
	ContentType string `json:",omitempty"`
	Payload     []byte
	Raw          []byte // original undecoded bytes, when a custom decoder produced this message
	// WS opcodes describe the carrier, so CLI selection needs separate decoder provenance.
	DecoderName string `json:"-"`
	// Header fields a custom decoder pulled out of the frame (decoders.Message.Fields):
	// opaque key/value pairs shown as optional viewer columns. Empty for a plain
	// WebSocket frame, which has no header beyond its opcode.
	Metadata map[string]string
}

// Dataset is the result of decoding one capture.
type Dataset struct {
	Engine        string
	TLSKeyLogUsed bool
	Flows         []*Flow
	Messages      []*Message
	Warnings      []string
	// Undecoded indexes the connections that produced no flow (native engine only).
	Undecoded []*UndecodedConn
}

// DecoderFailures returns every custom decoder failure recorded on the dataset: raw-TCP
// failures indexed in Undecoded and WebSocket failures recorded on their Upgrade flow
// via DecoderError (excluding unrelated transport errors in Flow.Error).
func (ds *Dataset) DecoderFailures() []string {
	var out []string
	seen := map[string]bool{}
	for _, u := range ds.Undecoded {
		if u.Reason == UndecodedDecoderFailed {
			out = append(out, u.Detail)
			if u.ConnectionID != "" {
				seen[u.ConnectionID+"\x00"+u.Detail] = true
			}
		}
	}
	for _, f := range ds.Flows {
		if f.DecoderError == "" {
			continue
		}
		if f.ConnectionID != "" && seen[f.ConnectionID+"\x00"+f.DecoderError] {
			continue
		}
		if f.ID != "" && seen[f.ID+"\x00"+f.DecoderError] {
			continue
		}
		out = append(out, f.DecoderError)
	}
	return out
}

// metaProtos contribute packet-level fields (merged into every PDU of the packet).
// `tls` carries the ClientHello SNI + tls.stream index, used to pick which streams to
// hand to custom raw-TCP decoders.
var metaProtos = map[string]bool{
	"frame": true, "ip": true, "ipv6": true, "tcp": true, "udp": true,
	"tls": true, "quic": true, "socks": true,
}

// pduProtos each become one stitcher record: one per HTTP/2 frame, the HTTP/1.1
// message, one WebSocket frame, or one HTTP/3 frame. This per-<proto> separation is
// what fixes HTTP/2 multiplexing and likewise keeps each HTTP/3/WebSocket frame
// distinct (HTTP/3 frames nest under one `quic` proto per UDP packet).
var pduProtos = map[string]bool{"http2": true, "http": true, "websocket": true, "http3": true}

// bodyFields are byte fields whose raw hex lives in the `value` attribute (the
// `show` attribute is truncated for bytes). websocket.payload is the unmasked frame
// payload; http3.data is the HTTP/3 DATA-frame body.
var bodyFields = map[string]bool{
	fH2Data: true, fH2BodyReassembled: true,
	fH1FileData: true, fH1BodyReassembled: true,
	fWSPayload: true, fH3Data: true,
}

// tsharkArgs builds the common tshark PDML invocation. input selects the source
// (["-r", path] for a file, ["-r", "-"] for a streamed stdin capture).
//
// PDML (not `-T ek` + `-e` fields) so multiplexed HTTP/2 frames in one packet each
// keep their own <proto name="http2"> with its own stream id + fields.
func tsharkArgs(input []string, keylogPath string, live bool) []string {
	args := append([]string{}, input...)
	if keylogPath != "" {
		args = append(args, "-o", "tls.keylog_file:"+keylogPath)
	}
	// Decompress bodies and tolerate out-of-order TCP for better reassembly.
	args = append(args, "-o", "http.decompress_body:TRUE", "-o", "tcp.reassemble_out_of_order:TRUE")
	if live {
		args = append(args, "-l") // flush output per packet
	}
	// -O bounds PDML detail to the protocols we parse; -Y keeps HTTP/HTTP3/WebSocket
	// packets plus all TLS/QUIC packets. TLS packets carry the per-stream ClientHello
	// SNI + tls.stream index used to pick streams for custom raw-TCP decoders, which run
	// in a separate `-z follow,tls,raw` pass (see streams.go for why).
	//
	// Known limitation of the deprecated tshark fallback: bare TCP-only segments
	// (such as a trailing incomplete TLS record) do not match -Y, so they do not
	// advance stitcher lastTSMicros; if they arrive more than connbytes' slack (2 s)
	// after the last dissected packet, ReadConnection will stop before reaching them.
	args = append(args, "-Y", "http or http2 or websocket or tls or http3 or socks", "-T", "pdml",
		"-O", "frame,ip,ipv6,tcp,udp,tls,quic,http,http2,websocket,http3,socks")
	return args
}

func tsharkCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	// A helper inheriting stderr or follow output can outlive a killed verifier.
	cmd.WaitDelay = time.Second
	return cmd
}

// runTshark spawns tshark (PDML output) and feeds one stitcher record per HTTP PDU.
// Packet-level (frame/ip/tcp/…) fields are merged into each PDU so the stitcher sees
// a complete, per-frame-correct field map.
func runTshark(ctx context.Context, tsharkPath string, args []string, stdin io.Reader, st *stitcher) error {
	cmd := tsharkCommand(ctx, tsharkPath, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tshark: %w", err)
	}

	// WaitDelay cannot unblock a caller reading StdoutPipe before Wait.
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()
	dec := xml.NewDecoder(bufio.NewReaderSize(stdout, 1<<20))
	var meta layers    // packet-level fields, reset per <packet>
	var cur layers     // current proto's target map (nil = ignore this proto)
	var pduName string // non-empty while inside a PDU proto

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return fmt.Errorf("parse tshark pdml: %w", err)
		}
		switch se := tok.(type) {
		case xml.StartElement:
			switch se.Name.Local {
			case "packet":
				meta = layers{}
			case "proto":
				name := attrVal(se, "name")
				switch {
				case metaProtos[name]:
					cur, pduName = meta, ""
				case pduProtos[name]:
					cur, pduName = layers{}, name
				default:
					cur, pduName = nil, ""
				}
			case "field":
				if cur == nil {
					break
				}
				name := attrVal(se, "name")
				if name == "" {
					break
				}
				val := attrVal(se, "show")
				if bodyFields[name] {
					if v := attrVal(se, "value"); v != "" {
						val = v
					}
				}
				cur[name] = append(cur[name], val)
			}
		case xml.EndElement:
			switch se.Name.Local {
			case "proto":
				if pduName != "" {
					rec := make(layers, len(meta)+len(cur))
					for k, v := range meta {
						rec[k] = v
					}
					for k, v := range cur {
						rec[k] = v
					}
					st.add(rec)
				}
				cur, pduName = nil, ""
			case "packet":
				// Per-packet: collect each TLS stream's ClientHello SNI + tls.stream
				// index + client/server addrs, to pick streams for custom decoders.
				st.addPacket(meta)
			}
		}
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("tshark: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func attrVal(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// Decode runs tshark over pcapPath (decrypting with keylogPath if non-empty) and
// returns the decoded flows in first-seen order. The PDML pass yields HTTP/WebSocket
// flows + per-stream TLS metadata; custom raw-TCP decoders then run over the decrypted
// bytes of matched streams.
func Decode(ctx context.Context, tsharkPath, pcapPath, keylogPath string) (*Dataset, error) {
	ds := &Dataset{Engine: EngineTshark, TLSKeyLogUsed: keylogPath != ""}
	st := newStitcher(ds, nil)
	if err := runTshark(ctx, tsharkPath, tsharkArgs([]string{"-r", pcapPath}, keylogPath, false), nil, st); err != nil {
		// Partial PDML can already own decoder sessions even though no dataset survives.
		for _, state := range st.wsStates {
			if state.Sess != nil {
				_ = state.Sess.Close()
			}
		}
		return nil, err
	}
	st.finish() // bodies are complete now: undo their wire content-encoding
	decodeCustomStreams(ctx, tsharkPath, pcapPath, keylogPath, st)
	return ds, nil
}

// DecodeNative decodes pcapPath entirely in-process in Go — the same pipeline the live
// capture path uses (LiveDecode): gopacket TCP/QUIC reassembly, in-process TLS
// decryption from keylogPath (when non-empty), and HTTP/1.1, HTTP/2, HTTP/3, WebSocket and
// custom raw-TCP framing, with no tshark. It is the tshark-free alternative to Decode for
// importing a stored pcap. Flows are returned in first-seen order; because the whole file
// is read before returning, each flow reflects its final decoded state (later in-place
// updates to a flow already emitted with isNew=true are seen when the caller reads it).
// ctxReadSeeker wraps an *os.File so DecodeNative aborts promptly when ctx is
// cancelled while still exposing io.ReadSeeker for pcapng DSB prescanning. Returning
// io.EOF once ctx is cancelled makes LiveDecode exit its packet loop cleanly.
type ctxReadSeeker struct {
	ctx context.Context
	f   *os.File
}

func (c ctxReadSeeker) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	n, err := c.f.Read(p)
	if err != nil && c.ctx.Err() != nil {
		return n, io.EOF
	}
	return n, err
}

func (c ctxReadSeeker) Seek(offset int64, whence int) (int64, error) {
	if c.ctx.Err() != nil {
		return 0, c.ctx.Err()
	}
	return c.f.Seek(offset, whence)
}

func DecodeNative(ctx context.Context, pcapPath, keylogPath string) (*Dataset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(pcapPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stopClose()

	ds := &Dataset{Engine: EngineNative, TLSKeyLogUsed: keylogPath != ""}
	var mu sync.Mutex // callbacks may fire from the decoder's internal goroutines
	onFlow := func(fl *Flow, isNew bool) {
		if !isNew {
			return // the pointer is retained; its final state is read after EOF
		}
		mu.Lock()
		ds.Flows = append(ds.Flows, fl)
		mu.Unlock()
	}
	onMsg := func(m *Message) {
		mu.Lock()
		ds.Messages = append(ds.Messages, m)
		mu.Unlock()
	}
	onUndecoded := func(u *UndecodedConn) {
		mu.Lock()
		ds.Undecoded = append(ds.Undecoded, u)
		mu.Unlock()
	}
	if err := LiveDecode(ctxReadSeeker{ctx: ctx, f: f}, keylogPath, Sinks{
		OnFlow:       onFlow,
		OnMsg:        onMsg,
		OnUndecoded:  onUndecoded,
		CoarseCustom: true,
		onEmbeddedSecrets: func(int) {
			mu.Lock()
			ds.TLSKeyLogUsed = true
			mu.Unlock()
		},
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ds, nil
}

// layers is a per-PDU field map (field name -> values), built from PDML.
type layers map[string][]string

func (l layers) all(field string) []string { return l[field] }

func (l layers) first(field string) string {
	if v := l[field]; len(v) > 0 {
		return v[0]
	}
	return ""
}
