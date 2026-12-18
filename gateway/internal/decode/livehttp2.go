package decode

// In-process live HTTP/2-over-TLS decode, the H2 counterpart to livehttp.go. The TLS
// layer (internal/tlsdecrypt) hands us each direction's decrypted bytes; we run an
// http2.Framer per direction (with an HPACK decoder, so CONTINUATION + dynamic-table
// state are handled) and reassemble per-stream requests/responses into Flows.

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const h2HeaderTableSize = 4096

func recognizeHTTP2(client, server []byte) nativeRecognition {
	// Preserve recognition at the request line, so a malformed remainder stays native.
	const clientPrefix = "PRI * HTTP/2.0\r\n"
	if bytes.HasPrefix(client, []byte(clientPrefix)) {
		return nativeRecognized
	}
	pending := len(client) > 0 && bytes.HasPrefix([]byte(http2.ClientPreface), client)
	if len(server) > 0 {
		const headerSize = 9
		// Padding lets the library inspect only the fields received so far, including
		// masking the reserved stream bit, without waiting for an advertised payload.
		var header [headerSize]byte
		copy(header[:], server)
		fh, err := http2.ReadFrameHeader(bytes.NewReader(header[:]))
		if err == nil && fh.StreamID == 0 && (len(server) < 4 || fh.Type == http2.FrameSettings) {
			if len(server) >= headerSize {
				// SETTINGS identity, not validity, owns the connection. The streaming
				// framer handles bad lengths/values; protocol decoders must never see them.
				return nativeRecognized
			}
			// Waiting is bounded by the header, never by its possibly invalid length.
			pending = true
		}
	}
	if pending {
		return nativeNeedMore
	}
	return nativeNotRecognized
}

// maxHPACKDynamicTableSize is the largest dynamic table size update we accept while
// decoding a direction's HPACK, above the 4096 default. A decoder must allow updates up
// to the SETTINGS_HEADER_TABLE_SIZE the header *receiver* advertised; mainstream clients
// (Chrome/Firefox/Safari) advertise 65536, so a smaller ceiling makes those responses
// fail to decode. The actual table is still bounded by what the real endpoints
// negotiated (the encoder only grows it via a size update the receiver permitted), so
// this ceiling caps memory without desyncing the table.
const maxHPACKDynamicTableSize = 65536

// h2flow tracks one HTTP/2 stream's Flow plus the decode state the wire spreads across
// frames (added-yet, response content-encoding, accumulated bodies).
type h2flow struct {
	id      uint32
	flow    *Flow
	added   bool
	respEnc string    // wire content-encoding of the response body ("" = none)
	respTS  time.Time // capture time of the latest server frame; emitLocked pairs it with the request time
}

// h2Stream decodes one TLS-decrypted connection as HTTP/2: a goroutine per direction
// reads frames; HEADERS populate a per-stream Flow, DATA accumulate bodies, END_STREAM
// finalizes. All flow mutation + emission happens under mu so the two goroutines never
// touch a Flow concurrently (onFlow converts to proto synchronously).
type h2Stream struct {
	owner  *tcpStream
	onFlow func(*Flow, bool)
	client *byteStream
	server *byteStream

	mu    sync.Mutex
	flows map[uint32]*h2flow

	// Stream-level failures the peer signalled. Recorded here (not just applied to the
	// flow) because the two directions decode concurrently, so a server RST_STREAM/GOAWAY
	// can arrive before the client's request HEADERS created the flow; emitLocked applies
	// them whenever the flow is (later) touched.
	pendingRST   map[uint32]string // stream id -> RST_STREAM reason (non-NO_ERROR only)
	goAwaySeen   bool
	goAwayLastID uint32
	goAwayErr    string

	// Client HTTP/2 fingerprint inputs, captured from the connection's client frames.
	settings     []string // SETTINGS as "id:value", in order
	windowUpdate uint32   // connection-level (stream 0) WINDOW_UPDATE increment
	priorities   []string // PRIORITY frames as "streamID:exclusive:dependsOn:weight"
}

func newH2Stream(owner *tcpStream) *h2Stream {
	h := &h2Stream{
		owner:      owner,
		onFlow:     owner.lt.onFlow,
		client:     newByteStream(),
		server:     newByteStream(),
		flows:      map[uint32]*h2flow{},
		pendingRST: map[uint32]string{},
	}
	owner.lt.goParse(func() { h.read(h.client, true) })
	owner.lt.goParse(func() { h.read(h.server, false) })
	return h
}

func (h *h2Stream) feed(fromClient bool, data []byte) {
	ts := h.owner.curTS // capture time of the packet these bytes came from
	if fromClient {
		_, _ = h.client.WriteTS(data, ts)
	} else {
		_, _ = h.server.WriteTS(data, ts)
	}
}

func (h *h2Stream) close() {
	h.client.Close()
	h.server.Close()
}

func (h *h2Stream) read(src *byteStream, fromClient bool) {
	if fromClient {
		// Consume the client connection preface before the first frame.
		pre := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(src, pre); err != nil || string(pre) != http2.ClientPreface {
			return
		}
	}
	fr := http2.NewFramer(io.Discard, src)
	fr.ReadMetaHeaders = hpack.NewDecoder(h2HeaderTableSize, nil)
	// hpack.NewDecoder pins the allowed max to its 4096 argument and rejects any larger
	// size update as a COMPRESSION_ERROR, which kills the whole direction's decode (no
	// status/headers/body). Raise only the *allowed* ceiling (not the current size, which
	// stays at the 4096 default and tracks the encoder's size updates); see
	// maxHPACKDynamicTableSize for why browsers need more.
	fr.ReadMetaHeaders.SetAllowedMaxDynamicTableSize(maxHPACKDynamicTableSize)
	fr.MaxHeaderListSize = 1 << 20
	fr.SetMaxReadFrameSize(1 << 20)
	if !fromClient {
		defer h.serverEnded()
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		// The framer reads one frame at a time, so the byteStream's last-read byte is this
		// frame's — its capture time, which times the request/response instead of wall-clock.
		ts := src.LastTS()
		switch frm := f.(type) {
		case *http2.MetaHeadersFrame:
			h.onHeaders(frm, fromClient, ts)
		case *http2.DataFrame:
			h.onData(frm, fromClient, ts)
		case *http2.RSTStreamFrame:
			h.onRSTStream(frm)
		case *http2.GoAwayFrame:
			h.onGoAway(frm)
		case *http2.SettingsFrame:
			if fromClient && !frm.IsAck() {
				h.onSettings(frm)
			}
		case *http2.WindowUpdateFrame:
			if fromClient && frm.Header().StreamID == 0 {
				h.mu.Lock()
				h.windowUpdate = frm.Increment
				h.mu.Unlock()
			}
		case *http2.PriorityFrame:
			if fromClient {
				h.onPriority(frm)
			}
		}
	}
}

// onSettings records the client's SETTINGS (id:value, in order) for the connection's
// HTTP/2 fingerprint.
func (h *h2Stream) onSettings(sf *http2.SettingsFrame) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_ = sf.ForeachSetting(func(s http2.Setting) error {
		h.settings = append(h.settings, fmt.Sprintf("%d:%d", uint16(s.ID), s.Val))
		return nil
	})
}

// onPriority records a client PRIORITY frame (streamID:exclusive:dependsOn:weight).
func (h *h2Stream) onPriority(pf *http2.PriorityFrame) {
	excl := 0
	if pf.Exclusive {
		excl = 1
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.priorities = append(h.priorities, fmt.Sprintf("%d:%d:%d:%d", pf.StreamID, excl, pf.StreamDep, pf.Weight))
}

// akamaiFingerprint builds the Akamai HTTP/2 fingerprint from the connection's captured
// client frames plus this request's pseudo-header order: "settings|window|priority|order".
// Caller holds mu.
func (h *h2Stream) akamaiFingerprint(mh *http2.MetaHeadersFrame) string {
	settings := strings.Join(h.settings, ";")
	window := "0"
	if h.windowUpdate > 0 {
		window = strconv.FormatUint(uint64(h.windowUpdate), 10)
	}
	priority := "0"
	if len(h.priorities) > 0 {
		priority = strings.Join(h.priorities, ",")
	}
	var order []string
	for _, pf := range mh.PseudoFields() {
		switch pf.Name {
		case ":method":
			order = append(order, "m")
		case ":authority":
			order = append(order, "a")
		case ":scheme":
			order = append(order, "s")
		case ":path":
			order = append(order, "p")
		}
	}
	return settings + "|" + window + "|" + priority + "|" + strings.Join(order, ",")
}

// onRSTStream records a stream abort as its flow's failure reason. A NO_ERROR reset is a
// clean cancellation, not a failure, so it's ignored; other codes (REFUSED_STREAM, CANCEL,
// INTERNAL_ERROR, ENHANCE_YOUR_CALM, …) explain exactly why a request got no/partial
// response. Recorded even if the request HEADERS haven't been decoded yet (the directions
// race); emitLocked applies it when the flow appears.
func (h *h2Stream) onRSTStream(rf *http2.RSTStreamFrame) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if rf.ErrCode != http2.ErrCodeNo {
		h.pendingRST[rf.StreamID] = "HTTP/2 RST_STREAM: " + rf.ErrCode.String()
	}
	hf := h.flows[rf.StreamID]
	if hf == nil {
		return
	}
	// A reset after the response began cuts its body short. emitLocked only explains a
	// reset on a flow with no status, so without this the flow would read as a whole 200
	// holding part of a body — a browser cancelling image loads produces exactly that.
	if rf.ErrCode != http2.ErrCodeNo && hf.flow.Status != 0 && !hf.flow.BodyDone && hf.flow.Error == "" {
		hf.flow.Error = "HTTP/2 RST_STREAM: " + rf.ErrCode.String() + " — response cut short"
	}
	h.endLocked(hf) // a reset stream carries nothing more, whatever the code
}

// serverEnded runs when the server direction's byte stream ends: no response bytes can
// follow, so every stream still open on the connection has all the body it will get.
func (h *h2Stream) serverEnded() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, hf := range h.flows {
		if !hf.flow.BodyDone {
			h.endLocked(hf)
		}
	}
}

// endLocked closes a stream's response: decodes a body still held in its wire encoding,
// marks the flow's bodies final, and reports it. Caller holds mu.
func (h *h2Stream) endLocked(hf *h2flow) {
	if hf.respEnc != "" {
		hf.flow.ResponseBody = decodeFlowBody(hf.flow, "response", hf.respEnc, hf.flow.ResponseBody)
		hf.respEnc = ""
	}
	hf.flow.BodyDone = true
	h.emitLocked(hf)
}

// onGoAway records that the peer is shutting the connection down: any stream past
// LastStreamID was never processed, so a response-less flow there failed (the client would
// retry it on a new connection).
func (h *h2Stream) onGoAway(gf *http2.GoAwayFrame) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.goAwaySeen = true
	h.goAwayLastID = gf.LastStreamID
	h.goAwayErr = "HTTP/2 GOAWAY: " + gf.ErrCode.String() + " (stream not processed)"
	for _, hf := range h.flows {
		if hf.flow.Status == 0 {
			h.emitLocked(hf)
		}
	}
}

// getLocked returns (creating if needed) the stream's flow. Caller holds mu.
func (h *h2Stream) getLocked(id uint32) *h2flow {
	hf := h.flows[id]
	if hf == nil {
		f := h.owner.newHTTPFlow()
		f.Protocol = "HTTP/2"
		f.StreamID = strconv.FormatUint(uint64(id), 10)
		hf = &h2flow{id: id, flow: f}
		h.flows[id] = hf
	}
	return hf
}

// emitLocked publishes the flow (added on first emit, update after). Caller holds mu;
// onFlow converts to proto synchronously, so holding mu keeps the two directions from
// racing on the shared Flow. A stream-level failure recorded before the flow existed (a
// RST_STREAM/GOAWAY that raced ahead of the request HEADERS) is applied here.
func (h *h2Stream) emitLocked(hf *h2flow) {
	// Duration from packet capture times: the request and response directions decode on
	// separate goroutines and can be applied in either order, so pair them here once both
	// the request time and a response frame time are known.
	if hf.flow.TSUnixMicros != 0 && !hf.respTS.IsZero() {
		hf.flow.DurationMicros = uint64(max(hf.respTS.UnixMicro()-hf.flow.TSUnixMicros, 0))
	}
	if hf.flow.Status == 0 && hf.flow.Error == "" {
		if r, ok := h.pendingRST[hf.id]; ok {
			hf.flow.Error = r
		} else if h.goAwaySeen && hf.id > h.goAwayLastID {
			hf.flow.Error = h.goAwayErr
		}
	}
	first := !hf.added
	hf.added = true
	h.onFlow(hf.flow, first)
}

func (h *h2Stream) onHeaders(mh *http2.MetaHeadersFrame, fromClient bool, ts time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	hf := h.getLocked(mh.StreamID)
	f := hf.flow
	if fromClient {
		// Time the request from its own HEADERS frame (each multiplexed stream is timed
		// independently), not decode wall-clock — the whole connection often decrypts and
		// parses in one burst, which is why so many h2 requests read as 0 ms.
		f.TSUnixMicros = tsMicros(ts)
		// The client fingerprint (SETTINGS/WINDOW_UPDATE/PRIORITY already captured on the
		// connection) plus this request's pseudo-header order.
		f.Http2Fingerprint = h.akamaiFingerprint(mh)
		if v := mh.PseudoValue("method"); v != "" {
			f.Method = v
		}
		if v := mh.PseudoValue("authority"); v != "" {
			f.Authority = v
		}
		if v := mh.PseudoValue("scheme"); v != "" {
			f.Scheme = v
		}
		if v := mh.PseudoValue("path"); v != "" {
			path, query, _ := strings.Cut(v, "?")
			f.Path, f.Query = path, query
		}
		// All fields, not just RegularFields(): the pseudo-headers stay in their wire
		// order because that order is a client fingerprint, as on the tshark path
		// (stitch.go zipHeaders). The scalar fields above are for display.
		for _, hd := range mh.Fields {
			f.RequestHeaders = append(f.RequestHeaders, Header{Name: hd.Name, Value: hd.Value})
			if strings.EqualFold(hd.Name, "user-agent") {
				f.UserAgent = hd.Value
			}
		}
	} else {
		hf.respTS = ts // response activity; duration is paired up in emitLocked
		if v := mh.PseudoValue("status"); v != "" {
			if code, err := strconv.Atoi(v); err == nil {
				f.Status = uint32(code)
			}
		}
		for _, hd := range mh.Fields { // incl. :status, in wire order — see the request side
			f.ResponseHeaders = append(f.ResponseHeaders, Header{Name: hd.Name, Value: hd.Value})
			if strings.EqualFold(hd.Name, "content-type") {
				f.ContentType = hd.Value
			}
			if strings.EqualFold(hd.Name, "content-encoding") {
				hf.respEnc = normalizeEncoding(hd.Value)
			}
		}
		if mh.StreamEnded() {
			// A body-less response, or trailers after the last DATA frame: either way the
			// response is over here, and a body still in its wire encoding is decoded now.
			h.endLocked(hf)
			return
		}
	}
	h.emitLocked(hf)
}

func (h *h2Stream) onData(df *http2.DataFrame, fromClient bool, ts time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	hf := h.getLocked(df.Header().StreamID)
	f := hf.flow
	if fromClient {
		if f.TSUnixMicros == 0 { // DATA before HEADERS (unusual) — time it from this frame
			f.TSUnixMicros = tsMicros(ts)
		}
		f.RequestBody = append(f.RequestBody, df.Data()...)
		f.RequestBytes = uint64(len(f.RequestBody))
	} else {
		hf.respTS = ts
		// An encoded body accumulates in its wire form until end-of-stream (gzip can only
		// be read whole), then is decoded in place below, so the flow ends up holding
		// plain bytes.
		f.ResponseBody = append(f.ResponseBody, df.Data()...)
		f.ResponseBodyEncoding = hf.respEnc
	}
	if df.StreamEnded() {
		if !fromClient {
			h.endLocked(hf)
			return
		}
		h.emitLocked(hf)
	}
}
