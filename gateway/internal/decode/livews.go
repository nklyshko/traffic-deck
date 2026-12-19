package decode

// Live WebSocket decode. A WebSocket connection begins as an HTTP/1.1 Upgrade request
// answered with 101 Switching Protocols (handled in livehttp.go); after that both
// directions carry RFC 6455 frames over the same TLS-decrypted byte streams. We parse
// those frames here and emit a Message per frame, like the custom-decoder live path.

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
)

// wsDeflateConfig records RFC 7692 permessage-deflate negotiation from the HTTP 101 response.
type wsDeflateConfig struct {
	enabled                 bool
	clientNoContextTakeover bool
	serverNoContextTakeover bool
}

func parseWSExtensions(h http.Header) wsDeflateConfig {
	var cfg wsDeflateConfig
	for _, raw := range h.Values("Sec-WebSocket-Extensions") {
		for _, ext := range strings.Split(raw, ",") {
			parts := strings.Split(ext, ";")
			if len(parts) == 0 || !strings.EqualFold(strings.TrimSpace(parts[0]), "permessage-deflate") {
				continue
			}
			cfg.enabled = true
			for _, param := range parts[1:] {
				key, _, _ := strings.Cut(param, "=")
				switch strings.ToLower(strings.TrimSpace(key)) {
				case "client_no_context_takeover":
					cfg.clientNoContextTakeover = true
				case "server_no_context_takeover":
					cfg.serverNoContextTakeover = true
				}
			}
			return cfg
		}
	}
	return cfg
}

const wsDeflateWindowSize = 32768

// RFC 7692 §7.2.2 restores the stripped 0x00 0x00 0xff 0xff sync-flush tail; appending a
// final empty stored block (0x01 0x00 0x00 0xff 0xff) lets compress/flate finish with
// io.EOF instead of io.ErrUnexpectedEOF while still surfacing real truncation/corruption.
var wsDeflateTail = [9]byte{0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff}

var (
	errWSDecompressedTooLarge = errors.New("decompressed websocket message exceeds limit")
	errWSDeflateDesynced      = errors.New("websocket permessage-deflate context invalidated")
)

type wsInflater struct {
	noContextTakeover bool
	invalid           bool
	dict              []byte
}

func (d *wsInflater) invalidate() {
	// With context takeover, missing/failed output desynchronizes the LZ77 window for
	// all later compressed messages in this direction.
	if !d.noContextTakeover {
		d.invalid = true
		d.dict = nil
	}
}

func (d *wsInflater) inflate(payload []byte) ([]byte, error) {
	if d.invalid {
		return nil, errWSDeflateDesynced
	}
	in := make([]byte, len(payload)+len(wsDeflateTail))
	copy(in, payload)
	copy(in[len(payload):], wsDeflateTail[:])

	fr := flate.NewReaderDict(bytes.NewReader(in), d.dict)
	defer fr.Close()

	limit := int64(wsMaxMessageBytes)
	out, err := io.ReadAll(io.LimitReader(fr, limit+1))
	if err != nil {
		d.invalidate()
		return nil, err
	}
	if int64(len(out)) > limit {
		d.invalidate()
		return nil, errWSDecompressedTooLarge
	}
	if !d.noContextTakeover && len(out) > 0 {
		if len(out) >= wsDeflateWindowSize {
			d.dict = append(d.dict[:0], out[len(out)-wsDeflateWindowSize:]...)
		} else {
			keep := wsDeflateWindowSize - len(out)
			if len(d.dict) > keep {
				copy(d.dict, d.dict[len(d.dict)-keep:])
				d.dict = d.dict[:keep]
			}
			d.dict = append(d.dict, out...)
		}
	}
	return out, nil
}

// wsFrameOpName maps an RFC 6455 opcode byte to the short label the viewer uses (the
// same labels as the tshark-path wsOpcodeName, which takes tshark's decimal string).
func wsFrameOpName(op byte) string {
	switch op {
	case 0x0:
		return "continuation"
	case 0x1:
		return "text"
	case 0x2:
		return "binary"
	case 0x8:
		return "close"
	case 0x9:
		return "ping"
	case 0xA:
		return "pong"
	default:
		return "reserved"
	}
}

// wsMaxMessageBytes caps a single reassembled fragmented WebSocket message so a
// hostile peer sending endless continuation frames cannot exhaust gateway memory.
var wsMaxMessageBytes = 64 << 20

// wsFragmentAssembler reassembles fragmented RFC 6455 data messages (text/binary with
// FIN=0 followed by continuation frames until FIN=1) for one direction of a WebSocket
// connection. Control frames pass through immediately per RFC 6455 §5.4 without
// disturbing an in-progress message. Interrupted fragments (EOF, size limit, or a new
// data frame before FIN) flush as raw "continuation" so partial payloads never look
// like complete text/binary messages to protocol decoders.
type wsFragmentAssembler struct {
	op         string
	compressed bool
	buf        []byte
	frameNum   uint64
	ts         int64
	inflater   *wsInflater
}

func (a *wsFragmentAssembler) flushComplete(emit func(opcode string, payload []byte, frameNum uint64, ts int64)) {
	if a.op != "" {
		op, payload := a.op, a.buf
		if a.compressed && a.inflater != nil {
			if dec, err := a.inflater.inflate(payload); err == nil {
				payload = dec
			} else {
				// Non-data opcode keeps uninflated wire bytes out of protocol decoders.
				op = "compressed"
			}
		}
		emit(op, payload, a.frameNum, a.ts)
		a.op = ""
		a.compressed = false
		a.buf = nil
	}
}

func (a *wsFragmentAssembler) flushIncomplete(emit func(opcode string, payload []byte, frameNum uint64, ts int64)) {
	if a.op != "" {
		if a.compressed && a.inflater != nil {
			a.inflater.invalidate()
		}
		emit("continuation", a.buf, a.frameNum, a.ts)
		a.op = ""
		a.compressed = false
		a.buf = nil
	}
}

// push feeds one RFC 6455 frame. When reassembledText is non-nil on a completing
// continuation frame (tshark PDML puts the full reassembled/inflated text in
// websocket.payload.text on the FIN frame), it replaces the buffered fragment bytes.
func (a *wsFragmentAssembler) push(op string, fin bool, payload, reassembledText []byte, frameNum uint64, ts int64, emit func(opcode string, payload []byte, frameNum uint64, ts int64)) {
	a.pushFrame(op, fin, false, payload, reassembledText, frameNum, ts, emit)
}

func (a *wsFragmentAssembler) pushFrame(op string, fin, compressed bool, payload, reassembledText []byte, frameNum uint64, ts int64, emit func(opcode string, payload []byte, frameNum uint64, ts int64)) {
	switch op {
	case "continuation":
		if a.op == "" {
			if len(reassembledText) > 0 {
				emit("continuation", reassembledText, frameNum, ts)
			} else {
				emit("continuation", payload, frameNum, ts)
			}
			return
		}
		a.frameNum, a.ts = frameNum, ts
		if fin && reassembledText != nil {
			a.buf = append([]byte(nil), reassembledText...)
			a.compressed = false
			a.flushComplete(emit)
			return
		}
		a.buf = append(a.buf, payload...)
		if fin {
			a.flushComplete(emit)
		} else if len(a.buf) >= wsMaxMessageBytes {
			a.flushIncomplete(emit)
		}
	case "text", "binary":
		a.flushIncomplete(emit)
		if fin {
			if reassembledText != nil {
				emit(op, reassembledText, frameNum, ts)
			} else {
				outOp := op
				if compressed && a.inflater != nil {
					if dec, err := a.inflater.inflate(payload); err == nil {
						payload = dec
					} else {
						outOp = "compressed"
					}
				}
				emit(outOp, payload, frameNum, ts)
			}
			return
		}
		if len(payload) >= wsMaxMessageBytes {
			if compressed && a.inflater != nil {
				a.inflater.invalidate()
			}
			emit("continuation", payload, frameNum, ts)
			return
		}
		a.op = op
		a.compressed = compressed
		a.buf = append([]byte(nil), payload...)
		a.frameNum, a.ts = frameNum, ts
	default:
		// Control frames (close, ping, pong) may be interleaved inside a fragmented
		// message (RFC 6455 §5.4).
		emit(op, payload, frameNum, ts)
	}
}

// readWSFrames parses RFC 6455 frames from one direction of an upgraded connection and
// calls emit per reassembled data message (and per control frame) until r hits EOF.
// Interleaved control frames pass through immediately per RFC 6455 §5.4 without
// disturbing an in-progress fragmented data message. It unmasks frames that carry the
// mask bit (client→server frames are masked). The payload is read through a LimitReader
// rather than into a buffer of the declared length: that length is 64 bits off the wire,
// and a garbage one must cost only the bytes that arrive, not an allocation of whatever
// it claims.
func readWSFrames(r *bufio.Reader, fromClient bool, emit func(opcode string, fromClient bool, payload []byte)) {
	readWSFramesWithOpts(r, fromClient, wsDeflateConfig{}, emit)
}

func readWSFramesWithOpts(r *bufio.Reader, fromClient bool, opts wsDeflateConfig, emit func(opcode string, fromClient bool, payload []byte)) {
	var asm wsFragmentAssembler
	if opts.enabled {
		noTakeover := opts.serverNoContextTakeover
		if fromClient {
			noTakeover = opts.clientNoContextTakeover
		}
		asm.inflater = &wsInflater{noContextTakeover: noTakeover}
	}
	deliver := func(opcode string, payload []byte, _ uint64, _ int64) {
		emit(opcode, fromClient, payload)
	}
	defer asm.flushIncomplete(deliver)

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		fin := hdr[0]&0x80 != 0
		rsv1 := hdr[0]&0x40 != 0
		opcode := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		ln := uint64(hdr[1] & 0x7f)
		switch ln {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return
			}
			ln = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return
			}
			ln = binary.BigEndian.Uint64(ext[:])
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(r, mask[:]); err != nil {
				return
			}
		}
		if ln > math.MaxInt64 {
			return // no stream is that long: this is not a frame header
		}
		payload, err := io.ReadAll(io.LimitReader(r, int64(ln)))
		if err != nil || uint64(len(payload)) < ln {
			return
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
		asm.pushFrame(wsFrameOpName(opcode), fin, opts.enabled && rsv1, payload, nil, 0, 0, deliver)
	}
}
