package decode

// Live WebSocket decode. A WebSocket connection begins as an HTTP/1.1 Upgrade request
// answered with 101 Switching Protocols (handled in livehttp.go); after that both
// directions carry RFC 6455 frames over the same TLS-decrypted byte streams. We parse
// those frames here and emit a Message per frame, like the custom-decoder live path.

import (
	"bufio"
	"encoding/binary"
	"io"
	"math"
)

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
	op       string
	buf      []byte
	frameNum uint64
	ts       int64
}

func (a *wsFragmentAssembler) flushComplete(emit func(opcode string, payload []byte, frameNum uint64, ts int64)) {
	if a.op != "" {
		emit(a.op, a.buf, a.frameNum, a.ts)
		a.op = ""
		a.buf = nil
	}
}

func (a *wsFragmentAssembler) flushIncomplete(emit func(opcode string, payload []byte, frameNum uint64, ts int64)) {
	if a.op != "" {
		emit("continuation", a.buf, a.frameNum, a.ts)
		a.op = ""
		a.buf = nil
	}
}

// push feeds one RFC 6455 frame. When reassembledText is non-nil on a completing
// continuation frame (tshark PDML puts the full reassembled/inflated text in
// websocket.payload.text on the FIN frame), it replaces the buffered fragment bytes.
func (a *wsFragmentAssembler) push(op string, fin bool, payload, reassembledText []byte, frameNum uint64, ts int64, emit func(opcode string, payload []byte, frameNum uint64, ts int64)) {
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
				emit(op, payload, frameNum, ts)
			}
			return
		}
		if len(payload) >= wsMaxMessageBytes {
			emit("continuation", payload, frameNum, ts)
			return
		}
		a.op = op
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
	var asm wsFragmentAssembler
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
		asm.push(wsFrameOpName(opcode), fin, payload, nil, 0, 0, deliver)
	}
}
