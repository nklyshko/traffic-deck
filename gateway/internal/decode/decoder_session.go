package decode

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	"github.com/nklyshko/traffic-deck/gateway/decoders/remote"
)

type tcpEndpoint struct {
	sni        string
	serverHost string
	serverPort string
	clientAddr string
}

func packetTCPConnMeta(ep tcpEndpoint) decoders.ConnMeta {
	port, _ := strconv.ParseUint(ep.serverPort, 10, 16)
	m := decoders.ConnMeta{Transport: decoders.TCP, ServerPort: uint32(port), ClientAddr: ep.clientAddr}
	if ep.sni != "" {
		m.Names = append(m.Names, decoders.Name{Value: ep.sni, Source: decoders.NameSourceSNI})
	}
	if net.ParseIP(ep.serverHost) != nil {
		m.ServerIP = ep.serverHost
	} else if ep.serverHost != "" {
		m.Names = append(m.Names, decoders.Name{Value: ep.serverHost, Source: decoders.NameSourceHost})
	}
	return m
}

// WSConnMeta upgrades a TCP ConnMeta with WebSocket transport, request path, and
// authority hostname while keeping TCP provenance extraction separate per source.
func WSConnMeta(base decoders.ConnMeta, path, authority string) decoders.ConnMeta {
	base.Transport, base.Path = decoders.WS, path
	if authority != "" {
		base.Names = append(base.Names, decoders.Name{Value: authority, Source: decoders.NameSourceAuthority})
	}
	return base
}

func packetWSConnMeta(f *Flow, sni string) decoders.ConnMeta {
	host, port, _ := net.SplitHostPort(f.DstAddr)
	return WSConnMeta(packetTCPConnMeta(tcpEndpoint{sni: sni, serverHost: host, serverPort: port, clientAddr: f.SrcAddr}), f.Path, f.Authority)
}

// PeekBytes returns the bounded client-byte peek window required across all registered
// decoders (at least 1 byte, at most decoders.MaxPeek).
func PeekBytes() int { return min(max(decoders.MaxPeekBytes(), 1), decoders.MaxPeek) }

// OpenTCPSession picks the first matching TCP decoder for meta and opens its session.
// A nil decoder means no match; a non-nil decoder with a non-nil error means the
// matched decoder refused to open a session.
func OpenTCPSession(meta decoders.ConnMeta) (*decoders.Decoder, decoders.Session, error) {
	dec := decoders.MatchFirst(meta)
	if dec == nil {
		return nil, nil, nil
	}
	sess := dec.NewSession(meta)
	if sess == nil {
		return dec, nil, errors.New("decoder returned nil session")
	}
	return dec, sess, nil
}

func decoderError(name string, err error) string {
	if errors.Is(err, remote.ErrUnavailable) {
		return name + ": " + remote.ErrUnavailable.Error()
	}
	line, _, _ := strings.Cut(err.Error(), "\n")
	return name + ": " + line
}

// SetDecoderError records a decoder's first error line on f alongside any existing
// source error. Callers invoke it once on flow completion; WebSocket decoder failures
// stay on the WebSocket flow rather than creating an undecoded connection row.
func SetDecoderError(f *Flow, name string, err error) string {
	detail := decoderError(name, err)
	if f.DecoderError == "" {
		f.DecoderError = detail
	} else {
		f.DecoderError += "; " + detail
	}
	if f.Error == "" {
		f.Error = detail
	} else {
		f.Error += "; " + detail
	}
	return detail
}

// DecoderFailure records a raw-TCP decoder failure on f and returns its UndecodedConn
// row (L4 transport "tcp"). Failures after messages were emitted are also indexed so
// those messages and the flow's raw bytes remain useful even though framing stopped.
func DecoderFailure(f *Flow, name string, err error) *UndecodedConn {
	detail := SetDecoderError(f, name, err)
	connID := f.ConnectionID
	if connID == "" {
		connID = f.ID
	}
	return &UndecodedConn{ConnectionID: connID, Transport: "tcp", Client: f.SrcAddr,
		Server: f.DstAddr, JA4: f.JA4, Reason: UndecodedDecoderFailed, Detail: detail,
		FirstTSMicros: f.TSUnixMicros, LastTSMicros: f.TSUnixMicros, PcapOffset: -1,
		BytesUp: uint64(len(f.RequestBody)), BytesDown: uint64(len(f.ResponseBody))}
}

func DecodedTCPMessage(flowID, decoderName string, m decoders.Message) *Message {
	return &Message{
		ID:           uuid.NewString(),
		FlowID:       flowID,
		TSUnixMicros: m.TSUnixMicros,
		FromClient:   m.FromClient,
		Opcode:       decoderName,
		ContentType:  m.ContentType,
		DecoderName:  decoderName,
		Payload:      m.Payload,
		Raw:          m.Raw,
		Metadata:     m.Fields,
	}
}

var (
	// wsPendingByteLimit and wsPendingFrameLimit bound WebSocket frames held while
	// waiting for client payload bytes so a server-only stream cannot grow memory
	// without limit.
	wsPendingByteLimit  = 16 << 20
	wsPendingFrameLimit = 4096
)

// WSFrameTag carries caller provenance through WSDecoderState buffering so
// EmitResults preserves packet frame numbers (pcap stitcher) or original pushed
// messages (mitmproxy) without untyped assertions.
type WSFrameTag struct {
	FrameNumber uint64
	Original    *Message
}

type wsPendingFrame struct {
	turn  decoders.Turn
	frame string
	tag   WSFrameTag
}

// WSFrameResult is the decoded (or raw pass-through) outcome for one WebSocket
// frame once decoder selection has completed. Handled is true when a selected
// decoder accepted the frame, even if feeding it failed or emitted zero messages.
type WSFrameResult struct {
	Turn     decoders.Turn
	Frame    string
	Tag      WSFrameTag
	Messages []decoders.Message
	Handled  bool
	Err      error
}

// WSDecoderState selects once, waiting for client payload bytes whenever a
// registered WebSocket decoder depends on FirstClientBytes (prefix, RPC, or
// peek_bytes). Earlier server frames are buffered and replayed once client
// bytes arrive, the pending bound is reached, or Close runs. Control frames
// never trigger selection and pass through raw immediately.
// Its caller serializes Feed and Close for the lifetime of the upgraded connection.
type WSDecoderState struct {
	Meta         decoders.ConnMeta
	Dec          *decoders.Decoder
	Sess         decoders.Session
	decided      bool
	Err          error
	closed       bool
	pending      []wsPendingFrame
	pendingBytes int
}

func (s *WSDecoderState) Feed(turn decoders.Turn, frame string, tag WSFrameTag) []WSFrameResult {
	if frame != decoders.WSFrameText && frame != decoders.WSFrameBinary {
		return []WSFrameResult{{Turn: turn, Frame: frame, Tag: tag}}
	}
	if !s.decided {
		if turn.FromClient && len(turn.Data) > 0 {
			s.Meta.FirstClientBytes = append([]byte(nil), turn.Data[:min(len(turn.Data), decoders.MaxPeek)]...)
			return s.decideAndFlush(wsPendingFrame{turn: turn, frame: frame, tag: tag})
		}
		if decoders.NeedsClientBytes(s.Meta) &&
			len(s.pending) < wsPendingFrameLimit &&
			s.pendingBytes+len(turn.Data) <= wsPendingByteLimit {
			cp := turn
			cp.Data = append([]byte(nil), turn.Data...)
			s.pending = append(s.pending, wsPendingFrame{turn: cp, frame: frame, tag: tag})
			s.pendingBytes += len(cp.Data)
			return nil
		}
		return s.decideAndFlush(wsPendingFrame{turn: turn, frame: frame, tag: tag})
	}
	return []WSFrameResult{s.processFrame(wsPendingFrame{turn: turn, frame: frame, tag: tag})}
}

func (s *WSDecoderState) decideAndFlush(extra ...wsPendingFrame) []WSFrameResult {
	s.Dec = decoders.MatchFirst(s.Meta)
	s.decided = true
	pending := s.pending
	s.pending, s.pendingBytes = nil, 0
	out := make([]WSFrameResult, 0, len(pending)+len(extra))
	for _, f := range pending {
		out = append(out, s.processFrame(f))
	}
	for _, f := range extra {
		out = append(out, s.processFrame(f))
	}
	return out
}

func (s *WSDecoderState) processFrame(f wsPendingFrame) WSFrameResult {
	res := WSFrameResult{Turn: f.turn, Frame: f.frame, Tag: f.tag}
	if s.Dec == nil || !s.Dec.AcceptsFrame(f.frame) || s.Err != nil {
		return res
	}
	res.Handled = true
	if s.Sess == nil {
		s.Sess = s.Dec.NewSession(s.Meta)
		if s.Sess == nil {
			s.Err = errors.New("decoder returned nil session")
			res.Err = s.Err
			return res
		}
	}
	msgs, err := s.Sess.Feed(f.turn, f.frame)
	res.Messages = msgs
	if err != nil {
		s.Err = err
		res.Err = err
		_ = s.Sess.Close()
		s.Sess = nil
	}
	return res
}

func (s *WSDecoderState) Close() ([]WSFrameResult, error) {
	if s.closed {
		return nil, s.Err
	}
	s.closed = true
	var flushed []WSFrameResult
	if !s.decided {
		if len(s.pending) > 0 {
			flushed = s.decideAndFlush()
		} else {
			s.decided = true
		}
	}
	if s.Sess != nil {
		if err := s.Sess.Close(); err != nil && s.Err == nil {
			s.Err = err
		}
		s.Sess = nil
	}
	return flushed, s.Err
}

// EmitResults applies a batch of WebSocket frame outcomes to f and invokes emit
// for each resulting decoded or raw pass-through message. It returns true when
// at least one frame was claimed by the selected decoder.
//
// When a WSFrameResult carries Tag.Original (pushed capture path), raw
// pass-through frames re-emit that original message and decoded messages inherit
// its FrameNumber. Otherwise FrameNumber is taken from Tag.FrameNumber.
func (s *WSDecoderState) EmitResults(f *Flow, results []WSFrameResult, emit func(*Message)) bool {
	handled := false
	for _, res := range results {
		frameNum := res.Tag.FrameNumber
		orig := res.Tag.Original
		if orig != nil {
			frameNum = orig.FrameNumber
		}
		if res.Handled {
			handled = true
			// Keep every claimed payload, including partial frames and the failing chunk.
			f.AppendBody(res.Turn.FromClient, res.Turn.Data)
			for _, fr := range res.Messages {
				emit(&Message{
					ID:           uuid.NewString(),
					FlowID:       f.ID,
					FrameNumber:  frameNum,
					TSUnixMicros: fr.TSUnixMicros,
					FromClient:   fr.FromClient,
					// The WebSocket opcode this protocol frame arrived in, not the
					// protocol's own — that is in Metadata, where it cannot be confused
					// with a control frame of the same name.
					Opcode:      res.Frame,
					ContentType: fr.ContentType,
					Payload:     fr.Payload,
					Raw:         fr.Raw,
					Metadata:    fr.Fields,
					DecoderName: s.Dec.Name(),
				})
			}
		}
		if !res.Handled || res.Err != nil {
			if orig != nil {
				emit(orig)
			} else {
				emit(&Message{
					ID:           uuid.NewString(),
					FlowID:       f.ID,
					FrameNumber:  frameNum,
					TSUnixMicros: res.Turn.TSUnixMicros,
					FromClient:   res.Turn.FromClient,
					Opcode:       res.Frame,
					Payload:      res.Turn.Data,
				})
			}
		}
	}
	return handled
}

const batchCoalesceBytes = remote.MaxChunkBytes

type turnCoalescer struct {
	pending decoders.Turn
}

func (c *turnCoalescer) add(t decoders.Turn, emit func(decoders.Turn)) {
	if len(c.pending.Data) > 0 && c.pending.FromClient != t.FromClient {
		c.flush(emit)
	}
	for len(t.Data) > 0 {
		n := min(len(t.Data), batchCoalesceBytes-len(c.pending.Data))
		c.pending.FromClient, c.pending.TSUnixMicros = t.FromClient, t.TSUnixMicros
		c.pending.Data = append(c.pending.Data, t.Data[:n]...)
		t.Data = t.Data[n:]
		if len(c.pending.Data) == batchCoalesceBytes {
			c.flush(emit)
		}
	}
}

func (c *turnCoalescer) flush(emit func(decoders.Turn)) {
	if len(c.pending.Data) == 0 {
		return
	}
	emit(c.pending)
	c.pending = decoders.Turn{}
}

// CoalesceTurns reduces RPC overhead without moving bytes across a direction change.
// The final byte's capture time is the completion time of a coarse chunk.
func CoalesceTurns(turns []decoders.Turn) []decoders.Turn {
	var out []decoders.Turn
	var c turnCoalescer
	emit := func(t decoders.Turn) { out = append(out, t) }
	for _, t := range turns {
		c.add(t, emit)
	}
	c.flush(emit)
	return out
}
