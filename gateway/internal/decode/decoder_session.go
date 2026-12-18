package decode

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
)

func tcpConnMeta(sni, serverHost, serverPort, clientAddr string) decoders.ConnMeta {
	port, _ := strconv.ParseUint(serverPort, 10, 16)
	m := decoders.ConnMeta{Transport: decoders.TCP, ServerPort: uint32(port), ClientAddr: clientAddr}
	if sni != "" {
		m.Names = append(m.Names, decoders.Name{Name: sni, Source: "sni"})
	}
	if net.ParseIP(serverHost) != nil {
		m.ServerIP = serverHost
	} else if serverHost != "" {
		m.Names = append(m.Names, decoders.Name{Name: serverHost, Source: "host"})
	}
	return m
}

func wsConnMeta(f *Flow, sni string) decoders.ConnMeta {
	host, port, _ := net.SplitHostPort(f.DstAddr)
	m := tcpConnMeta(sni, host, port, f.SrcAddr)
	m.Transport, m.Path = decoders.WS, f.Path
	if f.Authority != "" {
		m.Names = append(m.Names, decoders.Name{Name: f.Authority, Source: "authority"})
	}
	return m
}

func decoderPeekBytes() int { return min(max(decoders.MaxPeekBytes(), 0), decoders.MaxPeek) }

func decoderError(name string, err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	return name + ": " + line
}

// DecoderFailure also indexes failures after messages were emitted; those messages and
// the flow's raw bytes remain useful even though the decoder stopped framing it.
func DecoderFailure(f *Flow, name string, err error) *UndecodedConn {
	detail := decoderError(name, err)
	f.Error = detail
	connID := f.ConnectionID
	if connID == "" {
		connID = f.ID
	}
	return &UndecodedConn{ConnectionID: connID, Transport: "tcp", Client: f.SrcAddr,
		Server: f.DstAddr, JA4: f.JA4, Reason: UndecodedDecoderFailed, Detail: detail,
		FirstTSMicros: f.TSUnixMicros, BytesUp: uint64(len(f.RequestBody)), BytesDown: uint64(len(f.ResponseBody))}
}

var (
	// wsPendingByteLimit and wsPendingFrameLimit bound WebSocket frames held while
	// waiting for client payload bytes so a server-only stream cannot grow memory
	// without limit.
	wsPendingByteLimit  = 16 << 20
	wsPendingFrameLimit = 4096
)

type wsPendingFrame struct {
	turn  decoders.Turn
	frame string
	tag   any
}

// WSFrameResult is the decoded (or raw pass-through) outcome for one WebSocket
// frame once decoder selection has completed. Handled is true when a selected
// decoder accepted the frame, even if feeding it failed or emitted zero messages.
type WSFrameResult struct {
	Turn     decoders.Turn
	Frame    string
	Tag      any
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

func (s *WSDecoderState) Feed(turn decoders.Turn, frame string, tag any) []WSFrameResult {
	if frame != "text" && frame != "binary" {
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
	if matched := decoders.Match(s.Meta); len(matched) > 0 {
		s.Dec = matched[0]
	}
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
	}
	return flushed, s.Err
}

// EmitResults applies a batch of WebSocket frame outcomes to f and invokes emit
// for each resulting decoded or raw pass-through message. It returns true when
// at least one frame was claimed by the selected decoder.
//
// When a WSFrameResult carries a *Message Tag (pushed capture path), raw
// pass-through frames re-emit that original message and decoded messages inherit
// its FrameNumber. When Tag is a uint64 (pcap stitcher), FrameNumber is set from
// that value.
func (s *WSDecoderState) EmitResults(f *Flow, results []WSFrameResult, emit func(*Message)) bool {
	handled := false
	for _, res := range results {
		var frameNum uint64
		orig, isOrig := res.Tag.(*Message)
		if isOrig {
			frameNum = orig.FrameNumber
		} else {
			frameNum, _ = res.Tag.(uint64)
		}
		if res.Handled {
			handled = true
			// Keep every claimed payload, including partial frames and the failing chunk.
			if res.Turn.FromClient {
				f.RequestBody = append(f.RequestBody, res.Turn.Data...)
				f.RequestBytes = uint64(len(f.RequestBody))
			} else {
				f.ResponseBody = append(f.ResponseBody, res.Turn.Data...)
			}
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
					Payload:     fr.Payload,
					Raw:         res.Turn.Data,
					Metadata:    fr.Fields,
					DecoderName: s.Dec.Name(),
				})
			}
			if res.Err != nil {
				DecoderFailure(f, s.Dec.Name(), res.Err)
			}
		}
		if !res.Handled || res.Err != nil {
			if isOrig {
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

// CoalesceTurns reduces RPC overhead without moving bytes across a direction change.
// The final byte's capture time is the completion time of a coarse chunk.
func CoalesceTurns(turns []decoders.Turn) []decoders.Turn {
	var out []decoders.Turn
	for _, t := range turns {
		for len(t.Data) > 0 {
			if len(out) == 0 || out[len(out)-1].FromClient != t.FromClient || len(out[len(out)-1].Data) == decoders.MaxPeek {
				out = append(out, decoders.Turn{FromClient: t.FromClient})
			}
			p := &out[len(out)-1]
			n := min(len(t.Data), decoders.MaxPeek-len(p.Data))
			p.Data = append(p.Data, t.Data[:n]...)
			p.TSUnixMicros = t.TSUnixMicros
			t.Data = t.Data[n:]
		}
	}
	return out
}
