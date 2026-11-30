package decode

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
)

const maxDecoderPeek = 64 << 10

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

func decoderPeekBytes() int { return min(max(decoders.MaxPeekBytes(), 0), maxDecoderPeek) }

func decoderSNI(meta decoders.ConnMeta) string {
	for _, n := range meta.Names {
		if n.Source == "sni" {
			return n.Name
		}
	}
	return ""
}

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

// WSDecoderState selects once, on the first delivered data message rather than the
// Upgrade: prefix rules must see payload bytes, and control frames cannot select it.
// Its caller serializes Feed and Close for the lifetime of the upgraded connection.
type WSDecoderState struct {
	Meta    decoders.ConnMeta
	Dec     *decoders.Decoder
	Sess    decoders.Session
	decided bool
	Err     error
	closed  bool
}

func (s *WSDecoderState) Feed(turn decoders.Turn, frame string) ([]decoders.Message, bool, error) {
	if frame != "text" && frame != "binary" {
		return nil, false, nil
	}
	if !s.decided {
		if turn.FromClient {
			s.Meta.FirstClientBytes = append([]byte(nil), turn.Data[:min(len(turn.Data), maxDecoderPeek)]...)
		}
		if matched := decoders.Match(s.Meta); len(matched) > 0 {
			s.Dec = matched[0]
		}
		s.decided = true
	}
	if s.Dec == nil || !s.Dec.AcceptsFrame(frame) || s.Err != nil {
		return nil, false, nil
	}
	if s.Sess == nil {
		s.Sess = s.Dec.NewSession(s.Meta)
		if s.Sess == nil {
			s.Err = errors.New("decoder returned nil session")
			return nil, true, s.Err
		}
	}
	msgs, err := s.Sess.Feed(turn, frame)
	if err != nil {
		s.Err = err
	}
	return msgs, true, err
}

func (s *WSDecoderState) Close() error {
	if !s.closed {
		s.closed = true
		if s.Sess != nil {
			if err := s.Sess.Close(); err != nil && s.Err == nil {
				s.Err = err
			}
		}
	}
	return s.Err
}

// CoalesceTurns reduces RPC overhead without moving bytes across a direction change.
// The final byte's capture time is the completion time of a coarse chunk.
func CoalesceTurns(turns []decoders.Turn) []decoders.Turn {
	var out []decoders.Turn
	for _, t := range turns {
		for len(t.Data) > 0 {
			if len(out) == 0 || out[len(out)-1].FromClient != t.FromClient || len(out[len(out)-1].Data) == maxDecoderPeek {
				out = append(out, decoders.Turn{FromClient: t.FromClient})
			}
			p := &out[len(out)-1]
			n := min(len(t.Data), maxDecoderPeek-len(p.Data))
			p.Data = append(p.Data, t.Data[:n]...)
			p.TSUnixMicros = t.TSUnixMicros
			t.Data = t.Data[n:]
		}
	}
	return out
}
