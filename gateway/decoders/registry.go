// Package decoders routes custom-protocol traffic to a decoder host.
package decoders

import (
	"sort"
	"strings"
	"sync"
)

func ProtocolLabel(name string) string { return strings.ToUpper(name) }

// Transport identifies the carrier after transport decryption/classification.
type Transport uint8

const (
	TCP Transport = iota
	WS
)

const (
	NameSourceSNI       = "sni"
	NameSourceHost      = "host"
	NameSourceAuthority = "authority"
	NameSourceIP        = "ip"

	WSFrameBinary = "binary"
	WSFrameText   = "text"
)

type Name struct{ Value, Source string }
type ConnMeta struct {
	Transport        Transport
	Names            []Name
	ServerIP         string
	ServerPort       uint32
	ClientAddr       string
	Path             string
	FirstClientBytes []byte
}

func (m ConnMeta) SNI() string {
	for _, n := range m.Names {
		if n.Source == NameSourceSNI {
			return n.Value
		}
	}
	return ""
}

type Turn struct {
	FromClient   bool
	Data         []byte
	TSUnixMicros int64
}
type Message struct {
	FromClient   bool
	Payload      []byte
	Raw          []byte
	ContentType  string
	TSUnixMicros int64
	// Protocol header fields stay separate from the carrier's opcode.
	Fields map[string]string
}

type Session interface {
	Feed(Turn, string) ([]Message, error)
	Close() error
}

// Decoder holds an immutable descriptor snapshot so registry replacement does
// not change routing or factories already selected for a connection.
type Decoder struct{ registration RemoteRegistration }

func (d *Decoder) Name() string { return d.registration.Descriptor.Name }
func (d *Decoder) Transport() Transport {
	t, _ := TransportFromProto(d.registration.Descriptor.Transport)
	return t
}
func (d *Decoder) NewSession(meta ConnMeta) Session {
	return d.registration.NewSession(meta)
}
func (d *Decoder) AcceptsFrame(frame string) bool {
	frames := d.registration.Descriptor.WsFrames
	if len(frames) == 0 {
		return frame == WSFrameBinary
	}
	for _, f := range frames {
		if f == frame {
			return true
		}
	}
	return false
}

type registrationKey struct {
	name      string
	transport Transport
}

var registryMu sync.RWMutex
var registry = map[registrationKey]*Decoder{}

func All() []*Decoder {
	registryMu.RLock()
	out := make([]*Decoder, 0, len(registry))
	for name, d := range registry {
		if onlyDecoder == "" || name.name == onlyDecoder {
			out = append(out, d)
		}
	}
	registryMu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name() != out[j].Name() {
			return out[i].Name() < out[j].Name()
		}
		return out[i].Transport() < out[j].Transport()
	})
	return out
}

// MatchFirst returns the first matching decoder in deterministic registry order
// without evaluating later matchers, avoiding unnecessary remote match RPCs.
func MatchFirst(meta ConnMeta) *Decoder {
	for _, d := range All() {
		if MatchesDescriptor(d.registration.Descriptor, meta, d.registration.MatchRPC) {
			return d
		}
	}
	return nil
}
