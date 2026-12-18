// Package decoders routes custom-protocol traffic to a decoder host.
package decoders

import (
	"sort"
	"sync"
)

// Transport identifies the carrier after transport decryption/classification.
type Transport uint8

const (
	TCP Transport = iota
	WS
)

type Name struct{ Name, Source string }
type ConnMeta struct {
	Transport        Transport
	Names            []Name
	ServerIP         string
	ServerPort       uint32
	ClientAddr       string
	Path             string
	FirstClientBytes []byte
}

// SNI returns the first TLS SNI name carried in Names, or "".
func (m ConnMeta) SNI() string {
	for _, n := range m.Names {
		if n.Source == "sni" {
			return n.Name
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

func (d *Decoder) Name() string         { return d.registration.Descriptor.Name }
func (d *Decoder) Transport() Transport { return Transport(d.registration.Descriptor.Transport) }
func (d *Decoder) NewSession(meta ConnMeta) Session {
	return d.registration.NewSession(meta)
}
func (d *Decoder) AcceptsFrame(frame string) bool {
	frames := d.registration.Descriptor.WsFrames
	if len(frames) == 0 {
		return frame == "binary"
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

func Match(meta ConnMeta) []*Decoder {
	var out []*Decoder
	for _, d := range All() {
		if MatchesDescriptor(d.registration.Descriptor, meta, d.registration.MatchRPC) {
			out = append(out, d)
		}
	}
	return out
}
