package decode

import (
	"encoding/binary"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
)

type transportKind uint8

const (
	transportPending transportKind = iota
	transportClear                 // No recognized TLS framing; mid-record ciphertext can look like arbitrary binary data.
	transportTLS
	transportMidstreamTLS
)

type transportClassifier struct {
	kind           transportKind
	client, server recordPrefix
	buffered       []appChunk
	size           int
}

type recordPrefix struct {
	header [5]byte
	n      int
}

func (p *recordPrefix) add(data []byte) {
	p.n += copy(p.header[p.n:], data)
}

func (p recordPrefix) plausible() bool {
	h := p.header
	if p.n == 0 || h[0] < 0x14 || h[0] > 0x17 || (p.n >= 2 && h[1] != 3) || (p.n >= 3 && h[2] > 3) {
		return false
	}
	// TLS 1.2 allows up to 2 KiB of expansion over a 16 KiB fragment (RFC 5246 §6.2.3).
	return binary.BigEndian.Uint16(h[3:]) <= 18*1024
}

func (p recordPrefix) recognized() bool {
	return p.n == len(p.header) && p.plausible()
}

func (c *transportClassifier) decide(final bool) transportKind {
	client, server := c.client.plausible(), c.server.plausible()
	// A server record may precede the captured ClientHello. Keep the opportunity to
	// decrypt it until the client prefix resolves or the bounded window closes.
	if !final && (c.client.n == 0 || client && c.client.n < len(c.client.header)) {
		return transportPending
	}
	// Preserve truncated ClientHello protection when a plausible 0x16 prefix ends early.
	if client && c.client.header[0] == 0x16 {
		return transportTLS
	}
	if !client && server && c.server.n < len(c.server.header) && !final {
		return transportPending
	}
	if c.client.recognized() || c.server.recognized() {
		return transportMidstreamTLS
	}
	return transportClear
}

// Only earlier chunks need replay: the caller still owns the current one. Reassembly
// can reuse its backing storage as soon as the callback returns.
func (c *transportClassifier) feed(chunk appChunk) []appChunk {
	prefix := &c.server
	if chunk.fromClient {
		prefix = &c.client
	}
	prefix.add(chunk.data[:min(len(chunk.data), decoders.MaxPeek-c.size)])
	c.kind = c.decide(c.size+len(chunk.data) >= decoders.MaxPeek)
	if c.kind != transportPending {
		return c.release()
	}
	chunk.data = append([]byte(nil), chunk.data...)
	c.buffered = append(c.buffered, chunk)
	c.size += len(chunk.data)
	return nil
}

func (c *transportClassifier) finish() []appChunk {
	if c.kind != transportPending || c.size == 0 {
		return nil
	}
	c.kind = c.decide(true)
	return c.release()
}

func (c *transportClassifier) release() []appChunk {
	buffered := c.buffered
	c.buffered, c.size = nil, 0
	return buffered
}
