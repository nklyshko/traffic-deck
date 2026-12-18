package decode

import (
	"bytes"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
)

func TestTransportClientPrefix(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want transportKind
	}{
		{"handshake", []byte{0x16, 3, 1, 0, 64}, transportTLS},
		{"application data", []byte{0x17, 3, 3, 0, 32}, transportMidstreamTLS},
		{"binary without server reply", []byte{0, 0xaa}, transportClear},
		{"invalid version", []byte{0x16, 3, 0xff}, transportClear},
		{"impossible length", []byte{0x17, 3, 3, 0x48, 1}, transportClear},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for split := 1; split <= len(tc.data); split++ {
				var c transportClassifier
				c.feed(appChunk{fromClient: true, data: tc.data[:split]})
				if c.kind == transportPending && split < len(tc.data) {
					c.feed(appChunk{fromClient: true, data: tc.data[split:]})
				}
				if c.kind != tc.want {
					t.Fatalf("split %d: got %v, want %v", split, c.kind, tc.want)
				}
			}
		})
	}
}

func TestTransportReplay(t *testing.T) {
	var c transportClassifier
	ts := time.Unix(42, 0)
	data := []byte{0x17}
	c.feed(appChunk{false, data, ts})
	data[0] = 0
	c.feed(appChunk{true, data, ts.Add(time.Second)})
	data[0] = 1
	if c.kind != transportPending {
		t.Fatal("incomplete server header discarded")
	}
	prior := c.feed(appChunk{false, data, ts.Add(2 * time.Second)})
	if c.kind != transportClear || len(prior) != 2 || prior[0].fromClient || !prior[1].fromClient ||
		!prior[0].ts.Equal(ts) || !prior[1].ts.Equal(ts.Add(time.Second)) ||
		!bytes.Equal(prior[0].data, []byte{0x17}) || !bytes.Equal(prior[1].data, []byte{0}) {
		t.Fatalf("kind=%v prior=%+v", c.kind, prior)
	}
	if len(c.finish()) != 0 {
		t.Fatal("replayed twice")
	}
}

func TestTransportFinalization(t *testing.T) {
	for _, size := range []int{5, decoders.MaxPeek, 2 * decoders.MaxPeek} {
		var c transportClassifier
		data := make([]byte, size)
		copy(data, []byte{0x17, 3, 3, 0, 32})
		c.feed(appChunk{data: data})
		if size >= decoders.MaxPeek && c.kind == transportPending {
			t.Fatal("buffered past peek limit")
		}
		c.finish()
		if c.kind != transportMidstreamTLS {
			t.Fatalf("size %d: got %v", size, c.kind)
		}
	}
}

func TestTransportIncompletePrefixFinalization(t *testing.T) {
	t.Run("one-byte server greeting clears at EOF", func(t *testing.T) {
		var c transportClassifier
		c.feed(appChunk{fromClient: false, data: []byte{0x17}})
		c.feed(appChunk{fromClient: true, data: []byte{0x00, 0xaa}})
		if c.kind != transportPending {
			t.Fatalf("got %v, want pending before EOF", c.kind)
		}
		prior := c.finish()
		if c.kind != transportClear || len(prior) != 2 {
			t.Fatalf("kind=%v prior=%d, want clear with 2 buffered chunks", c.kind, len(prior))
		}
	})

	t.Run("one-byte server greeting clears at peek limit", func(t *testing.T) {
		var c transportClassifier
		c.feed(appChunk{fromClient: false, data: []byte{0x17}})
		client := make([]byte, decoders.MaxPeek)
		client[1] = 0xaa
		prior := c.feed(appChunk{fromClient: true, data: client})
		if c.kind != transportClear || len(prior) != 1 {
			t.Fatalf("kind=%v prior=%d, want clear with 1 buffered chunk", c.kind, len(prior))
		}
	})

	t.Run("one-byte server greeting blocks once TLS header completes", func(t *testing.T) {
		var c transportClassifier
		c.feed(appChunk{fromClient: false, data: []byte{0x17}})
		c.feed(appChunk{fromClient: true, data: []byte{0x00, 0xaa}})
		c.feed(appChunk{fromClient: false, data: []byte{3, 3, 0, 2, 1, 2}})
		if c.kind != transportMidstreamTLS {
			t.Fatalf("got %v, want midstream TLS", c.kind)
		}
	})

	t.Run("incomplete client prefix at EOF preserves handshake protection", func(t *testing.T) {
		for _, tc := range []struct {
			prefix []byte
			want   transportKind
		}{
			{[]byte{0x16}, transportTLS},
			{[]byte{0x16, 3, 1, 0}, transportTLS},
			{[]byte{0x17}, transportClear},
			{[]byte{0x17, 3}, transportClear},
		} {
			var c transportClassifier
			c.feed(appChunk{fromClient: true, data: tc.prefix})
			if c.kind != transportPending {
				t.Fatalf("prefix %x: got %v, want pending", tc.prefix, c.kind)
			}
			c.finish()
			if c.kind != tc.want {
				t.Fatalf("prefix %x: got %v at EOF, want %v", tc.prefix, c.kind, tc.want)
			}
		}
	})
}
