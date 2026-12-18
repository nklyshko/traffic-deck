package decode

import (
	"bytes"
	"fmt"
	"testing"

	"golang.org/x/net/http2"
)

func TestRecognizeHTTP2ServerSettings(t *testing.T) {
	settings := func(values ...http2.Setting) []byte {
		var b bytes.Buffer
		if err := http2.NewFramer(&b, nil).WriteSettings(values...); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	raw := func(flags http2.Flags, streamID uint32, payload []byte) []byte {
		var b bytes.Buffer
		if err := http2.NewFramer(&b, nil).WriteRawFrame(http2.FrameSettings, flags, streamID, payload); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	reserved := settings()
	reserved[5] |= 0x80
	oversized := raw(0, 0, make([]byte, (1<<14)+1))
	maxLength := settings()
	maxLength[0], maxLength[1], maxLength[2] = 0xff, 0xff, 0xff

	for _, tt := range []struct {
		name string
		wire []byte
	}{
		{"empty", settings()},
		{"ack", raw(http2.FlagSettingsAck, 0, nil)},
		{"known", settings(http2.Setting{ID: http2.SettingHeaderTableSize, Val: 4096})},
		{"unknown", settings(http2.Setting{ID: http2.SettingID(0xffff), Val: 0xffffffff})},
		{"unknown flags", raw(http2.Flags(0x80), 0, nil)},
		{"reserved stream bit", reserved},
		{"invalid enable push", settings(http2.Setting{ID: http2.SettingEnablePush, Val: 2})},
		{"invalid initial window", settings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 31})},
		{"invalid small frame size", settings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: (1 << 14) - 1})},
		{"invalid large frame size", settings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: 1 << 24})},
		{"invalid tuple length", raw(0, 0, []byte{0})},
		{"ack payload", raw(http2.FlagSettingsAck, 0, make([]byte, 6))},
		{"oversized", oversized},
		{"oversized header only", oversized[:9]},
		{"maximum length header only", maxLength},
		{"payload not received", settings(http2.Setting{ID: http2.SettingHeaderTableSize, Val: 4096})[:9]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := recognizeHTTP2(nil, tt.wire); got != nativeRecognized {
				t.Fatalf("recognizeHTTP2(nil, %x) = %v, want recognized", tt.wire[:min(9, len(tt.wire))], got)
			}
		})
	}
}

func TestRecognizeHTTP2Fragmented(t *testing.T) {
	preface := []byte(http2.ClientPreface)
	for n := 1; n <= len(preface); n++ {
		t.Run(fmt.Sprintf("client/%d", n), func(t *testing.T) {
			want := nativeNeedMore
			if n >= len("PRI * HTTP/2.0\r\n") {
				want = nativeRecognized
			}
			if got := recognizeHTTP2(preface[:n], nil); got != want {
				t.Fatalf("recognizeHTTP2(%q, nil) = %v, want %v", preface[:n], got, want)
			}
		})
	}

	var b bytes.Buffer
	if err := http2.NewFramer(&b, nil).WriteSettings(http2.Setting{ID: http2.SettingHeaderTableSize, Val: 4096}); err != nil {
		t.Fatal(err)
	}
	header := b.Bytes()[:9]
	for _, reserved := range []bool{false, true} {
		wire := bytes.Clone(header)
		if reserved {
			wire[5] |= 0x80
		}
		for n := 1; n <= len(wire); n++ {
			t.Run(fmt.Sprintf("server/reserved=%v/%d", reserved, n), func(t *testing.T) {
				want := nativeNeedMore
				if n == len(wire) {
					want = nativeRecognized
				}
				if got := recognizeHTTP2(nil, wire[:n]); got != want {
					t.Fatalf("recognizeHTTP2(nil, %x) = %v, want %v", wire[:n], got, want)
				}
			})
		}
	}

	// Bad lengths and flags must not make ownership depend on fragmentation.
	for _, tt := range []struct {
		name   string
		header []byte
	}{
		{"oversized", []byte{0xff, 0xff, 0xff, byte(http2.FrameSettings), 0, 0, 0, 0, 0}},
		{"ASCII length bytes", []byte{'M', 'A', 'X', byte(http2.FrameSettings), 0, 0, 0, 0, 0}},
		{"bad tuple length", []byte{0, 0, 1, byte(http2.FrameSettings), 0, 0, 0, 0, 0}},
		{"ack payload", []byte{0, 0, 6, byte(http2.FrameSettings), byte(http2.FlagSettingsAck), 0, 0, 0, 0}},
	} {
		for n := 1; n <= len(tt.header); n++ {
			t.Run(fmt.Sprintf("malformed/%s/%d", tt.name, n), func(t *testing.T) {
				want := nativeNeedMore
				if n == len(tt.header) {
					want = nativeRecognized
				}
				if got := recognizeHTTP2(nil, tt.header[:n]); got != want {
					t.Fatalf("recognizeHTTP2(nil, %x) = %v, want %v", tt.header[:n], got, want)
				}
			})
		}
	}
}

func TestRecognizeHTTP2RejectsOtherProtocols(t *testing.T) {
	for _, tt := range []struct {
		name           string
		client, server []byte
	}{
		{name: "empty"},
		{name: "client binary MAX", client: []byte{'M', 'A', 'X', 0, 0xff}},
		{name: "client mismatched preface", client: []byte("PRX")},
		{name: "server ASCII greeting", server: []byte("220 custom ready\r\n")},
		{name: "server MAX", server: []byte("MAX custom ready\r\n")},
		{name: "server wrong type partial", server: []byte{0, 0, 0, byte(http2.FrameData)}},
		{name: "server wrong type", server: []byte{0, 0, 0, byte(http2.FramePing), 0, 0, 0, 0, 0}},
		{name: "server wrong stream", server: []byte{0, 0, 0, byte(http2.FrameSettings), 0, 0, 0, 0, 1}},
		{name: "server wrong stream partial", server: []byte{0, 0, 0, byte(http2.FrameSettings), 0, 0x81}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := recognizeHTTP2(tt.client, tt.server); got != nativeNotRecognized {
				t.Fatalf("recognizeHTTP2(%x, %x) = %v, want not recognized", tt.client, tt.server, got)
			}
		})
	}
}

func TestRecognizeHTTP2FragmentedGreeting(t *testing.T) {
	greeting := []byte("MAX custom ready\r\n")
	for n := 1; n <= len(greeting); n++ {
		want := nativeNotRecognized
		if n < 4 {
			want = nativeNeedMore
		}
		if got := recognizeHTTP2(nil, greeting[:n]); got != want {
			t.Errorf("recognizeHTTP2(nil, %q) = %v, want %v", greeting[:n], got, want)
		}
	}
}

func TestRecognizeHTTP2Directions(t *testing.T) {
	settings := []byte{0, 0, 0, byte(http2.FrameSettings), 0, 0, 0, 0, 0}
	for _, tt := range []struct {
		name           string
		client, server []byte
		want           nativeRecognition
	}{
		{"client pending server rejected", []byte("PRI"), []byte("custom greeting"), nativeNeedMore},
		{"client rejected server pending", []byte("MAX"), settings[:8], nativeNeedMore},
		{"client pending server recognized", []byte("PRI"), settings, nativeRecognized},
		{"client rejected server recognized", []byte("MAX"), settings, nativeRecognized},
		{"client recognized server rejected", []byte(http2.ClientPreface), []byte("custom greeting"), nativeRecognized},
		{"client malformed after request line", []byte("PRI * HTTP/2.0\r\nbroken"), nil, nativeRecognized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := recognizeHTTP2(tt.client, tt.server); got != tt.want {
				t.Fatalf("recognizeHTTP2(%x, %x) = %v, want %v", tt.client, tt.server, got, tt.want)
			}
		})
	}
}
