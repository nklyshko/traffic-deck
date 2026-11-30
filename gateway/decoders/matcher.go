package decoders

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/protobuf/proto"
)

const MaxPeek = 64 * 1024

// Callbacks must be safe for concurrent calls; MatchRPC must return false when
// unavailable. ReplaceRemote clones descriptors before publishing them.
type RemoteRegistration struct {
	Descriptor *trafficv1.DecoderDescriptor
	NewSession func(ConnMeta) Session
	MatchRPC   func(ConnMeta) bool
}

func validTransport(t trafficv1.DecoderTransport) bool {
	return t == trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP || t == trafficv1.DecoderTransport_DECODER_TRANSPORT_WS
}

// ValidateDescriptor bounds every peek before a pipeline allocates its buffer.
func ValidateDescriptor(d *trafficv1.DecoderDescriptor) error {
	if d == nil || strings.TrimSpace(d.Name) == "" {
		return fmt.Errorf("decoder name is required")
	}
	if len(d.Transports) == 0 {
		return fmt.Errorf("decoder %s: transports required", d.Name)
	}
	for _, t := range d.Transports {
		if !validTransport(t) {
			return fmt.Errorf("decoder %s: invalid transport", d.Name)
		}
	}
	for _, f := range d.WsFrames {
		if f != "text" && f != "binary" {
			return fmt.Errorf("decoder %s: invalid ws frame %q", d.Name, f)
		}
	}
	for _, r := range d.Match {
		if r == nil {
			return fmt.Errorf("decoder %s: nil rule", d.Name)
		}
		if r.PeekBytes > MaxPeek {
			return fmt.Errorf("decoder %s: peek exceeds %d", d.Name, MaxPeek)
		}
		for _, t := range r.Transports {
			if !validTransport(t) || !hasTransport(d.Transports, Transport(t)) {
				return fmt.Errorf("decoder %s: invalid rule transport", d.Name)
			}
		}
		for _, p := range r.Port {
			if p == 0 || p > 65535 {
				return fmt.Errorf("decoder %s: invalid port %d", d.Name, p)
			}
		}
		for _, h := range r.Host {
			if normalizeHost(h) == "" {
				return fmt.Errorf("decoder %s: empty host", d.Name)
			}
		}
		for _, p := range r.IpPrefix {
			if _, err := parseIPPrefix(p); err != nil {
				return fmt.Errorf("decoder %s: %w", d.Name, err)
			}
		}
		for _, p := range r.Prefix {
			if p == nil || len(p.Magic) == 0 {
				return fmt.Errorf("decoder %s: empty byte prefix", d.Name)
			}
			if uint64(p.Offset)+uint64(len(p.Magic)) > MaxPeek {
				return fmt.Errorf("decoder %s: prefix exceeds %d", d.Name, MaxPeek)
			}
			if len(p.Mask) != 0 && len(p.Mask) != len(p.Magic) {
				return fmt.Errorf("decoder %s: prefix mask length differs", d.Name)
			}
		}
	}
	return nil
}

// ReplaceRemote validates and clones the whole snapshot before publishing it.
func ReplaceRemote(entries []RemoteRegistration) error {
	next := make(map[string]*Decoder, len(entries))
	for _, e := range entries {
		if err := ValidateDescriptor(e.Descriptor); err != nil {
			return err
		}
		if e.NewSession == nil {
			return fmt.Errorf("decoder %s: session factory required", e.Descriptor.Name)
		}
		e.Descriptor = proto.Clone(e.Descriptor).(*trafficv1.DecoderDescriptor)
		if _, exists := next[e.Descriptor.Name]; exists {
			return fmt.Errorf("duplicate decoder %s", e.Descriptor.Name)
		}
		next[e.Descriptor.Name] = &Decoder{registration: e}
	}
	registryMu.Lock()
	registry = next
	registryMu.Unlock()
	return nil
}

var onlyDecoder string

// OnlyDecoder limits matching before factories or RPC matchers run. This is a
// process-wide CLI test-run option, not a per-connection scope. The returned
// function restores the previous selection; scopes must not overlap.
func OnlyDecoder(name string) (restore func()) {
	registryMu.Lock()
	previous := onlyDecoder
	onlyDecoder = name
	registryMu.Unlock()
	return func() { registryMu.Lock(); onlyDecoder = previous; registryMu.Unlock() }
}

func MaxPeekBytes() int {
	registryMu.RLock()
	defer registryMu.RUnlock()
	peek := 0
	for n, d := range registry {
		if onlyDecoder != "" && n != onlyDecoder {
			continue
		}
		for _, r := range d.registration.Descriptor.Match {
			if int(r.PeekBytes) > peek {
				peek = int(r.PeekBytes)
			}
			for _, p := range r.Prefix {
				if end := int(p.Offset) + len(p.Magic); end > peek {
					peek = end
				}
			}
		}
	}
	return peek
}
func hasTransport(ts []trafficv1.DecoderTransport, t Transport) bool {
	for _, v := range ts {
		if int(v) == int(t) {
			return true
		}
	}
	return false
}

// MatchesDescriptor deliberately has no cache: RPC matchers can inspect every
// ConnMeta field, including client address and path, not merely server identity.
// Descriptors passed directly here must have passed ValidateDescriptor.
func MatchesDescriptor(d *trafficv1.DecoderDescriptor, m ConnMeta, rpc func(ConnMeta) bool) bool {
	if d == nil || !hasTransport(d.Transports, m.Transport) {
		return false
	}
	for _, r := range d.Match {
		if len(r.Transports) > 0 && !hasTransport(r.Transports, m.Transport) {
			continue
		}
		if len(r.Port) > 0 {
			ok := false
			for _, p := range r.Port {
				if p == m.ServerPort {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		identity := len(r.Host)+len(r.IpPrefix)+len(r.Prefix) > 0 || (m.Transport == WS && len(r.PathPrefix) > 0)
		hit := !identity
		for _, h := range r.Host {
			suffix := normalizeHost(h)
			for _, n := range m.Names {
				host := normalizeHost(n.Name)
				if host == suffix || strings.HasSuffix(host, "."+suffix) {
					hit = true
				}
			}
		}
		if ip, err := netip.ParseAddr(m.ServerIP); err == nil {
			for _, p := range r.IpPrefix {
				prefix, err := parseIPPrefix(p)
				if err == nil && prefix.Contains(ip.Unmap()) {
					hit = true
				}
			}
		}
		for _, p := range r.Prefix {
			end := uint64(p.Offset) + uint64(len(p.Magic))
			if end > uint64(len(m.FirstClientBytes)) {
				continue
			}
			ok := true
			for i, b := range p.Magic {
				mask := byte(255)
				if len(p.Mask) > 0 {
					mask = p.Mask[i]
				}
				if m.FirstClientBytes[int(p.Offset)+i]&mask != b&mask {
					ok = false
					break
				}
			}
			if ok {
				hit = true
			}
		}
		if m.Transport == WS {
			for _, p := range r.PathPrefix {
				if strings.HasPrefix(m.Path, p) {
					hit = true
				}
			}
		}
		if hit && (!r.NeedsRpc || (rpc != nil && rpc(m))) {
			return true
		}
	}
	return false
}
func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimRight(h, ".")
}
func parseIPPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid IP prefix %q", s)
		}
		return p.Masked(), nil
	}
	parts := strings.Split(strings.TrimSuffix(s, "."), ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Prefix{}, fmt.Errorf("invalid dotted prefix %q", s)
	}
	var octets [4]byte
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 8)
		if err != nil || p == "" {
			return netip.Prefix{}, fmt.Errorf("invalid dotted prefix %q", s)
		}
		octets[i] = byte(v)
	}
	return netip.PrefixFrom(netip.AddrFrom4(octets), 8*len(parts)), nil
}
