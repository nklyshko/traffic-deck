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

const (
	MaxPeek            = 64 * 1024
	MaxDescriptorBytes = 256 * 1024
)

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
	if proto.Size(d) > MaxDescriptorBytes {
		return fmt.Errorf("decoder %s: descriptor exceeds %d bytes", d.Name, MaxDescriptorBytes)
	}
	if !validTransport(d.Transport) {
		return fmt.Errorf("decoder %s: invalid transport", d.Name)
	}
	if d.Transport == trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP && len(d.WsFrames) > 0 {
		return fmt.Errorf("decoder %s: ws_frames requires WS transport", d.Name)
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
		if r.Combine != trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY && r.Combine != trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL {
			return fmt.Errorf("decoder %s: invalid match combine mode", d.Name)
		}
		if d.Transport == trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP && len(r.PathPrefix) > 0 {
			return fmt.Errorf("decoder %s: path_prefix requires WS transport", d.Name)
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
	next := make(map[registrationKey]*Decoder, len(entries))
	for _, e := range entries {
		if err := ValidateDescriptor(e.Descriptor); err != nil {
			return err
		}
		if e.NewSession == nil {
			return fmt.Errorf("decoder %s: session factory required", e.Descriptor.Name)
		}
		e.Descriptor = proto.Clone(e.Descriptor).(*trafficv1.DecoderDescriptor)
		key := registrationKey{name: e.Descriptor.Name, transport: Transport(e.Descriptor.Transport)}
		if _, exists := next[key]; exists {
			return fmt.Errorf("duplicate decoder %s/%s", e.Descriptor.Name, e.Descriptor.Transport)
		}
		next[key] = &Decoder{registration: e}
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
		if n.transport != TCP || (onlyDecoder != "" && n.name != onlyDecoder) {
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

// MatchesDescriptor deliberately has no cross-connection cache: RPC matchers can
// inspect every ConnMeta field, not merely server identity. Descriptors passed
// directly here must have passed ValidateDescriptor.
func MatchesDescriptor(d *trafficv1.DecoderDescriptor, m ConnMeta, rpc func(ConnMeta) bool) bool {
	if d == nil || !validTransport(d.Transport) || d.Transport != trafficv1.DecoderTransport(m.Transport) {
		return false
	}
	rpcCalled, rpcMatches := false, false
	for _, r := range d.Match {
		if !matchesPort(r, m.ServerPort) {
			continue
		}
		if !matchesIdentity(r, m) {
			continue
		}
		if !r.NeedsRpc {
			return true
		}
		if !rpcCalled {
			rpcCalled = true
			rpcMatches = rpc != nil && rpc(m)
		}
		if rpcMatches {
			return true
		}
	}
	return false
}

type clientBytesRuleState uint8

const (
	ruleNoMatch clientBytesRuleState = iota
	ruleMatched
	ruleNeedsBytes
)

// NeedsClientBytes reports whether waiting for FirstClientBytes can change which
// registered decoder wins Match(m), or whether the winning decoder requests client
// peek bytes. Callers use this to defer selection when server data arrives first.
func NeedsClientBytes(m ConnMeta) bool {
	if len(m.FirstClientBytes) > 0 {
		return false
	}
	for _, d := range All() {
		if d.Transport() != m.Transport {
			continue
		}
		matched, canMatchWithBytes, wantsPeek := false, false, false
		for _, r := range d.registration.Descriptor.Match {
			switch ruleClientBytesState(r, m) {
			case ruleMatched:
				matched = true
			case ruleNeedsBytes:
				canMatchWithBytes = true
				if r.PeekBytes > 0 {
					wantsPeek = true
				}
			}
		}
		if matched {
			return wantsPeek
		}
		if canMatchWithBytes {
			return true
		}
	}
	return false
}

func ruleClientBytesState(r *trafficv1.DecoderMatchRules, m ConnMeta) clientBytesRuleState {
	if !matchesPort(r, m.ServerPort) {
		return ruleNoMatch
	}
	knownPopulated, knownHits := 0, 0
	if len(r.Host) > 0 {
		knownPopulated++
		if matchesHost(r.Host, m.Names) {
			knownHits++
		}
	}
	if len(r.IpPrefix) > 0 {
		knownPopulated++
		if matchesIPPrefix(r.IpPrefix, m.ServerIP) {
			knownHits++
		}
	}
	if len(r.PathPrefix) > 0 {
		knownPopulated++
		if matchesPathPrefix(r.PathPrefix, m) {
			knownHits++
		}
	}
	hasPrefix := len(r.Prefix) > 0
	wantsBytes := hasPrefix || r.NeedsRpc || r.PeekBytes > 0
	switch r.Combine {
	case trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL:
		if knownHits < knownPopulated {
			return ruleNoMatch
		}
		if wantsBytes {
			return ruleNeedsBytes
		}
		return ruleMatched
	case trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY:
		if knownHits > 0 {
			if r.NeedsRpc || r.PeekBytes > 0 {
				return ruleNeedsBytes
			}
			return ruleMatched
		}
		if hasPrefix {
			return ruleNeedsBytes
		}
		if knownPopulated > 0 {
			return ruleNoMatch
		}
		if r.NeedsRpc || r.PeekBytes > 0 {
			return ruleNeedsBytes
		}
		return ruleMatched
	default:
		return ruleNoMatch
	}
}

func matchesPort(r *trafficv1.DecoderMatchRules, port uint32) bool {
	if len(r.Port) == 0 {
		return true
	}
	for _, p := range r.Port {
		if p == port {
			return true
		}
	}
	return false
}

func matchesHost(hosts []string, names []Name) bool {
	for _, h := range hosts {
		suffix := normalizeHost(h)
		for _, n := range names {
			host := normalizeHost(n.Name)
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
		}
	}
	return false
}

func matchesIPPrefix(prefixes []string, serverIP string) bool {
	ip, err := netip.ParseAddr(serverIP)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		prefix, err := parseIPPrefix(p)
		if err == nil && prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func matchesPrefix(prefixes []*trafficv1.DecoderPrefix, firstClient []byte) bool {
	for _, p := range prefixes {
		end := uint64(p.Offset) + uint64(len(p.Magic))
		if end > uint64(len(firstClient)) {
			continue
		}
		ok := true
		for i, b := range p.Magic {
			mask := byte(255)
			if len(p.Mask) > 0 {
				mask = p.Mask[i]
			}
			if firstClient[int(p.Offset)+i]&mask != b&mask {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func matchesPathPrefix(prefixes []string, m ConnMeta) bool {
	if m.Transport != WS {
		return false
	}
	for _, p := range prefixes {
		if strings.HasPrefix(m.Path, p) {
			return true
		}
	}
	return false
}

func matchesIdentity(r *trafficv1.DecoderMatchRules, m ConnMeta) bool {
	groups := make([]bool, 0, 4)
	if len(r.Host) > 0 {
		groups = append(groups, matchesHost(r.Host, m.Names))
	}
	if len(r.IpPrefix) > 0 {
		groups = append(groups, matchesIPPrefix(r.IpPrefix, m.ServerIP))
	}
	if len(r.Prefix) > 0 {
		groups = append(groups, matchesPrefix(r.Prefix, m.FirstClientBytes))
	}
	if len(r.PathPrefix) > 0 {
		groups = append(groups, matchesPathPrefix(r.PathPrefix, m))
	}
	switch r.Combine {
	case trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL:
		for _, hit := range groups {
			if !hit {
				return false
			}
		}
		return true
	case trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY:
		for _, hit := range groups {
			if hit {
				return true
			}
		}
		return len(groups) == 0
	default:
		return false
	}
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
