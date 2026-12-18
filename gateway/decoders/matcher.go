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

// TransportFromProto keeps the v1 zero-value TCP registration identical to explicit TCP.
func TransportFromProto(t trafficv1.DecoderTransport) (Transport, bool) {
	switch t {
	case trafficv1.DecoderTransport_DECODER_TRANSPORT_UNSPECIFIED, trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP:
		return TCP, true
	case trafficv1.DecoderTransport_DECODER_TRANSPORT_WS:
		return WS, true
	default:
		return 0, false
	}
}

func matchMode(r *trafficv1.DecoderMatchRules) trafficv1.DecoderMatchMode {
	if r.Combine == trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_UNSPECIFIED {
		return trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY
	}
	return r.Combine
}

// ValidateDescriptor bounds every peek before a pipeline allocates its buffer.
func ValidateDescriptor(d *trafficv1.DecoderDescriptor) error {
	if d == nil || strings.TrimSpace(d.Name) == "" {
		return fmt.Errorf("decoder name is required")
	}
	if proto.Size(d) > MaxDescriptorBytes {
		return fmt.Errorf("decoder %s: descriptor exceeds %d bytes", d.Name, MaxDescriptorBytes)
	}
	transport, ok := TransportFromProto(d.Transport)
	if !ok {
		return fmt.Errorf("decoder %s: invalid transport", d.Name)
	}
	if transport == TCP && len(d.WsFrames) > 0 {
		return fmt.Errorf("decoder %s: ws_frames requires WS transport", d.Name)
	}
	for _, f := range d.WsFrames {
		if f != WSFrameText && f != WSFrameBinary {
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
		if mode := matchMode(r); mode != trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY && mode != trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL {
			return fmt.Errorf("decoder %s: invalid match combine mode", d.Name)
		}
		if transport == TCP && len(r.PathPrefix) > 0 {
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
		transport, _ := TransportFromProto(e.Descriptor.Transport)
		key := registrationKey{name: e.Descriptor.Name, transport: transport}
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
	transport, ok := TransportFromProto(d.GetTransport())
	if d == nil || !ok || transport != m.Transport {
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
// registered decoder wins MatchFirst(m), or whether the winning decoder requests client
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

type triState uint8

const (
	triFalse triState = iota
	triUnknown
	triTrue
)

// evaluateIdentity evaluates the populated identity predicate groups (host, ip_prefix,
// path_prefix, and — when prefixKnown is true — prefix) under r.Combine (ALL/ANY).
// When prefixKnown is false, a populated prefix group evaluates to triUnknown.
func evaluateIdentity(r *trafficv1.DecoderMatchRules, m ConnMeta, prefixKnown bool) triState {
	var results [4]triState
	n := 0
	addBool := func(ok bool) {
		if ok {
			results[n] = triTrue
		} else {
			results[n] = triFalse
		}
		n++
	}
	if len(r.Host) > 0 {
		addBool(matchesHost(r.Host, m.Names))
	}
	if len(r.IpPrefix) > 0 {
		addBool(matchesIPPrefix(r.IpPrefix, m.ServerIP))
	}
	if len(r.PathPrefix) > 0 {
		addBool(matchesPathPrefix(r.PathPrefix, m))
	}
	if len(r.Prefix) > 0 {
		if prefixKnown {
			addBool(matchesPrefix(r.Prefix, m.FirstClientBytes))
		} else {
			results[n] = triUnknown
			n++
		}
	}
	mode := matchMode(r)
	if n == 0 {
		if mode == trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL ||
			mode == trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY {
			return triTrue
		}
		return triFalse
	}
	switch mode {
	case trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL:
		hasUnknown := false
		for _, v := range results[:n] {
			if v == triFalse {
				return triFalse
			}
			if v == triUnknown {
				hasUnknown = true
			}
		}
		if hasUnknown {
			return triUnknown
		}
		return triTrue
	case trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY:
		hasUnknown := false
		for _, v := range results[:n] {
			if v == triTrue {
				return triTrue
			}
			if v == triUnknown {
				hasUnknown = true
			}
		}
		if hasUnknown {
			return triUnknown
		}
		return triFalse
	default:
		return triFalse
	}
}

func ruleClientBytesState(r *trafficv1.DecoderMatchRules, m ConnMeta) clientBytesRuleState {
	if !matchesPort(r, m.ServerPort) {
		return ruleNoMatch
	}
	switch evaluateIdentity(r, m, false) {
	case triFalse:
		return ruleNoMatch
	case triUnknown:
		return ruleNeedsBytes
	case triTrue:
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
			host := normalizeHost(n.Value)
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
	return evaluateIdentity(r, m, true) == triTrue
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
