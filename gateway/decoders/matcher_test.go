package decoders

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

var tcp = trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP
var ws = trafficv1.DecoderTransport_DECODER_TRANSPORT_WS

func descriptor(name string, rules ...*trafficv1.DecoderMatchRules) *trafficv1.DecoderDescriptor {
	return &trafficv1.DecoderDescriptor{Name: name, Transport: tcp, Match: rules}
}
func isolateRegistry(t *testing.T) {
	t.Helper()
	registryMu.Lock()
	old, oldOnly := registry, onlyDecoder
	registry = map[registrationKey]*Decoder{}
	onlyDecoder = ""
	registryMu.Unlock()
	t.Cleanup(func() {
		registryMu.Lock()
		registry, onlyDecoder = old, oldOnly
		registryMu.Unlock()
	})
}
func TestDescriptorMatching(t *testing.T) {
	cases := []struct {
		name  string
		rule  *trafficv1.DecoderMatchRules
		meta  ConnMeta
		rpc   bool
		want  bool
		calls int
	}{
		{name: "suffix normalization", rule: &trafficv1.DecoderMatchRules{Host: []string{"max.ru"}}, meta: ConnMeta{Names: []Name{{"irrelevant", "sni"}, {"WEB.MAX.RU.:443", "authority"}}}, want: true},
		{name: "label boundary", rule: &trafficv1.DecoderMatchRules{Host: []string{"max.ru"}}, meta: ConnMeta{Names: []Name{{"climax.ru", "dns"}}}},
		{name: "exact host", rule: &trafficv1.DecoderMatchRules{Host: []string{"MAX.RU."}}, meta: ConnMeta{Names: []Name{{"max.ru", "cert"}}}, want: true},
		{name: "dotted ip", rule: &trafficv1.DecoderMatchRules{IpPrefix: []string{"155.212"}}, meta: ConnMeta{ServerIP: "155.212.3.4"}, want: true},
		{name: "dotted ip boundary", rule: &trafficv1.DecoderMatchRules{IpPrefix: []string{"155.21"}}, meta: ConnMeta{ServerIP: "155.212.3.4"}},
		{name: "full ip", rule: &trafficv1.DecoderMatchRules{IpPrefix: []string{"155.212.3.4"}}, meta: ConnMeta{ServerIP: "155.212.3.4"}, want: true},
		{name: "v4 cidr", rule: &trafficv1.DecoderMatchRules{IpPrefix: []string{"10.0.0.0/9"}}, meta: ConnMeta{ServerIP: "10.127.255.255"}, want: true},
		{name: "v6 cidr", rule: &trafficv1.DecoderMatchRules{IpPrefix: []string{"2001:db8::/32"}}, meta: ConnMeta{ServerIP: "2001:db8::5"}, want: true},
		{name: "masked prefix", rule: &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Offset: 1, Magic: []byte{10, 0, 0, 0, 0, 6}, Mask: []byte{255, 255, 0, 0, 255, 255}}}}, meta: ConnMeta{FirstClientBytes: []byte{9, 10, 0, 42, 23, 0, 6}}, want: true},
		{name: "short prefix", rule: &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte{1, 2}}}}, meta: ConnMeta{FirstClientBytes: []byte{1}}},
		{name: "masked mismatch", rule: &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte{1}}}}, meta: ConnMeta{FirstClientBytes: []byte{2}}},
		{name: "identity OR", rule: &trafficv1.DecoderMatchRules{Host: []string{"no"}, IpPrefix: []string{"1.2"}}, meta: ConnMeta{ServerIP: "1.2.3.4"}, want: true},
		{name: "port AND", rule: &trafficv1.DecoderMatchRules{Host: []string{"max.ru"}, Port: []uint32{443}}, meta: ConnMeta{ServerPort: 80, Names: []Name{{"max.ru", "sni"}}}},
		{name: "port only", rule: &trafficv1.DecoderMatchRules{Port: []uint32{80, 443}}, meta: ConnMeta{ServerPort: 443}, want: true},
		{name: "ws path", rule: &trafficv1.DecoderMatchRules{PathPrefix: []string{"/xmpp"}}, meta: ConnMeta{Transport: WS, Path: "/xmpp/socket"}, want: true},
		{name: "ws wrong path", rule: &trafficv1.DecoderMatchRules{PathPrefix: []string{"/xmpp"}}, meta: ConnMeta{Transport: WS, Path: "/other"}},
		{name: "empty rpc true", rule: &trafficv1.DecoderMatchRules{NeedsRpc: true}, rpc: true, want: true, calls: 1},
		{name: "rpc narrows", rule: &trafficv1.DecoderMatchRules{NeedsRpc: true}, rpc: false, calls: 1},
		{name: "rpc prefiltered", rule: &trafficv1.DecoderMatchRules{NeedsRpc: true, Host: []string{"no"}}, rpc: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := descriptor("test", tc.rule)
			d.Transport = trafficv1.DecoderTransport(tc.meta.Transport)
			if err := ValidateDescriptor(d); err != nil {
				t.Fatal(err)
			}
			calls := 0
			got := MatchesDescriptor(d, tc.meta, func(ConnMeta) bool { calls++; return tc.rpc })
			if got != tc.want || calls != tc.calls {
				t.Fatalf("got match=%v calls=%d, want %v/%d", got, calls, tc.want, tc.calls)
			}
		})
	}
	if MatchesDescriptor(&trafficv1.DecoderDescriptor{Transport: tcp, Match: []*trafficv1.DecoderMatchRules{{}}}, ConnMeta{Transport: WS}, nil) {
		t.Fatal("descriptor transport ignored")
	}
	if !MatchesDescriptor(descriptor("or", &trafficv1.DecoderMatchRules{Port: []uint32{80}}, &trafficv1.DecoderMatchRules{Port: []uint32{443}}), ConnMeta{ServerPort: 443}, nil) {
		t.Fatal("rules must OR")
	}
	if MatchesDescriptor(descriptor("rpc", &trafficv1.DecoderMatchRules{NeedsRpc: true}), ConnMeta{}, nil) {
		t.Fatal("unavailable RPC matcher claimed")
	}
}
func TestMatchIdentityGroups(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mode   trafficv1.DecoderMatchMode
		host   string
		prefix string
		want   bool
	}{
		{"ALL both groups", trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL, "example.test", "yes", true},
		{"ALL host only", trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL, "example.test", "no", false},
		{"ALL prefix only", trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL, "other.test", "yes", false},
		{"ALL neither", trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL, "other.test", "no", false},
		{"ANY host only", trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY, "example.test", "no", true},
		{"ANY prefix only", trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY, "other.test", "yes", true},
		{"ANY neither", trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY, "other.test", "no", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := descriptor("groups", &trafficv1.DecoderMatchRules{Combine: tc.mode, Host: []string{"example.test"}, Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte("yes")}}})
			meta := ConnMeta{Names: []Name{{Value: tc.host}}, FirstClientBytes: []byte(tc.prefix)}
			if got := MatchesDescriptor(d, meta, nil); got != tc.want {
				t.Fatalf("match=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchAlternativesWithinGroups(t *testing.T) {
	rule := &trafficv1.DecoderMatchRules{
		Combine:    trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL,
		Host:       []string{"other.test", "example.test"},
		IpPrefix:   []string{"192.0.2", "10.1"},
		Prefix:     []*trafficv1.DecoderPrefix{{Magic: []byte("no")}, {Magic: []byte("yes")}},
		PathPrefix: []string{"/other", "/socket"},
	}
	d := descriptor("alternatives", rule)
	d.Transport = ws
	meta := ConnMeta{Transport: WS, Names: []Name{{Value: "sub.example.test"}}, ServerIP: "10.1.2.3", FirstClientBytes: []byte("yes"), Path: "/socket/open"}
	for _, tc := range []struct {
		name   string
		change func(*ConnMeta)
		want   bool
	}{
		{"second alternative in every group", func(*ConnMeta) {}, true},
		{"host group rejects", func(m *ConnMeta) { m.Names = nil }, false},
		{"IP group rejects", func(m *ConnMeta) { m.ServerIP = "invalid" }, false},
		{"prefix group rejects", func(m *ConnMeta) { m.FirstClientBytes = nil }, false},
		{"path group rejects", func(m *ConnMeta) { m.Path = "/wrong" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := meta
			tc.change(&m)
			if got := MatchesDescriptor(d, m, nil); got != tc.want {
				t.Fatalf("match=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchConstraintsAndRPCOnce(t *testing.T) {
	for _, mode := range []trafficv1.DecoderMatchMode{trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY, trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL} {
		for _, tc := range []struct {
			name     string
			host     string
			port     uint32
			rpc      bool
			identity bool
			want     bool
			calls    int
		}{
			{"accept", "example.test", 443, true, true, true, 1},
			{"port rejects despite identity and RPC", "example.test", 80, true, true, false, 0},
			{"identity rejects before RPC", "other.test", 443, true, true, false, 0},
			{"RPC false reused across rules", "example.test", 443, false, true, false, 1},
			{"no identity groups accepts", "", 443, true, false, true, 1},
			{"no identity groups still needs port", "", 80, true, false, false, 0},
			{"no identity groups still needs RPC", "", 443, false, false, false, 1},
		} {
			t.Run(mode.String()+"/"+tc.name, func(t *testing.T) {
				rule := &trafficv1.DecoderMatchRules{Combine: mode, Port: []uint32{443, 8443}, NeedsRpc: true}
				if tc.identity {
					rule.Host = []string{"example.test"}
				}
				d := descriptor("rpc", rule, rule)
				calls := 0
				m := ConnMeta{ServerPort: tc.port, Names: []Name{{Value: tc.host}}}
				got := MatchesDescriptor(d, m, func(ConnMeta) bool { calls++; return tc.rpc })
				if got != tc.want || calls != tc.calls {
					t.Fatalf("match=%v calls=%d, want %v/%d", got, calls, tc.want, tc.calls)
				}
			})
		}
	}
}

func TestRPCResultScopedToOneMatchEvaluation(t *testing.T) {
	isolateRegistry(t)
	e := registration(descriptor("rpc", &trafficv1.DecoderMatchRules{NeedsRpc: true}, &trafficv1.DecoderMatchRules{NeedsRpc: true}))
	calls := 0
	e.MatchRPC = func(ConnMeta) bool { calls++; return calls == 2 }
	if err := ReplaceRemote([]RemoteRegistration{e}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, true, false} {
		if got := MatchFirst(ConnMeta{}) != nil; got != want || calls != i+1 {
			t.Fatalf("evaluation %d: matched=%v calls=%d, want %v/%d", i, got, calls, want, i+1)
		}
	}
}

func TestDescriptorValidation(t *testing.T) {
	cases := []*trafficv1.DecoderDescriptor{
		nil, {Name: ""},
		{Name: "bad transport", Transport: 99},
		{Name: "negative transport", Transport: -1},
		{Name: "TCP frames", Transport: tcp, WsFrames: []string{"binary"}},
		descriptor("TCP path", &trafficv1.DecoderMatchRules{PathPrefix: []string{"/socket"}}),
		descriptor("bad combine", &trafficv1.DecoderMatchRules{Combine: 99}),
		descriptor("negative combine", &trafficv1.DecoderMatchRules{Combine: -1}),
		descriptor("nil", nil), descriptor("peek", &trafficv1.DecoderMatchRules{PeekBytes: MaxPeek + 1}),
		descriptor("port low", &trafficv1.DecoderMatchRules{Port: []uint32{0}}), descriptor("port high", &trafficv1.DecoderMatchRules{Port: []uint32{65536}}),
		descriptor("mask", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte{1, 2}, Mask: []byte{255}}}}),
		descriptor("empty", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{}}}),
		descriptor("overflow", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Offset: ^uint32(0), Magic: []byte{1}}}}),
		descriptor("bad ip", &trafficv1.DecoderMatchRules{IpPrefix: []string{"1.999"}}),
		descriptor("oversized", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{
			{Magic: make([]byte, MaxPeek)}, {Magic: make([]byte, MaxPeek)},
			{Magic: make([]byte, MaxPeek)}, {Magic: make([]byte, MaxPeek)},
			{Magic: make([]byte, MaxPeek)},
		}}),
	}
	for i, d := range cases {
		if ValidateDescriptor(d) == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	d := descriptor("boundary", &trafficv1.DecoderMatchRules{PeekBytes: MaxPeek, Port: []uint32{1, 65535}, Prefix: []*trafficv1.DecoderPrefix{{Offset: MaxPeek - 1, Magic: []byte{1}}}})
	if err := ValidateDescriptor(d); err != nil {
		t.Fatal(err)
	}
	d.Transport = ws
	d.WsFrames = []string{"ping"}
	if ValidateDescriptor(d) == nil {
		t.Fatal("control frame accepted")
	}
	d.WsFrames = []string{"text", "binary"}
	d.Match = []*trafficv1.DecoderMatchRules{{PathPrefix: []string{"/socket"}}}
	if err := ValidateDescriptor(d); err != nil {
		t.Fatal("valid WS descriptor rejected", err)
	}
	if err := ValidateDescriptor(&trafficv1.DecoderDescriptor{Name: "default TCP"}); err != nil {
		t.Fatal("zero transport must mean TCP", err)
	}
}

type testSession struct {
	turn   Turn
	frame  string
	closed bool
}

func (s *testSession) Feed(t Turn, f string) ([]Message, error) {
	s.turn, s.frame = t, f
	return nil, errors.New("terminal")
}
func (s *testSession) Close() error { s.closed = true; return errors.New("close") }

func registration(d *trafficv1.DecoderDescriptor) RemoteRegistration {
	return RemoteRegistration{Descriptor: d, NewSession: func(ConnMeta) Session { return &testSession{} }}
}

func TestRegistrySnapshots(t *testing.T) {
	isolateRegistry(t)
	d := descriptor("remote", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Offset: 2, Magic: []byte{1, 2}}}, PeekBytes: 8})
	if err := ReplaceRemote([]RemoteRegistration{registration(d)}); err != nil {
		t.Fatal(err)
	}
	selected := All()[0]
	d.Name = "mutated"
	d.Match[0].PeekBytes = MaxPeek
	if got := MaxPeekBytes(); got != 8 || selected.Name() != "remote" {
		t.Fatalf("snapshot mutated, peek=%d name=%s", got, selected.Name())
	}
	for _, entries := range [][]RemoteRegistration{
		{{Descriptor: descriptor("invalid"), NewSession: nil}},
		{registration(descriptor("duplicate")), registration(descriptor("duplicate"))},
		{registration(descriptor("valid")), registration(nil)},
	} {
		if err := ReplaceRemote(entries); err == nil {
			t.Fatal("bad generation accepted")
		}
		if got := All(); len(got) != 1 || got[0] != selected {
			t.Fatal("bad generation changed live registry")
		}
	}
	if err := ReplaceRemote(nil); err != nil {
		t.Fatal(err)
	}
	if len(All()) != 0 || MaxPeekBytes() != 0 || selected.Name() != "remote" || selected.NewSession(ConnMeta{}) == nil {
		t.Fatal("empty snapshot did not clear registry or invalidated selected decoder")
	}
}

func TestAllTransportsAndUnifiedMatch(t *testing.T) {
	isolateRegistry(t)
	tcpOnly := descriptor("z-tcp", &trafficv1.DecoderMatchRules{})
	tcpOnly.Transport = tcp
	wsOnly := descriptor("a-ws", &trafficv1.DecoderMatchRules{})
	wsOnly.Transport = ws
	bothTCP := descriptor("both", &trafficv1.DecoderMatchRules{})
	bothWS := descriptor("both", &trafficv1.DecoderMatchRules{})
	bothWS.Transport = ws
	if err := ReplaceRemote([]RemoteRegistration{registration(tcpOnly), registration(wsOnly), registration(bothWS), registration(bothTCP)}); err != nil {
		t.Fatal(err)
	}
	names := func(ds []*Decoder) []string {
		out := make([]string, len(ds))
		for i, d := range ds {
			out[i] = d.Name()
		}
		return out
	}
	matchAll := func(meta ConnMeta) []*Decoder {
		var out []*Decoder
		for _, d := range All() {
			if MatchesDescriptor(d.registration.Descriptor, meta, d.registration.MatchRPC) {
				out = append(out, d)
			}
		}
		return out
	}
	if got := names(All()); !reflect.DeepEqual(got, []string{"a-ws", "both", "both", "z-tcp"}) {
		t.Fatal(got)
	}
	if got := names(matchAll(ConnMeta{Transport: TCP})); !reflect.DeepEqual(got, []string{"both", "z-tcp"}) {
		t.Fatal(got)
	}
	if got := names(matchAll(ConnMeta{Transport: WS})); !reflect.DeepEqual(got, []string{"a-ws", "both"}) {
		t.Fatal(got)
	}
}

func TestTCPPeekExcludesWebSocketRegistrations(t *testing.T) {
	isolateRegistry(t)
	tcpDesc := descriptor("shared", &trafficv1.DecoderMatchRules{PeekBytes: 3, Prefix: []*trafficv1.DecoderPrefix{{Offset: 5, Magic: []byte("xy")}}})
	wsDesc := descriptor("shared", &trafficv1.DecoderMatchRules{PeekBytes: MaxPeek, Prefix: []*trafficv1.DecoderPrefix{{Offset: MaxPeek - 1, Magic: []byte("z")}}})
	wsDesc.Transport = ws
	if err := ReplaceRemote([]RemoteRegistration{registration(wsDesc), registration(tcpDesc)}); err != nil {
		t.Fatal(err)
	}
	if peek := MaxPeekBytes(); peek != 7 {
		t.Fatalf("WS first-frame matching inflated TCP peek: %d", peek)
	}
	restore := OnlyDecoder("shared")
	if got := All(); len(got) != 2 || got[0].Transport() != TCP || got[1].Transport() != WS || MaxPeekBytes() != 7 {
		t.Fatal("name selection did not retain independent carrier registrations")
	}
	restore()
	if err := ReplaceRemote([]RemoteRegistration{registration(wsDesc)}); err != nil {
		t.Fatal(err)
	}
	if peek := MaxPeekBytes(); peek != 0 {
		t.Fatalf("WS-only registry delayed TCP: %d", peek)
	}
}

func TestRegistrationTransportPrefiltersRulesAndRPC(t *testing.T) {
	isolateRegistry(t)
	calls := 0
	tcpDesc := descriptor("same", &trafficv1.DecoderMatchRules{Host: []string{"tcp.test"}, NeedsRpc: true})
	wsDesc := descriptor("same", &trafficv1.DecoderMatchRules{Host: []string{"ws.test"}, NeedsRpc: true})
	wsDesc.Transport = ws
	tcpEntry, wsEntry := registration(tcpDesc), registration(wsDesc)
	tcpEntry.MatchRPC = func(ConnMeta) bool { calls++; return true }
	wsEntry.MatchRPC = tcpEntry.MatchRPC
	if err := ReplaceRemote([]RemoteRegistration{wsEntry, tcpEntry}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		transport Transport
		host      string
		want      bool
		wantCalls int
	}{
		{TCP, "tcp.test", true, 1}, {WS, "ws.test", true, 1}, {TCP, "ws.test", false, 0}, {WS, "tcp.test", false, 0}, {Transport(99), "tcp.test", false, 0},
	} {
		calls = 0
		matched := MatchFirst(ConnMeta{Transport: tc.transport, Names: []Name{{Value: tc.host}}})
		if (matched != nil) != tc.want || calls != tc.wantCalls {
			t.Fatalf("%+v: matched=%v RPC calls=%d", tc, matched != nil, calls)
		}
	}
}

func TestDecoderContractHasNoLegacyTransports(t *testing.T) {
	descriptor := (&trafficv1.DecoderDescriptor{}).ProtoReflect().Descriptor()
	rules := (&trafficv1.DecoderMatchRules{}).ProtoReflect().Descriptor()
	if descriptor.Fields().ByName("transports") != nil || rules.Fields().ByName("transports") != nil {
		t.Fatal("legacy multi-transport fields remain in the contract")
	}
	if descriptor.Fields().ByNumber(2).Name() != "transport" || rules.Fields().ByNumber(1).Name() != "combine" {
		t.Fatal("replacement fields do not use the contract's field numbers")
	}
	if descriptor.ReservedRanges().Len() != 0 || descriptor.ReservedNames().Len() != 0 || rules.ReservedRanges().Len() != 0 || rules.ReservedNames().Len() != 0 {
		t.Fatal("replacement contract must not retain legacy reservations")
	}
}

func TestRegistryConcurrentReplacement(t *testing.T) {
	isolateRegistry(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 100; n++ {
				e := registration(descriptor("r", &trafficv1.DecoderMatchRules{NeedsRpc: true}))
				e.MatchRPC = func(m ConnMeta) bool {
					_ = ReplaceRemote([]RemoteRegistration{registration(descriptor("r", &trafficv1.DecoderMatchRules{NeedsRpc: true}))})
					return m.ClientAddr == "yes" && m.Path == "/right"
				}
				_ = ReplaceRemote([]RemoteRegistration{e})
				MatchFirst(ConnMeta{Transport: TCP, ClientAddr: "no"})
				MatchFirst(ConnMeta{Transport: WS, ClientAddr: "yes", Path: "/right"})
				All()
				MaxPeekBytes()
			}
		}()
	}
	wg.Wait()
}

func TestRPCMatchUsesFullMetadata(t *testing.T) {
	isolateRegistry(t)
	d := descriptor("rpc", &trafficv1.DecoderMatchRules{NeedsRpc: true})
	d.Transport = ws
	e := registration(d)
	e.MatchRPC = func(m ConnMeta) bool { return m.ClientAddr == "yes" && m.Path == "/right" }
	if err := ReplaceRemote([]RemoteRegistration{e}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []ConnMeta{{Transport: WS, ClientAddr: "yes", Path: "/right"}, {Transport: WS, ClientAddr: "no", Path: "/right"}, {Transport: WS, ClientAddr: "yes", Path: "/wrong"}} {
		want := m.ClientAddr == "yes" && m.Path == "/right"
		if got := MatchFirst(m) != nil; got != want {
			t.Fatalf("metadata=%+v match=%v", m, got)
		}
	}
}

func TestOnlyDecoderFiltersBeforeMatching(t *testing.T) {
	isolateRegistry(t)
	calls := 0
	e := registration(descriptor("remote", &trafficv1.DecoderMatchRules{NeedsRpc: true, PeekBytes: 64}))
	e.MatchRPC = func(ConnMeta) bool { calls++; return true }
	selectedWS := descriptor("selected", &trafficv1.DecoderMatchRules{})
	selectedWS.Transport = ws
	if err := ReplaceRemote([]RemoteRegistration{registration(descriptor("selected", &trafficv1.DecoderMatchRules{})), registration(selectedWS), e}); err != nil {
		t.Fatal(err)
	}
	restore := OnlyDecoder("selected")
	if len(All()) != 2 || MatchFirst(ConnMeta{Transport: TCP}) == nil || MatchFirst(ConnMeta{Transport: WS}) == nil || MaxPeekBytes() != 0 || calls != 0 {
		t.Fatal("selection did not constrain matching")
	}
	restore()
	if len(All()) != 3 || MaxPeekBytes() != 64 {
		t.Fatal("restore lost registry")
	}
	restore = OnlyDecoder("missing")
	if len(All()) != 0 || MatchFirst(ConnMeta{Transport: TCP}) != nil || MatchFirst(ConnMeta{Transport: WS}) != nil {
		t.Fatal("unknown selected decoder matched")
	}
	restore()
}

func TestSessionMetadataAndFrames(t *testing.T) {
	isolateRegistry(t)
	var meta ConnMeta
	desc := descriptor("test", &trafficv1.DecoderMatchRules{})
	desc.Transport = ws
	desc.WsFrames = []string{"text"}
	e := registration(desc)
	e.NewSession = func(m ConnMeta) Session { meta = m; return &testSession{} }
	binary := descriptor("binary")
	binary.Transport = ws
	if err := ReplaceRemote([]RemoteRegistration{e, registration(binary)}); err != nil {
		t.Fatal(err)
	}
	d := All()[1]
	m := ConnMeta{Transport: WS, Names: []Name{{"sni.test", "sni"}, {"dns.test", "dns"}, {"upgrade.test:443", "authority"}}, Path: "/p", ServerIP: "1.2.3.4", ServerPort: 443, ClientAddr: "client", FirstClientBytes: []byte("hello")}
	s := d.NewSession(m)
	turn := Turn{FromClient: true, Data: []byte("bytes"), TSUnixMicros: 42}
	if _, err := s.Feed(turn, "text"); err == nil {
		t.Fatal("Feed error lost")
	}
	fed := s.(*testSession)
	if !reflect.DeepEqual(fed.turn, turn) || fed.frame != "text" || !reflect.DeepEqual(meta, m) {
		t.Fatal("metadata lost")
	}
	if s.Close() == nil || !fed.closed {
		t.Fatal("close error lost")
	}
	desc.WsFrames[0] = "binary"
	if !d.AcceptsFrame("text") || d.AcceptsFrame("binary") || !All()[0].AcceptsFrame("binary") || All()[0].AcceptsFrame("text") || All()[0].AcceptsFrame("ping") {
		t.Fatal("frame selection or immutable snapshot broken")
	}
}

func TestNeedsClientBytes(t *testing.T) {
	wsDesc := func(name string, rules ...*trafficv1.DecoderMatchRules) RemoteRegistration {
		d := descriptor(name, rules...)
		d.Transport = ws
		return registration(d)
	}
	all := trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ALL
	any := trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY
	magic := []*trafficv1.DecoderPrefix{{Magic: []byte{0x0a, 0x00, 0x00, 0x00, 0x00, 0x06}}}

	cases := []struct {
		name string
		regs []RemoteRegistration
		meta ConnMeta
		want bool
	}{
		{
			name: "no decoders",
			meta: ConnMeta{Transport: WS, Names: []Name{{"api.oneme.ru", "sni"}}},
			want: false,
		},
		{
			name: "tcp decoder ignored for ws",
			regs: []RemoteRegistration{registration(descriptor("tcp-only", &trafficv1.DecoderMatchRules{Prefix: magic}))},
			meta: ConnMeta{Transport: WS, Names: []Name{{"api.oneme.ru", "sni"}}},
			want: false,
		},
		{
			name: "already has client bytes",
			regs: []RemoteRegistration{wsDesc("max", &trafficv1.DecoderMatchRules{Combine: all, Host: []string{"oneme.ru"}, Prefix: magic})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"api.oneme.ru", "sni"}}, FirstClientBytes: []byte{1}},
			want: false,
		},
		{
			name: "ALL host+prefix matching host needs bytes",
			regs: []RemoteRegistration{wsDesc("max", &trafficv1.DecoderMatchRules{Combine: all, Host: []string{"oneme.ru"}, PathPrefix: []string{"/websocket"}, Prefix: magic})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"api.oneme.ru", "sni"}}, Path: "/websocket"},
			want: true,
		},
		{
			name: "ALL host+prefix non-matching host skips waiting",
			regs: []RemoteRegistration{wsDesc("max", &trafficv1.DecoderMatchRules{Combine: all, Host: []string{"oneme.ru"}, Prefix: magic})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"other.example", "sni"}}},
			want: false,
		},
		{
			name: "ALL host+path+prefix non-matching path skips waiting",
			regs: []RemoteRegistration{wsDesc("max", &trafficv1.DecoderMatchRules{Combine: all, Host: []string{"oneme.ru"}, PathPrefix: []string{"/websocket"}, Prefix: magic})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"api.oneme.ru", "sni"}}, Path: "/other"},
			want: false,
		},
		{
			name: "ALL port mismatch skips waiting",
			regs: []RemoteRegistration{wsDesc("max", &trafficv1.DecoderMatchRules{Combine: all, Host: []string{"oneme.ru"}, Port: []uint32{443}, Prefix: magic})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"api.oneme.ru", "sni"}}, ServerPort: 8443},
			want: false,
		},
		{
			name: "ANY host+prefix matching host already decides without bytes",
			regs: []RemoteRegistration{wsDesc("max", &trafficv1.DecoderMatchRules{Combine: any, Host: []string{"oneme.ru"}, Prefix: magic})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"api.oneme.ru", "sni"}}},
			want: false,
		},
		{
			name: "ANY host+prefix non-matching host still needs bytes for prefix",
			regs: []RemoteRegistration{wsDesc("max", &trafficv1.DecoderMatchRules{Combine: any, Host: []string{"oneme.ru"}, Prefix: magic})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"other.example", "sni"}}},
			want: true,
		},
		{
			name: "host-only decoder never needs bytes",
			regs: []RemoteRegistration{wsDesc("hostonly", &trafficv1.DecoderMatchRules{Host: []string{"ws.test"}})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"ws.test", "sni"}}},
			want: false,
		},
		{
			name: "needs_rpc on matching host needs bytes",
			regs: []RemoteRegistration{wsDesc("rpc", &trafficv1.DecoderMatchRules{Host: []string{"rpc.test"}, NeedsRpc: true})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"rpc.test", "sni"}}},
			want: true,
		},
		{
			name: "needs_rpc on non-matching host skips waiting",
			regs: []RemoteRegistration{wsDesc("rpc", &trafficv1.DecoderMatchRules{Host: []string{"rpc.test"}, NeedsRpc: true})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"other.test", "sni"}}},
			want: false,
		},
		{
			name: "peek_bytes on matching host needs bytes",
			regs: []RemoteRegistration{wsDesc("peek", &trafficv1.DecoderMatchRules{Host: []string{"peek.test"}, PeekBytes: 16})},
			meta: ConnMeta{Transport: WS, Names: []Name{{"peek.test", "sni"}}},
			want: true,
		},
		{
			name: "higher-priority prefix decoder delays lower-priority host match",
			regs: []RemoteRegistration{
				wsDesc("alpha", &trafficv1.DecoderMatchRules{Prefix: magic}),
				wsDesc("beta", &trafficv1.DecoderMatchRules{Host: []string{"ws.test"}}),
			},
			meta: ConnMeta{Transport: WS, Names: []Name{{"ws.test", "sni"}}},
			want: true,
		},
		{
			name: "higher-priority unconditional host match short-circuits lower-priority prefix",
			regs: []RemoteRegistration{
				wsDesc("alpha", &trafficv1.DecoderMatchRules{Host: []string{"ws.test"}}),
				wsDesc("beta", &trafficv1.DecoderMatchRules{Prefix: magic}),
			},
			meta: ConnMeta{Transport: WS, Names: []Name{{"ws.test", "sni"}}},
			want: false,
		},
		{
			name: "OR rules order-independent: prefix then matching host",
			regs: []RemoteRegistration{wsDesc("dup",
				&trafficv1.DecoderMatchRules{Prefix: magic},
				&trafficv1.DecoderMatchRules{Host: []string{"ws.test"}},
			)},
			meta: ConnMeta{Transport: WS, Names: []Name{{"ws.test", "sni"}}},
			want: false,
		},
		{
			name: "OR rules order-independent: matching host then prefix",
			regs: []RemoteRegistration{wsDesc("dup",
				&trafficv1.DecoderMatchRules{Host: []string{"ws.test"}},
				&trafficv1.DecoderMatchRules{Prefix: magic},
			)},
			meta: ConnMeta{Transport: WS, Names: []Name{{"ws.test", "sni"}}},
			want: false,
		},
		{
			name: "OR rules order-independent: matching host then sibling peek_bytes",
			regs: []RemoteRegistration{wsDesc("peek-sib",
				&trafficv1.DecoderMatchRules{Host: []string{"ws.test"}},
				&trafficv1.DecoderMatchRules{Host: []string{"ws.test"}, PeekBytes: 16},
			)},
			meta: ConnMeta{Transport: WS, Names: []Name{{"ws.test", "sni"}}},
			want: true,
		},
		{
			name: "OR rules order-independent: sibling peek_bytes then matching host",
			regs: []RemoteRegistration{wsDesc("peek-sib",
				&trafficv1.DecoderMatchRules{Host: []string{"ws.test"}, PeekBytes: 16},
				&trafficv1.DecoderMatchRules{Host: []string{"ws.test"}},
			)},
			meta: ConnMeta{Transport: WS, Names: []Name{{"ws.test", "sni"}}},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateRegistry(t)
			if err := ReplaceRemote(tc.regs); err != nil {
				t.Fatal(err)
			}
			if got := NeedsClientBytes(tc.meta); got != tc.want {
				t.Fatalf("NeedsClientBytes=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchFirstStopsAfterFirstMatch(t *testing.T) {
	for _, tr := range []struct {
		name      string
		transport Transport
		proto     trafficv1.DecoderTransport
	}{
		{"tcp", TCP, tcp},
		{"ws", WS, ws},
	} {
		t.Run(tr.name, func(t *testing.T) {
			isolateRegistry(t)
			firstDesc := descriptor("alpha", &trafficv1.DecoderMatchRules{Host: []string{"win.test"}})
			firstDesc.Transport = tr.proto
			secondDesc := descriptor("beta", &trafficv1.DecoderMatchRules{NeedsRpc: true})
			secondDesc.Transport = tr.proto
			secondCalls := 0
			second := registration(secondDesc)
			second.MatchRPC = func(ConnMeta) bool {
				secondCalls++
				return true
			}
			if err := ReplaceRemote([]RemoteRegistration{registration(firstDesc), second}); err != nil {
				t.Fatal(err)
			}
			got := MatchFirst(ConnMeta{Transport: tr.transport, Names: []Name{{Value: "win.test", Source: NameSourceSNI}}})
			if got == nil || got.Name() != "alpha" {
				t.Fatalf("MatchFirst = %v, want alpha", got)
			}
			if secondCalls != 0 {
				t.Fatalf("second matcher RPC called %d times after first matched, want 0", secondCalls)
			}
		})
	}
}

func TestImplicitDecoderDefaultsMatchExplicitTCPAndAny(t *testing.T) {
	isolateRegistry(t)
	implicit := &trafficv1.DecoderDescriptor{Name: "same", Match: []*trafficv1.DecoderMatchRules{{Host: []string{"example.test"}, IpPrefix: []string{"192.0.2"}}}}
	explicit := descriptor("same", &trafficv1.DecoderMatchRules{Combine: trafficv1.DecoderMatchMode_DECODER_MATCH_MODE_ANY, Host: []string{"example.test"}, IpPrefix: []string{"192.0.2"}})
	for _, d := range []*trafficv1.DecoderDescriptor{implicit, explicit} {
		if err := ValidateDescriptor(d); err != nil {
			t.Fatal(err)
		}
		meta := ConnMeta{Names: []Name{{Value: "example.test"}}, ServerIP: "203.0.113.1"}
		if !MatchesDescriptor(d, meta, nil) {
			t.Fatalf("TCP did not match: %v", d)
		}
		meta.Transport = WS
		if MatchesDescriptor(d, meta, nil) {
			t.Fatalf("WS matched: %v", d)
		}
	}
	factory := func(ConnMeta) Session { return nil }
	if err := ReplaceRemote([]RemoteRegistration{{Descriptor: implicit, NewSession: factory}, {Descriptor: explicit, NewSession: factory}}); err == nil {
		t.Fatal("duplicate TCP registrations accepted")
	}
}
