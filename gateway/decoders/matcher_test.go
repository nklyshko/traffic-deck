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
	return &trafficv1.DecoderDescriptor{Name: name, Transports: []trafficv1.DecoderTransport{tcp, ws}, Match: rules}
}
func isolateRegistry(t *testing.T) {
	t.Helper()
	registryMu.Lock()
	old, oldOnly := registry, onlyDecoder
	registry = map[string]*Decoder{}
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
		{name: "tcp ignores path", rule: &trafficv1.DecoderMatchRules{PathPrefix: []string{"/xmpp"}}, meta: ConnMeta{Transport: TCP}, want: true},
		{name: "rule transport", rule: &trafficv1.DecoderMatchRules{Transports: []trafficv1.DecoderTransport{ws}}, meta: ConnMeta{Transport: TCP}},
		{name: "empty rpc true", rule: &trafficv1.DecoderMatchRules{NeedsRpc: true}, rpc: true, want: true, calls: 1},
		{name: "rpc narrows", rule: &trafficv1.DecoderMatchRules{NeedsRpc: true}, rpc: false, calls: 1},
		{name: "rpc prefiltered", rule: &trafficv1.DecoderMatchRules{NeedsRpc: true, Host: []string{"no"}}, rpc: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := descriptor("test", tc.rule)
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
	if MatchesDescriptor(&trafficv1.DecoderDescriptor{Transports: []trafficv1.DecoderTransport{tcp}, Match: []*trafficv1.DecoderMatchRules{{}}}, ConnMeta{Transport: WS}, nil) {
		t.Fatal("descriptor transport ignored")
	}
	if !MatchesDescriptor(descriptor("or", &trafficv1.DecoderMatchRules{Port: []uint32{80}}, &trafficv1.DecoderMatchRules{Port: []uint32{443}}), ConnMeta{ServerPort: 443}, nil) {
		t.Fatal("rules must OR")
	}
	if MatchesDescriptor(descriptor("rpc", &trafficv1.DecoderMatchRules{NeedsRpc: true}), ConnMeta{}, nil) {
		t.Fatal("unavailable RPC matcher claimed")
	}
}
func TestDescriptorValidation(t *testing.T) {
	cases := []*trafficv1.DecoderDescriptor{
		nil, {Name: ""}, {Name: "missing transports"},
		{Name: "bad transport", Transports: []trafficv1.DecoderTransport{99}},
		descriptor("nil", nil), descriptor("peek", &trafficv1.DecoderMatchRules{PeekBytes: MaxPeek + 1}),
		descriptor("port low", &trafficv1.DecoderMatchRules{Port: []uint32{0}}), descriptor("port high", &trafficv1.DecoderMatchRules{Port: []uint32{65536}}),
		descriptor("mask", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Magic: []byte{1, 2}, Mask: []byte{255}}}}),
		descriptor("empty", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{}}}),
		descriptor("overflow", &trafficv1.DecoderMatchRules{Prefix: []*trafficv1.DecoderPrefix{{Offset: ^uint32(0), Magic: []byte{1}}}}),
		descriptor("bad ip", &trafficv1.DecoderMatchRules{IpPrefix: []string{"1.999"}}),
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
	d.WsFrames = []string{"ping"}
	if ValidateDescriptor(d) == nil {
		t.Fatal("control frame accepted")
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
	tcpOnly.Transports = []trafficv1.DecoderTransport{tcp}
	wsOnly := descriptor("a-ws", &trafficv1.DecoderMatchRules{})
	wsOnly.Transports = []trafficv1.DecoderTransport{ws}
	if err := ReplaceRemote([]RemoteRegistration{registration(tcpOnly), registration(wsOnly), registration(descriptor("both", &trafficv1.DecoderMatchRules{}))}); err != nil {
		t.Fatal(err)
	}
	names := func(ds []*Decoder) []string {
		out := make([]string, len(ds))
		for i, d := range ds {
			out[i] = d.Name()
		}
		return out
	}
	if got := names(All()); !reflect.DeepEqual(got, []string{"a-ws", "both", "z-tcp"}) {
		t.Fatal(got)
	}
	if got := names(Match(ConnMeta{Transport: TCP})); !reflect.DeepEqual(got, []string{"both", "z-tcp"}) {
		t.Fatal(got)
	}
	if got := names(Match(ConnMeta{Transport: WS})); !reflect.DeepEqual(got, []string{"a-ws", "both"}) {
		t.Fatal(got)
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
				Match(ConnMeta{Transport: TCP, ClientAddr: "no"})
				Match(ConnMeta{Transport: WS, ClientAddr: "yes", Path: "/right"})
				All()
				MaxPeekBytes()
			}
		}()
	}
	wg.Wait()
}

func TestRPCMatchUsesFullMetadata(t *testing.T) {
	isolateRegistry(t)
	e := registration(descriptor("rpc", &trafficv1.DecoderMatchRules{NeedsRpc: true}))
	e.MatchRPC = func(m ConnMeta) bool { return m.ClientAddr == "yes" && m.Path == "/right" }
	if err := ReplaceRemote([]RemoteRegistration{e}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []ConnMeta{{Transport: WS, ClientAddr: "yes", Path: "/right"}, {Transport: WS, ClientAddr: "no", Path: "/right"}, {Transport: WS, ClientAddr: "yes", Path: "/wrong"}} {
		want := m.ClientAddr == "yes" && m.Path == "/right"
		if got := len(Match(m)) != 0; got != want {
			t.Fatalf("metadata=%+v match=%v", m, got)
		}
	}
}

func TestOnlyDecoderFiltersBeforeMatching(t *testing.T) {
	isolateRegistry(t)
	calls := 0
	e := registration(descriptor("remote", &trafficv1.DecoderMatchRules{NeedsRpc: true, PeekBytes: 64}))
	e.MatchRPC = func(ConnMeta) bool { calls++; return true }
	if err := ReplaceRemote([]RemoteRegistration{registration(descriptor("selected", &trafficv1.DecoderMatchRules{})), e}); err != nil {
		t.Fatal(err)
	}
	restore := OnlyDecoder("selected")
	if len(All()) != 1 || len(Match(ConnMeta{Transport: TCP})) != 1 || len(Match(ConnMeta{Transport: WS})) != 1 || MaxPeekBytes() != 0 || calls != 0 {
		t.Fatal("selection did not constrain matching")
	}
	restore()
	if len(All()) != 2 || MaxPeekBytes() != 64 {
		t.Fatal("restore lost registry")
	}
	restore = OnlyDecoder("missing")
	if len(All()) != 0 || len(Match(ConnMeta{Transport: TCP})) != 0 || len(Match(ConnMeta{Transport: WS})) != 0 {
		t.Fatal("unknown selected decoder matched")
	}
	restore()
}

func TestSessionMetadataAndFrames(t *testing.T) {
	isolateRegistry(t)
	var meta ConnMeta
	desc := descriptor("test", &trafficv1.DecoderMatchRules{})
	desc.WsFrames = []string{"text"}
	e := registration(desc)
	e.NewSession = func(m ConnMeta) Session { meta = m; return &testSession{} }
	if err := ReplaceRemote([]RemoteRegistration{e, registration(descriptor("binary"))}); err != nil {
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
