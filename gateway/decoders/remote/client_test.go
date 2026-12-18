package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type fakeHost struct {
	trafficv1.UnimplementedDecoderServiceServer
	list     *trafficv1.DecoderList
	reload   *trafficv1.DecoderReloadResponse
	decode   func(trafficv1.DecoderService_DecodeServer) error
	match    func(*trafficv1.DecoderMatchRequest) (*trafficv1.DecoderMatchResponse, error)
	requests chan *trafficv1.DecodeRequest
	streams  atomic.Int32
}

func newHost() *fakeHost {
	return &fakeHost{list: &trafficv1.DecoderList{ApiVersion: 1, Running: true, Version: "0.4.0+g1", Status: "ready", Decoders: []*trafficv1.DecoderDescriptor{
		{Name: "remote-test", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, Match: []*trafficv1.DecoderMatchRules{{Host: []string{"example.test"}}}},
		{Name: "remote-test", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS, Match: []*trafficv1.DecoderMatchRules{{Host: []string{"example.test"}}}, WsFrames: []string{"text"}},
	}}, requests: make(chan *trafficv1.DecodeRequest, 1024)}
}
func (h *fakeHost) ListDecoders(context.Context, *trafficv1.DecoderEmpty) (*trafficv1.DecoderList, error) {
	return h.list, nil
}
func (h *fakeHost) Reload(context.Context, *trafficv1.DecoderEmpty) (*trafficv1.DecoderReloadResponse, error) {
	return h.reload, nil
}
func (h *fakeHost) Match(_ context.Context, r *trafficv1.DecoderMatchRequest) (*trafficv1.DecoderMatchResponse, error) {
	if h.match != nil {
		return h.match(r)
	}
	return &trafficv1.DecoderMatchResponse{Matches: true}, nil
}
func (h *fakeHost) Decode(stream trafficv1.DecoderService_DecodeServer) error {
	h.streams.Add(1)
	if h.decode != nil {
		return h.decode(stream)
	}
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		h.requests <- req
		if err = stream.Send(echo(req)); err != nil {
			return err
		}
	}
}
func echo(req *trafficv1.DecodeRequest) *trafficv1.DecodeResponse {
	switch op := req.Op.(type) {
	case *trafficv1.DecodeRequest_Open:
		return &trafficv1.DecodeResponse{ConnId: op.Open.ConnId}
	case *trafficv1.DecodeRequest_Close:
		return &trafficv1.DecodeResponse{ConnId: op.Close.ConnId, Seq: op.Close.Seq}
	case *trafficv1.DecodeRequest_Chunk:
		c := op.Chunk
		return &trafficv1.DecodeResponse{ConnId: c.ConnId, Seq: c.Seq, Messages: []*trafficv1.DecoderMessage{{FromClient: c.FromClient, Payload: c.Data, Raw: append([]byte("raw:"), c.Data...), ContentType: "application/test", TsUnixMicros: c.TsUnixMicros, Fields: map[string]string{"id": c.ConnId, "frame": c.WsFrame}}}}
	}
	panic("bad request")
}
func serve(t *testing.T, h *fakeHost) *grpc.ClientConn {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer(grpc.MaxRecvMsgSize(MaxMessageBytes), grpc.MaxSendMsgSize(MaxMessageBytes))
	trafficv1.RegisterDecoderServiceServer(server, h)
	go func() { _ = server.Serve(listener) }()
	conn, err := grpc.NewClient("passthrough:///decoder-test", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(); server.Stop(); listener.Close() })
	return conn
}
func clientFor(t *testing.T, h *fakeHost, timeout time.Duration) *Client {
	t.Helper()
	c, err := New(context.Background(), serve(t, h), timeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func nextRequest(t *testing.T, h *fakeHost) *trafficv1.DecodeRequest {
	t.Helper()
	select {
	case r := <-h.requests:
		return r
	case <-time.After(2 * time.Second):
		t.Fatal("host did not receive request")
		return nil
	}
}
func TestPublicAdapterMetadataAndClose(t *testing.T) {
	h := newHost()
	c := clientFor(t, h, time.Second)
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	meta := decoders.ConnMeta{Transport: decoders.WS, Path: "/xmpp", Names: []decoders.Name{{Value: "tls.test", Source: decoders.NameSourceSNI}, {Value: "dns.test", Source: "dns"}, {Value: "example.test:443", Source: decoders.NameSourceAuthority}}, ServerIP: "1.2.3.4", ServerPort: 443, ClientAddr: "client:123", FirstClientBytes: []byte("peek")}
	d := decoders.MatchFirst(meta)
	if d == nil {
		t.Fatal("expected decoder match")
	}
	if !d.AcceptsFrame("text") || d.AcceptsFrame("binary") {
		t.Fatal("ws_frames ignored")
	}
	session := d.NewSession(meta)
	open := nextRequest(t, h).GetOpen()
	if open == nil || open.Decoder != "remote-test" || open.Conn.Path != "/xmpp" || open.Conn.ClientAddr != "client:123" || open.Conn.ServerIp != "1.2.3.4" || open.Conn.ServerPort != 443 || string(open.Conn.FirstClientBytes) != "peek" || len(open.Conn.Names) != 3 {
		t.Fatalf("open=%v", open)
	}
	turn := decoders.Turn{FromClient: true, Data: []byte("payload"), TSUnixMicros: 123456}
	msgs, err := session.Feed(turn, "text")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || string(msgs[0].Payload) != "payload" || string(msgs[0].Raw) != "raw:payload" || msgs[0].TSUnixMicros != 123456 || !msgs[0].FromClient || msgs[0].ContentType != "application/test" || msgs[0].Fields["frame"] != "text" {
		t.Fatalf("messages=%+v", msgs)
	}
	chunk := nextRequest(t, h).GetChunk()
	if chunk.Seq != 1 || chunk.WsFrame != "text" {
		t.Fatal(chunk)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	close := nextRequest(t, h).GetClose()
	if close.Seq != 2 || close.ConnId != open.ConnId {
		t.Fatal(close)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if h.streams.Load() != 1 {
		t.Fatal("more than one multiplexed stream")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sessions) != 0 || len(c.pending) != 0 {
		t.Fatal("closed session retained")
	}
}
func TestRegistrationTransportScopedMatchAndOpen(t *testing.T) {
	h := newHost()
	for _, d := range h.list.Decoders {
		d.Match[0].NeedsRpc = true
	}
	matches := make(chan *trafficv1.DecoderMatchRequest, 4)
	h.match = func(r *trafficv1.DecoderMatchRequest) (*trafficv1.DecoderMatchResponse, error) {
		matches <- r
		return &trafficv1.DecoderMatchResponse{Matches: true}, nil
	}
	c := clientFor(t, h, time.Second)
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	restore := decoders.OnlyDecoder("remote-test")
	defer restore()
	if all := decoders.All(); len(all) != 2 || all[0].Transport() != decoders.TCP || all[1].Transport() != decoders.WS {
		t.Fatalf("cross-carrier registrations not independently sorted: %v", all)
	}
	for _, transport := range []decoders.Transport{decoders.TCP, decoders.WS} {
		meta := decoders.ConnMeta{Transport: transport, Names: []decoders.Name{{Value: "example.test"}}}
		selected := decoders.MatchFirst(meta)
		if selected == nil || selected.Transport() != transport {
			t.Fatalf("selected=%v", selected)
		}
		select {
		case r := <-matches:
			if r.Decoder != "remote-test" || r.Conn == nil || r.Conn.Transport != trafficv1.DecoderTransport(transport) {
				t.Fatalf("match request=%v", r)
			}
		default:
			t.Fatal("matching registration did not invoke RPC")
		}
		select {
		case r := <-matches:
			t.Fatalf("other carrier invoked RPC: %v", r)
		default:
		}
		wrong := meta
		wrong.Transport = decoders.WS
		if transport == decoders.WS {
			wrong.Transport = decoders.TCP
		}
		rejected := selected.NewSession(wrong)
		if _, err := rejected.Feed(decoders.Turn{}, ""); err == nil || !strings.Contains(err.Error(), "transport") {
			t.Fatalf("registration/meta mismatch accepted: %v", err)
		}
		if err := rejected.Close(); err == nil {
			t.Fatal("mismatch lost on close")
		}
		select {
		case r := <-h.requests:
			t.Fatalf("mismatch reached host: %v", r)
		default:
		}
		session := selected.NewSession(meta)
		open := nextRequest(t, h).GetOpen()
		if open == nil || open.Decoder != "remote-test" || open.Conn == nil || open.Conn.Transport != trafficv1.DecoderTransport(transport) {
			t.Fatalf("open=%v", open)
		}
		if _, err := session.Feed(decoders.Turn{Data: []byte("carrier")}, ""); err != nil {
			t.Fatal(err)
		}
		nextRequest(t, h)
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
		nextRequest(t, h)
	}
}

func TestFeedUsesCompletingChunkTimestampWhenHostOmitsIt(t *testing.T) {
	h := newHost()
	h.decode = func(stream trafficv1.DecoderService_DecodeServer) error {
		for {
			r, err := stream.Recv()
			if err != nil {
				return err
			}
			response := echo(r)
			if r.GetChunk() != nil {
				response.Messages[0].TsUnixMicros = 0
				response.Messages = append(response.Messages, &trafficv1.DecoderMessage{TsUnixMicros: 7})
				response.Error = "terminal"
			}
			if err := stream.Send(response); err != nil {
				return err
			}
		}
	}
	c := clientFor(t, h, time.Second)
	s := c.newSession("remote-test", decoders.ConnMeta{})
	msgs, err := s.Feed(decoders.Turn{Data: []byte("completed"), TSUnixMicros: 123}, "")
	if err == nil || len(msgs) != 2 || msgs[0].TSUnixMicros != 123 || msgs[1].TSUnixMicros != 7 {
		t.Fatalf("messages=%+v err=%v", msgs, err)
	}
	if err := s.Close(); err == nil {
		t.Fatal("terminal error not returned on close")
	}
}

func TestConcurrentSessionsDemultiplexedOutOfOrder(t *testing.T) {
	h := newHost()
	const count = 40
	h.decode = func(stream trafficv1.DecoderService_DecodeServer) error {
		var chunks []*trafficv1.DecodeRequest
		for {
			r, err := stream.Recv()
			if err != nil {
				return err
			}
			if r.GetChunk() != nil {
				chunks = append(chunks, r)
				if len(chunks) < count {
					continue
				}
				for i := len(chunks) - 1; i >= 0; i-- {
					if err := stream.Send(echo(chunks[i])); err != nil {
						return err
					}
				}
				chunks = nil
				continue
			}
			if err := stream.Send(echo(r)); err != nil {
				return err
			}
		}
	}
	c := clientFor(t, h, 2*time.Second)
	sessions := make([]decoders.Session, count)
	for i := range sessions {
		sessions[i] = c.newSession("remote-test", decoders.ConnMeta{})
	}
	var wg sync.WaitGroup
	for i, s := range sessions {
		wg.Add(1)
		go func(i int, s decoders.Session) {
			defer wg.Done()
			data := fmt.Sprintf("session-%d", i)
			msgs, err := s.Feed(decoders.Turn{Data: []byte(data), TSUnixMicros: int64(i)}, "")
			if err != nil {
				t.Error(err)
				return
			}
			if len(msgs) != 1 || string(msgs[0].Payload) != data || msgs[0].TSUnixMicros != int64(i) {
				t.Errorf("wrong demux for %d: %+v", i, msgs)
			}
		}(i, s)
	}
	wg.Wait()
	for _, s := range sessions {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if h.streams.Load() != 1 {
		t.Fatalf("streams=%d", h.streams.Load())
	}
}
func TestConcurrentFeedsPreservePerSessionSequence(t *testing.T) {
	h := newHost()
	c := clientFor(t, h, time.Second)
	s := c.newSession("remote-test", decoders.ConnMeta{})
	nextRequest(t, h)
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Feed(decoders.Turn{Data: []byte("x")}, ""); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for seq := uint64(1); seq <= 30; seq++ {
		if got := nextRequest(t, h).GetChunk().Seq; got != seq {
			t.Fatalf("sequence got=%d want=%d", got, seq)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestConnectionErrorTerminalAndKeepsMessages(t *testing.T) {
	h := newHost()
	h.decode = func(stream trafficv1.DecoderService_DecodeServer) error {
		for {
			r, err := stream.Recv()
			if err != nil {
				return err
			}
			response := echo(r)
			if chunk := r.GetChunk(); chunk != nil && string(chunk.Data) == "boom" {
				response.Error = "bad decoder\nstack"
			}
			if err := stream.Send(response); err != nil {
				return err
			}
		}
	}
	c := clientFor(t, h, time.Second)
	bad := c.newSession("remote-test", decoders.ConnMeta{})
	good := c.newSession("remote-test", decoders.ConnMeta{})
	msgs, err := bad.Feed(decoders.Turn{Data: []byte("boom")}, "")
	if err == nil || !strings.Contains(err.Error(), "bad decoder") || len(msgs) != 1 {
		t.Fatalf("messages=%v err=%v", msgs, err)
	}
	if _, err := bad.Feed(decoders.Turn{}, ""); err == nil {
		t.Fatal("terminal session accepted feed")
	}
	if err := bad.Close(); err == nil {
		t.Fatal("terminal error not returned on close")
	}
	if _, err := good.Feed(decoders.Turn{Data: []byte("ok")}, ""); err != nil {
		t.Fatal("connection error killed shared stream", err)
	}
	if err := good.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestOpenErrorAndAckRequired(t *testing.T) {
	for _, mode := range []string{"error", "no ack", "wrong seq"} {
		t.Run(mode, func(t *testing.T) {
			h := newHost()
			h.decode = func(stream trafficv1.DecoderService_DecodeServer) error {
				r, err := stream.Recv()
				if err != nil {
					return err
				}
				response := echo(r)
				switch mode {
				case "error":
					response.Error = "open rejected"
				case "wrong seq":
					response.Seq = 1
				case "no ack":
					<-stream.Context().Done()
					return stream.Context().Err()
				}
				if err := stream.Send(response); err != nil {
					return err
				}
				<-stream.Context().Done()
				return stream.Context().Err()
			}
			c := clientFor(t, h, 80*time.Millisecond)
			s := c.newSession("remote-test", decoders.ConnMeta{})
			if _, err := s.Feed(decoders.Turn{}, ""); err == nil {
				t.Fatal("open failure lost")
			}
		})
	}
}
func TestTimeoutFailsAllSessionsAndNotifiesOnce(t *testing.T) {
	h := newHost()
	h.decode = func(stream trafficv1.DecoderService_DecodeServer) error {
		for {
			r, err := stream.Recv()
			if err != nil {
				return err
			}
			if r.GetChunk() != nil {
				<-stream.Context().Done()
				return stream.Context().Err()
			}
			if err := stream.Send(echo(r)); err != nil {
				return err
			}
		}
	}
	c := clientFor(t, h, 100*time.Millisecond)
	var callbacks atomic.Int32
	failure := make(chan error, 1)
	c.SetFailureHandler(func(err error) { callbacks.Add(1); failure <- err })
	sessions := make([]decoders.Session, 80)
	for i := range sessions {
		sessions[i] = c.newSession("remote-test", decoders.ConnMeta{})
	}
	var wg sync.WaitGroup
	for _, s := range sessions {
		wg.Add(1)
		go func(s decoders.Session) {
			defer wg.Done()
			if _, err := s.Feed(decoders.Turn{Data: []byte("hang")}, ""); !errors.Is(err, ErrTimeout) {
				t.Errorf("got %v, want timeout", err)
			}
		}(s)
	}
	wg.Wait()
	select {
	case err := <-failure:
		if !errors.Is(err, ErrTimeout) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("missing lifecycle callback")
	}
	c.Close()
	if callbacks.Load() != 1 {
		t.Fatalf("callbacks=%d", callbacks.Load())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) != 0 || len(c.sessions) != 0 {
		t.Fatal("failed sessions retained")
	}
	if cap(c.queue) != QueueSize {
		t.Fatal("queue not bounded")
	}
}
func TestStreamLossFailsSessionsAndOfflineMatching(t *testing.T) {
	h := newHost()
	h.list.Decoders = append(h.list.Decoders, &trafficv1.DecoderDescriptor{Name: "rpc-test", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, Match: []*trafficv1.DecoderMatchRules{{NeedsRpc: true}}})
	h.decode = func(stream trafficv1.DecoderService_DecodeServer) error {
		for {
			r, err := stream.Recv()
			if err != nil {
				return err
			}
			if r.GetChunk() != nil {
				return status.Error(codes.Unavailable, "host exited")
			}
			if err := stream.Send(echo(r)); err != nil {
				return err
			}
		}
	}
	c := clientFor(t, h, time.Second)
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	s := c.newSession("remote-test", decoders.ConnMeta{})
	other := c.newSession("remote-test", decoders.ConnMeta{})
	if _, err := s.Feed(decoders.Turn{}, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := other.Feed(decoders.Turn{}, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	matched := decoders.MatchFirst(decoders.ConnMeta{Names: []decoders.Name{{Value: "example.test", Source: decoders.NameSourceSNI}}})
	if matched == nil || matched.Name() != "remote-test" {
		t.Fatalf("offline claim=%v", matched)
	}
	failed := matched.NewSession(decoders.ConnMeta{})
	if _, err := failed.Feed(decoders.Turn{}, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}
func TestReloadValidatesAndRegistrationIsExplicit(t *testing.T) {
	h := newHost()
	h.reload = &trafficv1.DecoderReloadResponse{List: &trafficv1.DecoderList{ApiVersion: 1, Version: "0.4.0+g2", Decoders: []*trafficv1.DecoderDescriptor{{Name: "new", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, Match: []*trafficv1.DecoderMatchRules{{}}}}}, Stale: []*trafficv1.DecoderRegistration{{Name: "old", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS}}}
	c := clientFor(t, h, time.Second)
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	before := c.Snapshot()
	before.Decoders[0].Name = "mutated"
	if c.Descriptors()[0].Name != "remote-test" {
		t.Fatal("snapshot not cloned")
	}
	reply, err := c.Reload(context.Background())
	if err != nil || len(reply.Stale) != 1 || reply.Stale[0].Name != "old" || reply.Stale[0].Transport != trafficv1.DecoderTransport_DECODER_TRANSPORT_WS {
		t.Fatal(reply, err)
	}
	if decoders.MatchFirst(decoders.ConnMeta{Names: []decoders.Name{{Value: "example.test", Source: decoders.NameSourceSNI}}}) == nil {
		t.Fatal("reload changed registry before Register")
	}
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	if got := decoders.MatchFirst(decoders.ConnMeta{}); got == nil || got.Name() != "new" {
		t.Fatal(got)
	}
	if c.Snapshot().Version != "0.4.0+g2" {
		t.Fatal("version not updated")
	}
}
func TestInvalidReloadKeepsPreviousSnapshot(t *testing.T) {
	h := newHost()
	h.reload = &trafficv1.DecoderReloadResponse{List: &trafficv1.DecoderList{ApiVersion: 1, Decoders: []*trafficv1.DecoderDescriptor{{Name: "bad", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP, Match: []*trafficv1.DecoderMatchRules{{PeekBytes: decoders.MaxPeek + 1}}}}}}
	c := clientFor(t, h, time.Second)
	if _, err := c.Reload(context.Background()); err == nil {
		t.Fatal("invalid reload accepted")
	}
	if got := c.Snapshot(); got.Version != "0.4.0+g1" || got.Decoders[0].Name != "remote-test" {
		t.Fatal("failed reload replaced snapshot", got)
	}
}

func TestStartupValidationAndDetachedLifetime(t *testing.T) {
	h := newHost()
	ctx, cancel := context.WithCancel(context.Background())
	c, err := New(ctx, serve(t, h), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel()
	s := c.newSession("remote-test", decoders.ConnMeta{})
	if _, err := s.Feed(decoders.Turn{}, ""); err != nil {
		t.Fatal("startup cancellation killed lifetime", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint32{0, 2} {
		bad := newHost()
		bad.list.ApiVersion = version
		if client, err := New(context.Background(), serve(t, bad), time.Second); err == nil {
			client.Close()
			t.Fatalf("version %d accepted", version)
		}
	}
	bad := newHost()
	bad.list.Decoders[0].Match[0].PeekBytes = decoders.MaxPeek + 1
	if client, err := New(context.Background(), serve(t, bad), time.Second); err == nil {
		client.Close()
		t.Fatal("invalid descriptor accepted")
	}
}
func TestRemoteSnapshotValidatesRegistrationPairs(t *testing.T) {
	for _, tc := range []struct {
		name      string
		change    func(*trafficv1.DecoderList)
		wantError bool
	}{
		{"same name different carriers", func(*trafficv1.DecoderList) {}, false},
		{"duplicate TCP", func(list *trafficv1.DecoderList) { list.Decoders = append(list.Decoders, list.Decoders[0]) }, true},
		{"implicit and explicit TCP", func(list *trafficv1.DecoderList) {
			list.Decoders = append(list.Decoders, &trafficv1.DecoderDescriptor{Name: list.Decoders[0].Name})
		}, true},
		{"duplicate WS", func(list *trafficv1.DecoderList) { list.Decoders = append(list.Decoders, list.Decoders[1]) }, true},
		{"unknown transport", func(list *trafficv1.DecoderList) { list.Decoders[0].Transport = 99 }, true},
		{"TCP path", func(list *trafficv1.DecoderList) { list.Decoders[0].Match[0].PathPrefix = []string{"/socket"} }, true},
		{"TCP frames", func(list *trafficv1.DecoderList) { list.Decoders[0].WsFrames = []string{"binary"} }, true},
		{"invalid mode", func(list *trafficv1.DecoderList) { list.Decoders[0].Match[0].Combine = 99 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost()
			tc.change(h.list)
			c, err := New(context.Background(), serve(t, h), time.Second)
			if c != nil {
				defer c.Close()
			}
			if (err != nil) != tc.wantError {
				t.Fatalf("error=%v, want error=%v", err, tc.wantError)
			}
		})
	}
}

func TestChunkAndSessionLimits(t *testing.T) {
	h := newHost()
	c := clientFor(t, h, time.Second)
	s := c.newSession("remote-test", decoders.ConnMeta{})
	if req := <-h.requests; req.GetOpen() == nil {
		t.Fatalf("expected Open request, got %+v", req)
	}
	_, chunkErr := s.Feed(decoders.Turn{Data: make([]byte, MaxChunkBytes+1)}, "")
	if chunkErr == nil || !strings.Contains(chunkErr.Error(), "exceeds") {
		t.Fatalf("oversized chunk err = %v, want chunk-size error", chunkErr)
	}
	// Terminal local failure must free the client slot and close the host session
	// immediately — before the caller ever invokes Close().
	c.mu.Lock()
	active := len(c.sessions)
	c.mu.Unlock()
	if active != 0 {
		t.Fatalf("client sessions after oversized chunk = %d, want 0", active)
	}
	select {
	case req := <-h.requests:
		if req.GetClose() == nil {
			t.Fatalf("expected Close request after local chunk failure, got %+v", req)
		}
	case <-time.After(time.Second):
		t.Fatal("host did not receive Close after local chunk failure")
	}
	// Subsequent Feed and Close calls are idempotent and preserve the original error.
	if _, err := s.Feed(decoders.Turn{Data: []byte("ok")}, ""); err == nil || err.Error() != chunkErr.Error() {
		t.Fatalf("subsequent Feed err = %v, want %v", err, chunkErr)
	}
	if err := s.Close(); err == nil || err.Error() != chunkErr.Error() {
		t.Fatalf("subsequent Close err = %v, want %v", err, chunkErr)
	}
	select {
	case req := <-h.requests:
		t.Fatalf("unexpected extra host RPC after retired session: %+v", req)
	default:
	}

	c.mu.Lock()
	for i := 0; i < MaxSessions; i++ {
		c.sessions[fmt.Sprintf("reserved-%d", i)] = nil
	}
	c.mu.Unlock()
	rejected := c.newSession("remote-test", decoders.ConnMeta{})
	if _, err := rejected.Feed(decoders.Turn{}, ""); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal(err)
	}
}
func TestRPCMatchUsesFullMetadataAndUnavailableFailsClosed(t *testing.T) {
	h := newHost()
	h.list.Decoders[1].Match = []*trafficv1.DecoderMatchRules{{NeedsRpc: true}}
	h.match = func(r *trafficv1.DecoderMatchRequest) (*trafficv1.DecoderMatchResponse, error) {
		return &trafficv1.DecoderMatchResponse{Matches: r.Conn.ClientAddr == "yes" && r.Conn.Path == "/right" && string(r.Conn.FirstClientBytes) == "peek"}, nil
	}
	c := clientFor(t, h, time.Second)
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	for _, tc := range []struct {
		client, path string
		want         bool
	}{{"yes", "/right", true}, {"no", "/right", false}, {"yes", "/wrong", false}} {
		if got := decoders.MatchFirst(decoders.ConnMeta{Transport: decoders.WS, ClientAddr: tc.client, Path: tc.path, FirstClientBytes: []byte("peek")}) != nil; got != tc.want {
			t.Fatalf("%+v got %v", tc, got)
		}
	}
	c.Close()
	if decoders.MatchFirst(decoders.ConnMeta{Transport: decoders.WS, ClientAddr: "yes", Path: "/right", FirstClientBytes: []byte("peek")}) != nil {
		t.Fatal("unavailable RPC matcher claimed")
	}
}
