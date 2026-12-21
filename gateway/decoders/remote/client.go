// Package remote connects gateway decoder sessions to a decoder host.
package remote

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const (
	DefaultTimeout  = 10 * time.Second
	MaxChunkBytes   = 15 * 1024 * 1024
	MaxMessageBytes = 16 * 1024 * 1024
	MaxSessions     = 1024
	QueueSize       = 64
)

var ErrUnavailable = errors.New("decoder host unavailable")
var ErrTimeout = errors.New("decoder host timeout")

type key struct {
	id  string
	seq uint64
}

// Client owns one multiplexed Decode stream, not its gRPC connection. Close leaves
// registered declarative descriptors in place so offline claims remain visible.
type Client struct {
	rpc       trafficv1.DecoderServiceClient
	ctx       context.Context
	cancel    context.CancelFunc
	timeout   time.Duration
	mu        sync.Mutex
	snapshot  *trafficv1.DecoderList
	started   bool
	queue     chan *trafficv1.DecodeRequest
	pending   map[key]chan *trafficv1.DecodeResponse
	sessions  map[string]*session
	err       error
	closed    bool
	onFailure func(error)
	counter   atomic.Uint64
}

func New(ctx context.Context, conn *grpc.ClientConn, timeout time.Duration) (*Client, error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := &Client{rpc: trafficv1.NewDecoderServiceClient(conn), ctx: lifetime, cancel: cancel, timeout: timeout, queue: make(chan *trafficv1.DecodeRequest, QueueSize), pending: map[key]chan *trafficv1.DecodeResponse{}, sessions: map[string]*session{}}
	call, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	// DecoderList is capped at 2 MiB by the host (MAX_LIST_BYTES, docs/decoders.md),
	// well under gRPC's 4 MiB default; only Decode carries 16 MiB payloads.
	list, err := c.rpc.ListDecoders(call, &trafficv1.DecoderEmpty{})
	if err == nil {
		err = validateList(list)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	c.snapshot = proto.Clone(list).(*trafficv1.DecoderList)
	go func() { <-lifetime.Done(); c.fail(fmt.Errorf("%w: %v", ErrUnavailable, lifetime.Err())) }()
	return c, nil
}
func validateList(list *trafficv1.DecoderList) error {
	if list == nil {
		return errors.New("decoder host returned no descriptor list")
	}
	if list.ApiVersion != 1 {
		return fmt.Errorf("unsupported decoder host API version %d (gateway supports 1); update the gateway or decoder host", list.ApiVersion)
	}
	type registrationKey struct {
		name      string
		transport decoders.Transport
	}
	registrations := map[registrationKey]bool{}
	for _, d := range list.Decoders {
		if err := decoders.ValidateDescriptor(d); err != nil {
			return err
		}
		transport, _ := decoders.TransportFromProto(d.Transport)
		identity := registrationKey{name: d.Name, transport: transport}
		if registrations[identity] {
			return fmt.Errorf("duplicate decoder %s/%s", d.Name, d.Transport)
		}
		registrations[identity] = true
	}
	return nil
}
func (c *Client) Snapshot() *trafficv1.DecoderList {
	c.mu.Lock()
	defer c.mu.Unlock()
	return proto.Clone(c.snapshot).(*trafficv1.DecoderList)
}
func (c *Client) Descriptors() []*trafficv1.DecoderDescriptor { return c.Snapshot().Decoders }
func (c *Client) Reload(ctx context.Context) (*trafficv1.DecoderReloadResponse, error) {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	result, err := c.rpc.Reload(ctx, &trafficv1.DecoderEmpty{})
	if err != nil {
		if parent.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			c.fail(ErrTimeout)
		}
		return nil, err
	}
	if err = validateList(result.List); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.snapshot = proto.Clone(result.List).(*trafficv1.DecoderList)
	c.mu.Unlock()
	return result, nil
}
func (c *Client) Register() error {
	var entries []decoders.RemoteRegistration
	for _, desc := range c.Descriptors() {
		name := desc.Name
		transport, _ := decoders.TransportFromProto(desc.Transport)
		entries = append(entries, decoders.RemoteRegistration{
			Descriptor: desc,
			NewSession: func(m decoders.ConnMeta) decoders.Session {
				if m.Transport != transport {
					return &session{client: c, err: fmt.Errorf("decoder %s: session transport %d differs from registration %d", name, m.Transport, transport)}
				}
				return c.newSession(name, m)
			},
			MatchRPC: func(m decoders.ConnMeta) bool {
				return m.Transport == transport && c.match(name, m)
			},
		})
	}
	return decoders.ReplaceRemote(entries)
}

// SetFailureHandler reports stream loss/timeouts to the lifecycle owner. It may
// restart the host; it must not assume a callback holds any Client locks.
func (c *Client) SetFailureHandler(f func(error)) {
	c.mu.Lock()
	c.onFailure = f
	err, closed := c.err, c.closed
	c.mu.Unlock()
	if err != nil && !closed && f != nil {
		go f(err)
	}
}
func (c *Client) Close() error {
	c.terminate(ErrUnavailable, true)
	return nil
}
func (c *Client) fail(err error) { c.terminate(err, false) }
func (c *Client) terminate(err error, closed bool) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	c.closed = closed
	f := c.onFailure
	c.pending = map[key]chan *trafficv1.DecodeResponse{}
	c.sessions = map[string]*session{}
	c.mu.Unlock()
	c.cancel()
	if !closed && f != nil {
		go f(err)
	}
}
func (c *Client) match(name string, m decoders.ConnMeta) bool {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(c.ctx, c.timeout)
	defer cancel()
	res, err := c.rpc.Match(ctx, &trafficv1.DecoderMatchRequest{Decoder: name, Conn: toProto(m)})
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		c.fail(ErrTimeout)
	}
	return err == nil && res.Error == "" && res.Matches
}
func toProto(m decoders.ConnMeta) *trafficv1.DecoderConnMeta {
	names := make([]*trafficv1.DecoderName, 0, len(m.Names))
	for _, n := range m.Names {
		names = append(names, &trafficv1.DecoderName{Name: n.Value, Source: n.Source})
	}
	return &trafficv1.DecoderConnMeta{Transport: trafficv1.DecoderTransport(m.Transport), Names: names, ServerIp: m.ServerIP, ServerPort: m.ServerPort, ClientAddr: m.ClientAddr, Path: m.Path, FirstClientBytes: append([]byte(nil), m.FirstClientBytes...)}
}
func (c *Client) startLocked() error {
	if c.err != nil {
		return c.err
	}
	if c.started {
		return nil
	}
	c.started = true
	// Establishment may wait for a transport. Keep it outside the lock and let
	// the open exchange's timeout cancel the stream, just like a blocked Send.
	go func() {
		stream, err := c.rpc.Decode(c.ctx, grpc.MaxCallRecvMsgSize(MaxMessageBytes), grpc.MaxCallSendMsgSize(MaxMessageBytes))
		if err != nil {
			c.fail(fmt.Errorf("%w: %v", ErrUnavailable, err))
			return
		}
		go c.sendLoop(stream)
		c.recvLoop(stream)
	}()
	return nil
}
func (c *Client) sendLoop(stream trafficv1.DecoderService_DecodeClient) {
	for {
		select {
		case <-c.ctx.Done():
			return
		case req := <-c.queue:
			if err := stream.Send(req); err != nil {
				c.fail(fmt.Errorf("%w: %v", ErrUnavailable, err))
				return
			}
		}
	}
}
func (c *Client) recvLoop(stream trafficv1.DecoderService_DecodeClient) {
	for {
		response, err := stream.Recv()
		if err != nil {
			c.fail(fmt.Errorf("%w: %v", ErrUnavailable, err))
			return
		}
		c.mu.Lock()
		if response.Error != "" {
			if s := c.sessions[response.ConnId]; s != nil {
				s.setError(errors.New(response.Error))
				delete(c.sessions, response.ConnId)
			}
			// A terminal error belongs to the connection, even if the host's sequence
			// number was the last completed chunk rather than the current request.
			for k, ch := range c.pending {
				if k.id == response.ConnId {
					delete(c.pending, k)
					ch <- response
				}
			}
		} else if ch := c.pending[key{response.ConnId, response.Seq}]; ch != nil {
			delete(c.pending, key{response.ConnId, response.Seq})
			ch <- response
		}
		c.mu.Unlock()
	}
}
func (c *Client) exchange(id string, seq uint64, req *trafficv1.DecodeRequest) (*trafficv1.DecodeResponse, error) {
	if proto.Size(req) > MaxMessageBytes {
		return nil, fmt.Errorf("decoder request exceeds %d bytes", MaxMessageBytes)
	}
	timer := time.NewTimer(c.timeout)
	defer timer.Stop()
	ch := make(chan *trafficv1.DecodeResponse, 1)
	k := key{id, seq}
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return nil, err
	}
	c.pending[k] = ch
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, k); c.mu.Unlock() }()
	select {
	case c.queue <- req:
	case <-c.ctx.Done():
		return nil, c.failure()
	case <-timer.C:
		c.fail(ErrTimeout)
		return nil, ErrTimeout
	}
	select {
	case res := <-ch:
		if res.Error != "" {
			return res, errors.New(res.Error)
		}
		return res, nil
	case <-c.ctx.Done():
		return nil, c.failure()
	case <-timer.C:
		c.fail(ErrTimeout)
		return nil, ErrTimeout
	}
}
func (c *Client) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return ErrUnavailable
}
func (c *Client) newSession(name string, m decoders.ConnMeta) decoders.Session {
	s := &session{client: c, id: fmt.Sprintf("decoder-%d", c.counter.Add(1))}
	c.mu.Lock()
	if len(c.sessions) >= MaxSessions {
		s.setError(fmt.Errorf("decoder session limit %d reached", MaxSessions))
		c.mu.Unlock()
		return s
	}
	if err := c.startLocked(); err != nil {
		s.setError(err)
		c.mu.Unlock()
		return s
	}
	c.sessions[s.id] = s
	c.mu.Unlock()
	_, err := c.exchange(s.id, 0, &trafficv1.DecodeRequest{Op: &trafficv1.DecodeRequest_Open{Open: &trafficv1.DecoderOpen{ConnId: s.id, Decoder: name, Conn: toProto(m)}}})
	if err != nil {
		s.setError(err)
		c.remove(s.id)
	}
	return s
}
func (c *Client) remove(id string) { c.mu.Lock(); delete(c.sessions, id); c.mu.Unlock() }

type session struct {
	client  *Client
	id      string
	mu      sync.Mutex
	stateMu sync.Mutex
	err     error
	seq     uint64
	closed  bool
}

func (s *session) setError(err error) {
	s.stateMu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.stateMu.Unlock()
}
func (s *session) getError() error { s.stateMu.Lock(); defer s.stateMu.Unlock(); return s.err }
func (s *session) Feed(t decoders.Turn, wsFrame string) ([]decoders.Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.getError(); err != nil {
		return nil, err
	}
	if s.closed {
		return nil, errors.New("decoder session closed")
	}
	if len(t.Data) > MaxChunkBytes {
		err := fmt.Errorf("decoder chunk exceeds %d bytes", MaxChunkBytes)
		s.setError(err)
		_ = s.closeLocked()
		return nil, err
	}
	s.seq++
	res, err := s.client.exchange(s.id, s.seq, &trafficv1.DecodeRequest{Op: &trafficv1.DecodeRequest_Chunk{Chunk: &trafficv1.DecoderChunk{ConnId: s.id, Seq: s.seq, FromClient: t.FromClient, Data: append([]byte(nil), t.Data...), TsUnixMicros: t.TSUnixMicros, WsFrame: wsFrame}}})
	if err != nil {
		s.setError(err)
		s.closed = true
		s.client.remove(s.id)
	}
	var messages []decoders.Message
	if res != nil {
		for _, m := range res.Messages {
			ts := m.TsUnixMicros
			// Zero means the completing chunk supplies the arrival time.
			if ts == 0 {
				ts = t.TSUnixMicros
			}
			messages = append(messages, decoders.Message{FromClient: m.FromClient, Payload: m.Payload, Raw: m.Raw, ContentType: m.ContentType, TSUnixMicros: ts, Fields: m.Fields})
		}
	}
	return messages, err
}

func (s *session) closeLocked() error {
	s.closed = true
	defer s.client.remove(s.id)
	s.seq++
	_, err := s.client.exchange(s.id, s.seq, &trafficv1.DecodeRequest{Op: &trafficv1.DecodeRequest_Close{Close: &trafficv1.DecoderClose{ConnId: s.id, Seq: s.seq}}})
	if err != nil {
		s.setError(err)
	}
	return err
}

func (s *session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.getError()
	}
	if err := s.getError(); err != nil {
		s.closed = true
		s.client.remove(s.id)
		return err
	}
	return s.closeLocked()
}
