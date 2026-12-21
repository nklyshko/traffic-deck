package main

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/server"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type finalStatGate struct {
	objstore.Store
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *finalStatGate) Stat(key string) (objstore.FileInfo, error) {
	s.once.Do(func() { close(s.entered) })
	<-s.release
	return s.Store.Stat(key)
}

func TestForceStopPreservesAcceptedCaptureFinalization(t *testing.T) {
	for _, tc := range []struct {
		name    string
		delay   time.Duration
		drained bool
	}{
		{"slow-file-work", time.Minute, true},
		{"exhausted-budget", shutdownTimeout + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("TRAFFIC_DECK_HOME", filepath.Join(root, "home"))
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				st, err := store.Open(ctx, root)
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				fs, err := objstore.NewFSStore(root)
				if err != nil {
					t.Fatal(err)
				}
				obj := &finalStatGate{Store: fs, entered: make(chan struct{}), release: make(chan struct{})}
				gs := newGRPCServer()
				sources, services := server.Register(gs, st, obj, "", "", false, false, false, nil)
				defer sources.Close()
				defer services.Close()
				listener := bufconn.Listen(1 << 20)
				defer listener.Close()
				go func() { _ = gs.Serve(listener) }()
				release := sync.OnceFunc(func() { close(obj.release) })
				defer func() { release(); gs.Stop() }()
				conn, err := grpc.NewClient("passthrough:///shutdown-capture", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
					return listener.DialContext(ctx)
				}))
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				stream, err := trafficv1.NewIngestServiceClient(conn).Capture(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := stream.Send(&trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Begin{Begin: &trafficv1.CaptureBegin{
					Shape: trafficv1.SourceShape_SOURCE_SHAPE_PCAP,
					Mode:  trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE,
				}}}); err != nil {
					t.Fatal(err)
				}
				opened, err := stream.Recv()
				if err != nil {
					t.Fatal(err)
				}
				sid := opened.GetOpened().GetSessionId()
				if sid == "" {
					t.Fatal("Capture did not open a Session")
				}
				if err := stream.Send(&trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_End{End: &trafficv1.CaptureEnd{}}}); err != nil {
					t.Fatal(err)
				}
				if err := stream.CloseSend(); err != nil {
					t.Fatal(err)
				}
				<-obj.entered
				time.AfterFunc(tc.delay, release)
				if drained := forceStop(gs); drained != tc.drained {
					t.Fatalf("recording drained=%v, want %v", drained, tc.drained)
				}
				if !tc.drained {
					row, err := st.GetSession(ctx, sid)
					if err != nil || row.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
						t.Fatalf("storage unavailable after failed shutdown: Session=%v, error=%v", row, err)
					}
					release()
					gs.Stop()
				}
				// Dependency teardown is safe only after the recording owner has finished.
				row, err := st.GetSession(ctx, sid)
				if err != nil || row.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
					t.Fatalf("forced shutdown returned before finalization: Session=%v, error=%v", row, err)
				}
				st.Close()
				reopened, err := store.Open(ctx, root)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				row, err = reopened.GetSession(ctx, sid)
				if err != nil || row.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
					t.Fatalf("durable Session after shutdown=%v, error=%v", row, err)
				}
			})
		})
	}
}
