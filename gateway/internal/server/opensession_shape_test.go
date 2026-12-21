package server

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

func TestForceCloseDuringPassiveStartup(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	var closeErr error
	env.ing.beforePassiveStart = func(sid string) {
		_, closeErr = env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid})
	}
	sid := openPushed(t, env.ing)
	if status.Code(closeErr) != codes.Aborted {
		t.Fatalf("close during startup = %v, want Aborted", closeErr)
	}
	if _, err := env.ing.ForceCloseSession(ctx, &trafficv1.CloseSessionRequest{SessionId: sid}); err != nil || env.hub.get(sid) != nil {
		t.Fatalf("close after startup did not drain session: %v", err)
	}
}

func TestDisconnectDuringPassiveStartup(t *testing.T) {
	env := newPushErrorTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	starting := make(chan *captureSession, 1)
	release := make(chan struct{})
	env.ing.beforePassiveStart = func(id string) {
		starting <- env.hub.runtime(id)
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	// Client cancellation can precede delivery to the server. Keep startup paused
	// until the transport has canceled the actual handler, not just the client.
	disconnected := make(chan struct{})
	gs := grpc.NewServer(grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handle grpc.StreamHandler) error {
		context.AfterFunc(stream.Context(), func() { close(disconnected) })
		return handle(srv, stream)
	}))
	rpc, disconnect := context.WithCancel(ctx)
	defer disconnect()
	stream, err := ingestClient(t, gs, env.ing).Capture(rpc)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(flowsBeginFrame()); err != nil {
		t.Fatal(err)
	}
	var s *captureSession
	select {
	case s = <-starting:
	case <-ctx.Done():
		t.Fatal("never entered startup")
	}
	disconnect()
	select {
	case <-disconnected:
	case <-ctx.Done():
		t.Fatal("server did not observe cancellation")
	}
	req := &trafficv1.CloseSessionRequest{SessionId: s.id}
	if _, err := env.ing.ForceCloseSession(ctx, req); status.Code(err) != codes.Aborted {
		t.Fatalf("close during startup: %v", err)
	}
	close(release)
	select {
	case <-s.done:
	case <-ctx.Done():
		t.Fatal("disconnected startup did not finalize")
	}
	sess, err := env.st.GetSession(ctx, s.id)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || env.hub.runtime(s.id) != nil {
		t.Fatalf("session after disconnect: %v, %v", sess, err)
	}
	if _, err := env.ing.ForceCloseSession(ctx, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("close after disconnect: %v", err)
	}
}

func ingestClient(t *testing.T, gs *grpc.Server, ing *Ingest) trafficv1.IngestServiceClient {
	t.Helper()
	trafficv1.RegisterIngestServiceServer(gs, ing)
	listener := bufconn.Listen(1 << 20)
	go func() { _ = gs.Serve(listener) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient("passthrough:///ingest", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return trafficv1.NewIngestServiceClient(conn)
}

func TestIdleCaptureReportsFlushFailure(t *testing.T) {
	env := newPushErrorTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := ingestClient(t, grpc.NewServer(), env.ing).Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE)); err != nil {
		t.Fatal(err)
	}
	opened, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	sid := opened.GetOpened().GetSessionId()
	env.hub.get(sid).failFlush(errors.New("disk full"))
	// Standalone producers have no source manager to interrupt an idle upload.
	if _, err := stream.Recv(); status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("idle capture = %v, want Internal with flush diagnostic", err)
	}
	sess, err := env.st.GetSession(ctx, sid)
	if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || env.hub.runtime(sid) != nil {
		t.Fatalf("session after flush failure: %v, %v", sess, err)
	}
}

func flowsBeginFrame() *trafficv1.CaptureRequest {
	return &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Begin{Begin: &trafficv1.CaptureBegin{
		Source: "acme-module", Shape: trafficv1.SourceShape_SOURCE_SHAPE_FLOWS,
	}}}
}

func TestCaptureValidatesShapeBeforeOpened(t *testing.T) {
	for _, tc := range []struct {
		name  string
		shape trafficv1.SourceShape
		mode  trafficv1.CaptureMode
	}{
		{"missing shape", 0, 0},
		{"unknown shape", 99, 0},
		{"packet without mode", trafficv1.SourceShape_SOURCE_SHAPE_PCAP, 0},
		{"packet unknown mode", trafficv1.SourceShape_SOURCE_SHAPE_PCAP, 99},
		{"flows live mode", trafficv1.SourceShape_SOURCE_SHAPE_FLOWS, trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE},
		{"flows batch mode", trafficv1.SourceShape_SOURCE_SHAPE_FLOWS, trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPushErrorTestEnv(t)
			begin := flowsBeginFrame()
			begin.GetBegin().Shape, begin.GetBegin().Mode = tc.shape, tc.mode
			stream := &fakeUploadStream{ctx: context.Background(), chunks: []*trafficv1.CaptureRequest{begin, captureEnd()}}
			if err := env.ing.Capture(stream); status.Code(err) != codes.InvalidArgument || stream.opened != nil {
				t.Fatalf("opened = %v, error = %v, want rejection before opened", stream.opened, err)
			}
		})
	}
}

func TestCaptureRejectsMixedShapes(t *testing.T) {
	for _, tc := range []struct {
		name         string
		begin, input *trafficv1.CaptureRequest
	}{
		{"data on flows", flowsBeginFrame(), &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Data{Data: &trafficv1.CaptureData{Kind: trafficv1.FileKind_FILE_KIND_PCAP}}}},
		{"batch on packets", captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE), &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Batch{Batch: &trafficv1.FlowBatch{}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPushErrorTestEnv(t)
			stream := &fakeUploadStream{ctx: context.Background(), chunks: []*trafficv1.CaptureRequest{tc.begin, tc.input, captureEnd()}}
			if err := env.ing.Capture(stream); status.Code(err) != codes.InvalidArgument || stream.opened == nil || stream.closed != nil {
				t.Fatalf("opened = %v, closed = %v, error = %v", stream.opened, stream.closed, err)
			}
		})
	}
}

func TestEmptyFlowsCaptureIsLiveBeforeFirstBatch(t *testing.T) {
	env := newPushErrorTestEnv(t)
	sid := openPushed(t, env.ing)
	if env.hub.get(sid) == nil {
		t.Fatal("flows session not followable at startup")
	}
	if n := countAnalysesInBundle(t, env.root, sid); n != 1 {
		t.Fatalf("analyses at startup = %d, want 1", n)
	}
	summary, err := env.ing.finishCapture(sid)
	if err != nil {
		t.Fatal(err)
	}
	if sess := summary.GetSession(); sess.GetSource() != "acme-module" || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("empty session = %v", sess)
	}
}
