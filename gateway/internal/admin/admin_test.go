package admin_test

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/adminclient"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/admin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type stubHandler struct {
	inspect func(context.Context, *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error)
	install func(context.Context, *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error)
	remove  func(context.Context, *trafficv1.RemoveDecoderRequest) (*trafficv1.DecoderMutationResult, error)
	preview func(context.Context, *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error)
	apply   func(context.Context, *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error)
	prepare func(context.Context, *trafficv1.PrepareDecodersRequest) (*trafficv1.DecoderMutationResult, error)
}

func (s stubHandler) Inspect(ctx context.Context, r *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error) {
	if s.inspect != nil {
		return s.inspect(ctx, r)
	}
	return &trafficv1.DecoderEnvironmentState{Status: "builtin"}, nil
}
func (s stubHandler) Install(ctx context.Context, r *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	if s.install != nil {
		return s.install(ctx, r)
	}
	return &trafficv1.DecoderMutationResult{Summary: "installed"}, nil
}
func (s stubHandler) Remove(ctx context.Context, r *trafficv1.RemoveDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	if s.remove != nil {
		return s.remove(ctx, r)
	}
	return &trafficv1.DecoderMutationResult{Summary: "removed"}, nil
}
func (s stubHandler) PreviewUpdate(ctx context.Context, r *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error) {
	if s.preview != nil {
		return s.preview(ctx, r)
	}
	return &trafficv1.UpdatePreview{Summary: "unchanged"}, nil
}
func (s stubHandler) ApplyUpdate(ctx context.Context, r *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error) {
	if s.apply != nil {
		return s.apply(ctx, r)
	}
	return &trafficv1.DecoderMutationResult{Summary: "applied"}, nil
}
func (s stubHandler) Prepare(ctx context.Context, r *trafficv1.PrepareDecodersRequest) (*trafficv1.DecoderMutationResult, error) {
	if s.prepare != nil {
		return s.prepare(ctx, r)
	}
	return &trafficv1.DecoderMutationResult{Summary: "prepared"}, nil
}

func TestPrivateSocket(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home #1")
	h := stubHandler{
		inspect: func(context.Context, *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error) {
			return &trafficv1.DecoderEnvironmentState{Status: "ready", Compatible: true}, nil
		},
		prepare: func(context.Context, *trafficv1.PrepareDecodersRequest) (*trafficv1.DecoderMutationResult, error) {
			return nil, status.Error(codes.ResourceExhausted, "busy")
		},
	}
	stop, unlock, err := admin.Listen(home, func() admin.Handler { return h })
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for path, mode := range map[string]os.FileMode{"run": os.ModeDir | 0700, "run/admin.sock": os.ModeSocket | 0600} {
		info, err := os.Lstat(filepath.Join(home, path))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != mode {
			t.Fatalf("%s: mode %v", path, info.Mode())
		}
	}
	checkLocked := func() {
		t.Helper()
		if _, release, err := admin.Listen(home, func() admin.Handler { return h }); err == nil {
			release()
			t.Fatal("second Gateway acquired home")
		}
	}
	checkLocked()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := adminclient.New(home)
	res, err := client.Inspect(ctx)
	if err != nil || res.GetStatus() != "ready" || !res.GetCompatible() {
		t.Fatalf("inspect: %v, %v", res, err)
	}
	_, err = client.Prepare(ctx)
	if !errors.Is(err, adminclient.ErrBusy) {
		t.Fatalf("expected ErrBusy, got: %v", err)
	}
	target := url.URL{Scheme: "unix", Path: filepath.Join(home, "run/admin.sock")}
	cc, err := grpc.NewClient(target.String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	_, err = trafficv1.NewControlServiceClient(cc).ListDecoders(ctx, &trafficv1.Empty{})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("unexpected control RPC: %v", err)
	}
	stop()
	checkLocked()
	unlock()
	_, unlock2, err := admin.Listen(home, func() admin.Handler { return h })
	if err != nil {
		t.Fatal(err)
	}
	unlock2()
}

func TestSocketRecovery(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "run")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "admin.sock")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, unlock, err := admin.Listen(home, nil); err == nil {
		unlock()
		t.Fatal("replaced regular file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatalf("unexpected file contents: %q, %v", data, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	lis, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	lis.SetUnlinkOnClose(false)
	lis.Close()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, unlock, err := admin.Listen(home, nil); err == nil {
		unlock()
		t.Fatal("accepted public run directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	_, unlock, err := admin.Listen(home, nil)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestDisconnect(t *testing.T) {
	home := t.TempDir()
	started := make(chan struct{})
	finish := make(chan struct{})
	finished := make(chan error, 1)
	h := stubHandler{
		inspect: func(context.Context, *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error) {
			return &trafficv1.DecoderEnvironmentState{Status: "prior"}, nil
		},
		apply: func(ctx context.Context, _ *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error) {
			close(started)
			<-finish
			finished <- ctx.Err()
			return &trafficv1.DecoderMutationResult{Summary: "committed"}, nil
		},
	}
	stop, unlock, err := admin.Listen(home, func() admin.Handler { return h })
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	client := adminclient.New(home)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	clientDone := make(chan error, 1)
	go func() {
		_, err := client.ApplyUpdate(ctx, "preview-1")
		clientDone <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		close(finish)
		t.Fatal(ctx.Err())
	}
	cancel()
	if err := <-clientDone; status.Code(err) != codes.Canceled {
		t.Errorf("client: %v", err)
	}
	res, err := client.Inspect(t.Context())
	if err != nil || res.GetStatus() != "prior" {
		t.Errorf("concurrent inspect: %v, %v", res, err)
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Error("stop returned before accepted handler finished")
	case <-time.After(50 * time.Millisecond):
	}
	close(finish)
	<-stopped
	if err := <-finished; err != nil {
		t.Fatalf("accepted mutation canceled: %v", err)
	}
}
