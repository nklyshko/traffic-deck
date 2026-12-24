// Package admin hosts the Gateway's private decoder management service.
package admin

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Handler serves the Gateway's privileged decoder management RPCs.
type Handler interface {
	Inspect(context.Context, *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error)
	Install(context.Context, *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error)
	Remove(context.Context, *trafficv1.RemoveDecoderRequest) (*trafficv1.DecoderMutationResult, error)
	PreviewUpdate(context.Context, *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error)
	ApplyUpdate(context.Context, *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error)
	Prepare(context.Context, *trafficv1.PrepareDecodersRequest) (*trafficv1.DecoderMutationResult, error)
}

type service struct {
	trafficv1.UnimplementedAdminServiceServer
	handler func() Handler
}

func (s service) current() (Handler, error) {
	if s.handler == nil {
		return nil, status.Error(codes.Unavailable, "Gateway starting; retry shortly")
	}
	h := s.handler()
	if h == nil {
		return nil, status.Error(codes.Unavailable, "Gateway starting; retry shortly")
	}
	return h, nil
}

func (s service) Inspect(ctx context.Context, req *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error) {
	h, err := s.current()
	if err != nil {
		return nil, err
	}
	return h.Inspect(ctx, req)
}

// The manager's internal deadline, not the lifetime of the confirming client,
// bounds accepted mutations (including restoration of the previous host).
func (s service) Install(ctx context.Context, req *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	h, err := s.current()
	if err != nil {
		return nil, err
	}
	return h.Install(context.WithoutCancel(ctx), req)
}

func (s service) Remove(ctx context.Context, req *trafficv1.RemoveDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	h, err := s.current()
	if err != nil {
		return nil, err
	}
	return h.Remove(context.WithoutCancel(ctx), req)
}

func (s service) PreviewUpdate(ctx context.Context, req *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error) {
	h, err := s.current()
	if err != nil {
		return nil, err
	}
	return h.PreviewUpdate(context.WithoutCancel(ctx), req)
}

func (s service) ApplyUpdate(ctx context.Context, req *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error) {
	h, err := s.current()
	if err != nil {
		return nil, err
	}
	return h.ApplyUpdate(context.WithoutCancel(ctx), req)
}

func (s service) Prepare(ctx context.Context, req *trafficv1.PrepareDecodersRequest) (*trafficv1.DecoderMutationResult, error) {
	h, err := s.current()
	if err != nil {
		return nil, err
	}
	return h.Prepare(context.WithoutCancel(ctx), req)
}

// Listen takes exclusive ownership of home. Stop drains handlers before host
// teardown; unlock releases ownership only after the rest of teardown finishes.
func Listen(home string, handler func() Handler) (stop func(), unlock func(), err error) {
	dir := filepath.Join(home, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, err
	}
	// The socket is briefly subject to umask before chmod, so the directory
	// itself must already be private and must not be a symlink.
	if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0o700 {
		return nil, nil, fmt.Errorf("%s must be a private directory owned by the current user (mode 0700)", dir)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "gateway.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, nil, fmt.Errorf("a Gateway is already running for %s", home)
		}
		return nil, nil, err
	}
	// Never unlink the lock file: racing starters must lock the same inode.
	lis, err := listenSocket(filepath.Join(dir, "admin.sock"))
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	srv := grpc.NewServer(grpc.WaitForHandlers(true))
	trafficv1.RegisterAdminServiceServer(srv, service{handler: handler})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			log.Printf("admin service: %v", err)
		}
	}()
	stop = sync.OnceFunc(func() {
		srv.Stop()
		<-done
	})
	unlock = sync.OnceFunc(func() {
		stop()
		lock.Close()
	})
	return stop, unlock, nil
}

func listenSocket(path string) (net.Listener, error) {
	// Only the lifetime lock owner can safely remove a socket left by a crash.
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to replace non-socket %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	lis, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		lis.Close()
		return nil, err
	}
	return lis, nil
}
