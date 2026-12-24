package supervisor

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/nklyshko/traffic-deck/gateway/internal/config"
)

var ErrDecoderBusy = errors.New("decoder busy: capture, decoding or decoder management in progress")

// Standalone import and decoder test processes can still own a generation when
// the Gateway starts. Keep the inode across restarts and include GC in the lease.
func BeginDecode() (func(), error) { return lockActivity(config.Home(), unix.LOCK_SH) }

func lockActivity(home string, mode int) (func(), error) {
	dir := filepath.Join(home, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "activity.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrDecoderBusy
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func (h *DecoderHost) BeginActivity() (func(), error) {
	if h == nil {
		return func() {}, nil
	}
	if !h.activity.TryRLock() {
		return nil, ErrDecoderBusy
	}
	return h.activity.RUnlock, nil
}

// The monitor also takes op, so crash recovery cannot race a candidate or
// resurrect an old host during publication. List uses only mu.
func (h *DecoderHost) BeginMutation() (func(), error) {
	if !h.op.TryLock() {
		return nil, ErrDecoderBusy
	}
	if h.closed {
		h.op.Unlock()
		return nil, errors.New("decoder host closed")
	}
	if !h.activity.TryLock() {
		h.op.Unlock()
		return nil, ErrDecoderBusy
	}
	home := h.home
	if home == "" {
		home = config.Home()
	}
	release, err := lockActivity(home, unix.LOCK_EX)
	if err != nil {
		h.activity.Unlock()
		h.op.Unlock()
		return nil, err
	}
	return func() {
		release()
		h.activity.Unlock()
		h.op.Unlock()
	}, nil
}
