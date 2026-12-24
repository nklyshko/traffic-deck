package decoderworkspace

import (
	"bytes"
	"context"

	"crypto/sha256"
	"encoding/hex"

	"errors"
	"fmt"

	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/nklyshko/traffic-deck/gateway/internal/install"
	"golang.org/x/sys/unix"
)

type Status string

const (
	StatusBuiltin      Status = "builtin"
	StatusReady        Status = "ready"
	StatusPending      Status = "pending"
	StatusSyncRequired Status = "sync-required"
	StatusUnavailable  Status = "unavailable"
	StatusOverride     Status = "override"
)

// Workspace is bound to an executable-selected install or checkout, never cwd.
type Workspace struct {
	home     string
	checkout string
	prefix   string
	version  string
}

func New(home, checkout, prefix string, version ...string) *Workspace {
	if prefix != "" {
		checkout = ""
	}
	v := ""
	if len(version) > 0 {
		v = version[0]
	}
	return &Workspace{home: home, checkout: checkout, prefix: prefix, version: v}
}

// Launch describes selection, not activation of a live gateway.
type Launch struct {
	Expected    []string `json:"-"`
	Argv        []string `json:"argv"`
	Version     string   `json:"version"`
	EnvID       string   `json:"env_id,omitempty"`
	Status      Status   `json:"status"`
	DesiredHash string   `json:"desired_hash"`
	ActiveHash  string   `json:"active_hash,omitempty"`
	Diagnostics []string `json:"diagnostics,omitempty"`
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (w *Workspace) buildVersion() string {
	if w.version != "" {
		return w.version
	}
	if w.prefix != "" {
		var info install.Info
		if _, err := toml.DecodeFile(filepath.Join(w.prefix, "install.toml"), &info); err == nil {
			if info.Version != "" {
				return info.Version
			}
		}
	}
	return install.Version()
}

func (w *Workspace) prepareDevHost(ctx context.Context) error {
	if executable(w.python()) == nil {
		return nil
	}
	unlock, err := lock(ctx, filepath.Join(w.checkout, ".decoder-build", "prepare.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if executable(w.python()) == nil {
		return nil
	}
	hostDir := filepath.Join(w.checkout, "decoders", "host")
	// An inherited UV_PROJECT_ENVIRONMENT must not redirect writes to another venv.
	env := []string{"UV_PROJECT_ENVIRONMENT=" + filepath.Join(hostDir, ".venv")}
	_, err = command(ctx, hostDir, env, "uv", "sync", "--locked", "--no-dev")
	return err
}

func (w *Workspace) python() string {
	if w.prefix != "" {
		return filepath.Join(w.prefix, "venvs", "decoder_host", "bin", "python")
	}
	if w.checkout != "" {
		return filepath.Join(w.checkout, "decoders", "host", ".venv", "bin", "python")
	}
	return ""
}

func command(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	return runCommand(ctx, dir, env, false, name, args...)
}

func runCommand(ctx context.Context, dir string, env []string, parentPipe bool, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	// Put tool invocations in their own process group so deadline expiry reaps
	// child git/build processes instead of hanging on inherited pipes.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	var pipeR, pipeW *os.File
	if parentPipe {
		var err error
		pipeR, pipeW, err = os.Pipe()
		if err != nil {
			return nil, err
		}
		defer pipeW.Close()
		cmd.ExtraFiles = []*os.File{pipeR}
		cmd.Env = append(cmd.Env, "DECODER_HOST_PARENT_FD=3")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		if pipeR != nil {
			_ = pipeR.Close()
		}
		return nil, fmt.Errorf("%s failed: %w: %s", filepath.Base(name), err, strings.TrimSpace(stderr.String()))
	}
	if pipeR != nil {
		_ = pipeR.Close()
	}
	if err := cmd.Wait(); err != nil {
		return stdout.Bytes(), fmt.Errorf("%s failed: %w: %s", filepath.Base(name), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func hostArgv(python string, extra ...string) []string {
	argv := make([]string, 0, 4+len(extra))
	argv = append(argv, python, "-I", "-m", "trafficdeck_decoders.host")
	return append(argv, extra...)
}

func (w *Workspace) builtinLaunch(ver, desired string) (Launch, error) {
	result := Launch{Version: ver, DesiredHash: desired, Status: StatusBuiltin}
	if w.python() == "" {
		result.Status = StatusUnavailable
		return result, errors.New("no selected TrafficDeck install or checkout")
	}
	if err := executable(w.python()); err != nil {
		result.Status = StatusUnavailable
		return result, err
	}
	result.Argv = hostArgv(w.python())
	return result, nil
}

func syncRequiredLaunch(ver, desired, msg string) Launch {
	return Launch{Version: ver, DesiredHash: desired, Status: StatusSyncRequired, Diagnostics: []string{msg}}
}

func executable(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("%s is not executable", path)
	}
	return nil
}

func editableName(path string) (string, error) {
	data, err := os.ReadFile(filepath.Join(path, "pyproject.toml"))
	if err != nil {
		return "", err
	}
	return validateSourceProject(data, "")
}

var packageName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)

func normalize(s string) string {
	return regexp.MustCompile(`[-_.]+`).ReplaceAllString(strings.ToLower(s), "-")
}

func lock(ctx context.Context, path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func writeTOML(path string, v any) error {
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(v); err != nil {
		return err
	}
	return atomicWrite(path, b.Bytes(), 0600)
}

func atomicWrite(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return atomicWrite(to, b, 0600)
}

type probeDiagnostic struct {
	Source string `json:"source"`
	Name   string `json:"name"`
	Error  string `json:"error"`
}

func formatProbeDiagnostics(diags []probeDiagnostic) string {
	parts := make([]string, 0, len(diags))
	for _, diag := range diags {
		prefix := diag.Source
		if diag.Name != "" {
			if prefix != "" {
				prefix += " (" + diag.Name + ")"
			} else {
				prefix = diag.Name
			}
		}
		switch {
		case prefix != "" && diag.Error != "":
			parts = append(parts, prefix+": "+diag.Error)
		case diag.Error != "":
			parts = append(parts, diag.Error)
		case prefix != "":
			parts = append(parts, prefix)
		}
	}
	return strings.Join(parts, "; ")
}

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
