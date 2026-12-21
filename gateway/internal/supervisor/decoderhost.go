package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	"github.com/nklyshko/traffic-deck/gateway/decoders/remote"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/config"
	"github.com/nklyshko/traffic-deck/gateway/internal/decoderworkspace"
	"github.com/nklyshko/traffic-deck/gateway/internal/install"
	"github.com/nklyshko/traffic-deck/gateway/internal/logging"
)

// DecoderHost owns a host generation and its RPC connection. The last remote registry
// remains installed while the process is down so claims have an honest failure outcome.
type DecoderHost struct {
	op          sync.Mutex
	mu          sync.Mutex
	workspace   *decoderworkspace.Workspace
	enabled     bool
	timeout     time.Duration
	client      *remote.Client
	conn        *grpc.ClientConn
	cmd         *exec.Cmd
	wait        chan error
	output      io.WriteCloser
	socket      string
	launch      decoderworkspace.Launch
	last        *trafficv1.DecoderList
	staleNotice string
	closed      bool
	exits       []time.Time
	cancel      context.CancelFunc
}

func NewDecoderHost() *DecoderHost {
	cfg := config.Load()
	ver := install.Version()
	return &DecoderHost{
		workspace: decoderworkspace.New(config.Home(), install.Checkout(), install.Prefix(), ver),
		enabled:   cfg.Decoders,
		timeout:   cfg.DecoderTimeout,
		last:      &trafficv1.DecoderList{Version: ver, Status: "not started"},
	}
}

func (h *DecoderHost) Start(ctx context.Context) error {
	h.op.Lock()
	defer h.op.Unlock()
	if !h.enabled {
		h.setStatus("disabled by GATEWAY_DECODERS=off")
		return nil
	}
	return h.start(ctx, true)
}

// allocateDecoderSocket creates a private 0700 directory for the decoder host's Unix
// socket, falling back to os.TempDir() and /tmp when $TRAFFIC_DECK_HOME/run would
// exceed sockaddr_un's 104-byte path limit (macOS).
func allocateDecoderSocket(home string) (dir, sock string, err error) {
	const maxUnixSocketPath = 100
	candidates := []struct {
		base   string
		prefix string
		mkdir  bool
	}{
		{base: filepath.Join(home, "run"), prefix: "d-", mkdir: true},
		{base: os.TempDir(), prefix: "td-dec-"},
		{base: "/tmp", prefix: "td-dec-"},
	}
	seen := map[string]bool{}
	var lastErr error
	for _, c := range candidates {
		if c.base == "" || seen[c.base] {
			continue
		}
		seen[c.base] = true
		if c.mkdir {
			if err := os.MkdirAll(c.base, 0o700); err != nil {
				lastErr = err
				continue
			}
		}
		d, err := os.MkdirTemp(c.base, c.prefix)
		if err != nil {
			lastErr = err
			continue
		}
		s := filepath.Join(d, "h.sock")
		if len(s) <= maxUnixSocketPath {
			return d, s, nil
		}
		_ = os.RemoveAll(d)
	}
	if lastErr != nil {
		return "", "", fmt.Errorf("allocate decoder Unix socket: %w", lastErr)
	}
	return "", "", errors.New("allocate decoder Unix socket: no temp path within sockaddr_un limit")
}

func (h *DecoderHost) setStatus(s string) {
	h.mu.Lock()
	h.last.Status = s
	h.mu.Unlock()
}

func (h *DecoderHost) start(ctx context.Context, selectEnvironment bool) error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return errors.New("decoder host closed")
	}
	if h.cmd != nil {
		h.mu.Unlock()
		return nil
	}
	launch := h.launch
	h.mu.Unlock()
	override := os.Getenv("TRAFFICDECK_SERVICE_DECODERS")
	if selectEnvironment && override == "" {
		var err error
		launch, err = h.workspace.Select(ctx)
		if err != nil {
			h.mu.Lock()
			h.launch = launch
			if launch.Version != "" {
				h.last.Version = launch.Version
			}
			h.mu.Unlock()
			h.setStatus(err.Error())
			return err
		}
	}
	if override == "" && launch.Status == decoderworkspace.StatusSyncRequired {
		msg := "decoder environment requires sync; run trafficdeck decoders sync"
		if len(launch.Diagnostics) > 0 {
			msg = launch.Diagnostics[0]
		}
		h.mu.Lock()
		h.launch = launch
		if launch.Version != "" {
			h.last.Version = launch.Version
		}
		h.last.Running = false
		h.last.Decoders = nil
		h.last.Diagnostics = nil
		h.last.Status = msg
		h.mu.Unlock()
		_ = decoders.ReplaceRemote(nil)
		log.Printf("decoder host not started: %s", msg)
		return nil
	}
	argv := launch.Argv
	if override != "" {
		argv = strings.Fields(override)
		launch.Version = install.Version()
		launch.Status = decoderworkspace.StatusOverride
	}
	if len(argv) == 0 {
		h.setStatus("decoder host not prepared; run trafficdeck decoders sync")
		return errors.New("decoder host not prepared; run trafficdeck decoders sync")
	}
	dir, socket, err := allocateDecoderSocket(config.Home())
	if err != nil {
		return err
	}
	var (
		ok         bool
		cmdStarted bool
		exited     bool
		wait       chan error
		output     io.WriteCloser
		cc         *grpc.ClientConn
		client     *remote.Client
	)
	cmd := exec.Command(argv[0], argv[1:]...)
	defer func() {
		if ok {
			return
		}
		if client != nil {
			_ = client.Close()
		}
		if cc != nil {
			_ = cc.Close()
		}
		if cmdStarted && !exited {
			stopDecoderProcess(cmd, wait)
		}
		if output != nil {
			_ = output.Close()
		}
		_ = os.RemoveAll(dir)
	}()
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "PYTHONPATH=") && !strings.HasPrefix(v, "PYTHONHOME=") && !strings.HasPrefix(v, "VIRTUAL_ENV=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	target := "unix:" + socket
	ver := launch.Version
	if ver == "" {
		ver = install.Version()
	}
	cmd.Env = append(cmd.Env, "DECODER_HOST_ADDR="+target, "TRAFFIC_DECK_HOME="+config.Home(), "TRAFFICDECK_VERSION="+ver)
	cmd.SysProcAttr = detachedProcAttr()
	output = logging.ChildLog("decoders")
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		h.setStatus(err.Error())
		return err
	}
	cmdStarted = true
	wait = make(chan error, 1)
	go func() { wait <- cmd.Wait(); close(wait) }()
	cc, err = grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(remote.MaxMessageBytes), grpc.MaxCallSendMsgSize(remote.MaxMessageBytes)))
	if err != nil {
		return err
	}
	timeout := h.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		client, err = remote.New(startup, cc, timeout)
		if err == nil {
			break
		}
		select {
		case <-startup.Done():
			h.setStatus("host startup: " + err.Error())
			return err
		case <-wait:
			exited = true
			h.setStatus("host exited during startup")
			return errors.New("decoder host exited during startup; see decoders log")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err = client.Register(); err != nil {
		return err
	}
	monitorCtx, monitorCancel := context.WithCancel(context.Background())
	h.mu.Lock()
	h.launch = launch
	h.cmd = cmd
	h.wait = wait
	h.conn = cc
	h.client = client
	h.output = output
	h.socket = dir
	h.cancel = monitorCancel
	snapshot := client.Snapshot()
	hostNotice := hostHealthNotice(snapshot)
	h.last = snapshot
	h.last.Version = ver
	h.last.Running = true
	h.last.Status = string(launch.Status)
	if len(launch.Diagnostics) > 0 {
		h.last.Status = launch.Diagnostics[0]
	}
	startupStatus := combineStatus(h.last.Status, hostNotice)
	h.staleNotice = ""
	h.mu.Unlock()
	ok = true
	client.SetFailureHandler(func(err error) {
		log.Printf("decoder host stream failed: %v", err)
		h.mu.Lock()
		current := h.cmd == cmd
		h.mu.Unlock()
		if current {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	})
	log.Printf("decoder host started (version %s, status %s)", ver, startupStatus)
	go h.monitor(monitorCtx, cmd, wait)
	return nil
}

func stopDecoderProcess(cmd *exec.Cmd, wait <-chan error) {
	if cmd == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-wait:
	case <-time.After(2 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-wait
	}
}

var restartBaseDelay = time.Second

func (h *DecoderHost) stop(cancelMonitor bool) {
	h.mu.Lock()
	if cancelMonitor && h.cancel != nil {
		h.cancel()
		h.cancel = nil
	}
	cmd, wait, cc, client, output, dir := h.cmd, h.wait, h.conn, h.client, h.output, h.socket
	if client != nil {
		snapshot := client.Snapshot()
		h.last.Decoders = snapshot.Decoders
		h.last.Diagnostics = snapshot.Diagnostics
	}
	h.cmd = nil
	h.wait = nil
	h.conn = nil
	h.client = nil
	h.output = nil
	h.socket = ""
	h.last.Running = false
	h.staleNotice = ""
	h.mu.Unlock()
	if client != nil {
		client.Close()
	}
	if cc != nil {
		cc.Close()
	}
	stopDecoderProcess(cmd, wait)
	if output != nil {
		_ = output.Close()
	}
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
}

func (h *DecoderHost) recordExitLocked(now time.Time) (time.Duration, bool) {
	kept := h.exits[:0]
	for _, t := range h.exits {
		if now.Sub(t) < 10*time.Minute {
			kept = append(kept, t)
		}
	}
	h.exits = append(kept, now)
	if len(h.exits) >= 5 {
		return 0, true
	}
	delay := restartBaseDelay << uint(len(h.exits)-1)
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	return delay, false
}

func (h *DecoderHost) monitor(ctx context.Context, cmd *exec.Cmd, wait <-chan error) {
	select {
	case <-ctx.Done():
		return
	case <-wait:
	}
	h.op.Lock()
	h.mu.Lock()
	current := ctx.Err() == nil && h.cmd == cmd
	h.mu.Unlock()
	if !current {
		h.op.Unlock()
		return
	}
	h.stop(false)
	for {
		delay, giveUp := h.recordExitLocked(time.Now())
		if giveUp {
			const msg = "host unavailable: five exits in ten minutes; decoders are off until explicit restart"
			log.Printf("decoder host: %s", msg)
			h.setStatus(msg)
			h.op.Unlock()
			return
		}
		h.setStatus(fmt.Sprintf("host unavailable; restarting in %s", delay))
		h.op.Unlock()

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		h.op.Lock()
		h.mu.Lock()
		skip := ctx.Err() != nil || h.closed || h.cmd != nil
		h.mu.Unlock()
		if skip {
			h.op.Unlock()
			return
		}
		err := h.start(ctx, false)
		if err == nil {
			h.op.Unlock()
			return
		}
		log.Printf("decoder host restart: %v", err)
	}
}

func (h *DecoderHost) List(ctx context.Context) (*trafficv1.DecoderList, error) {
	h.mu.Lock()
	out := proto.Clone(h.last).(*trafficv1.DecoderList)
	staleNotice := h.staleNotice
	runningEnv := h.launch.EnvID
	runningVer := h.launch.Version
	var hostNotice string
	if h.client != nil {
		snapshot := h.client.Snapshot()
		out.Decoders = snapshot.Decoders
		out.Diagnostics = snapshot.Diagnostics
		hostNotice = hostHealthNotice(snapshot)
	}
	h.mu.Unlock()
	out.Status = combineStatus(out.Status, hostNotice)
	out.Status = combineStatus(out.Status, staleNotice)
	if runningVer == "" {
		runningVer = install.Version()
	}
	if out.Version == "" {
		out.Version = runningVer
	}
	// Select is a fast local config/active.toml check (no Python spawn or wheel unzip).
	if os.Getenv("TRAFFICDECK_SERVICE_DECODERS") == "" && h.enabled {
		var notice string
		if selected, err := h.workspace.Select(ctx); err != nil {
			notice = workspaceUnavailableNotice(err)
		} else {
			switch {
			case selected.Status == decoderworkspace.StatusSyncRequired:
				if len(selected.Diagnostics) > 0 {
					notice = selected.Diagnostics[0]
				} else {
					notice = "configuration requires sync; run trafficdeck decoders sync"
				}
			case selected.Status == decoderworkspace.StatusPending:
				notice = "pending configuration; run trafficdeck decoders sync"
			case selected.Status == decoderworkspace.StatusReady && selected.EnvID != runningEnv:
				notice = "newer decoder environment prepared; restart decoders to activate"
			case selected.Status == decoderworkspace.StatusBuiltin && runningEnv != "":
				notice = "protocol decoders cleared; restart decoders to use built-in host"
			}
		}
		out.Status = combineStatus(out.Status, notice)
	}
	return out, nil
}

func workspaceUnavailableNotice(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "unavailable") {
		return msg
	}
	return "selected decoder environment unavailable: " + msg
}

func hostHealthNotice(snapshot *trafficv1.DecoderList) string {
	if snapshot == nil {
		return ""
	}
	if snapshot.Status != "" && snapshot.Status != "running" {
		return snapshot.Status
	}
	if len(snapshot.Diagnostics) > 0 {
		return "degraded"
	}
	return ""
}

func combineStatus(existing, notice string) string {
	if notice == "" {
		return existing
	}
	switch existing {
	case "", string(decoderworkspace.StatusReady), string(decoderworkspace.StatusBuiltin), string(decoderworkspace.StatusOverride), string(decoderworkspace.StatusPending):
		return notice
	}
	if strings.Contains(existing, notice) {
		return existing
	}
	return existing + "; " + notice
}

func (h *DecoderHost) Reload(ctx context.Context, req *trafficv1.ReloadDecodersRequest) (*trafficv1.DecoderList, error) {
	h.op.Lock()
	defer h.op.Unlock()
	h.mu.Lock()
	currentVersion := h.launch.Version
	if currentVersion == "" {
		currentVersion = install.Version()
	}
	client := h.client
	cc := h.conn
	h.mu.Unlock()
	if !h.enabled {
		return nil, errors.New("decoders disabled by GATEWAY_DECODERS=off")
	}
	if req.GetVersion() != "" && req.GetVersion() != currentVersion {
		return nil, fmt.Errorf("TrafficDeck version mismatch (request %s, gateway %s)", req.GetVersion(), currentVersion)
	}
	if req.GetActivate() {
		if req.GetVersion() == "" {
			return nil, errors.New("activation requires TrafficDeck version")
		}
		selected, err := h.workspace.Select(ctx)
		if err != nil {
			return nil, err
		}
		if selected.Version != req.GetVersion() {
			return nil, fmt.Errorf("TrafficDeck version mismatch (request %s, gateway %s)", req.GetVersion(), selected.Version)
		}
		if len(selected.Argv) == 0 {
			return nil, errors.New("selected decoder environment is unavailable")
		}
	}
	if req.GetRestart() || req.GetActivate() {
		h.stop(true)
		h.exits = nil
		// Explicit restart/activate re-selects the current active environment; automatic
		// crash recovery in monitor() still calls start(ctx, false) to stay on the old env.
		if err := h.start(ctx, true); err != nil {
			return nil, err
		}
	} else {
		if client == nil || cc == nil {
			return nil, errors.New("decoder host unavailable; restart required")
		}
		result, err := client.Reload(ctx)
		if err != nil {
			return nil, err
		}
		if err := client.Register(); err != nil {
			return nil, err
		}
		var staleNotice string
		if len(result.GetStale()) > 0 {
			var changed []string
			for _, registration := range result.GetStale() {
				transport := registration.GetTransport()
				if transport == trafficv1.DecoderTransport_DECODER_TRANSPORT_UNSPECIFIED {
					transport = trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP
				}
				changed = append(changed, registration.GetName()+"/"+strings.TrimPrefix(transport.String(), "DECODER_TRANSPORT_"))
			}
			staleNotice = "restart required for changed decoders: " + strings.Join(changed, ", ")
		}
		h.mu.Lock()
		h.staleNotice = staleNotice
		h.mu.Unlock()
	}
	return h.List(ctx)
}

func (h *DecoderHost) Close() {
	h.op.Lock()
	defer h.op.Unlock()
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.stop(true)
}
