package sourcemgr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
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
	op        sync.Mutex
	mu        sync.Mutex
	workspace *decoderworkspace.Workspace
	client    *remote.Client
	conn      *grpc.ClientConn
	cmd       *exec.Cmd
	wait      chan error
	output    io.WriteCloser
	socket    string
	launch    decoderworkspace.Launch
	last      *trafficv1.DecoderList
	closed    bool
	exits     []time.Time
	cancel    context.CancelFunc
}

func NewDecoderHost() *DecoderHost {
	return &DecoderHost{workspace: decoderworkspace.New(config.Home(), install.Checkout(), install.Prefix()), last: &trafficv1.DecoderList{Status: "not started"}}
}

func (h *DecoderHost) Start(ctx context.Context) error {
	h.op.Lock()
	defer h.op.Unlock()
	if strings.EqualFold(os.Getenv("GATEWAY_DECODERS"), "off") {
		h.setStatus("disabled by GATEWAY_DECODERS=off")
		return nil
	}
	return h.start(ctx, true)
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
			h.last.RuntimeId = launch.RuntimeID
			h.last.Generation = launch.Generation
			h.mu.Unlock()
			h.setStatus(err.Error())
			return err
		}
	}
	argv := launch.Argv
	if override != "" {
		argv = strings.Fields(override)
		launch.Status = "explicit service override"
	}
	if len(argv) == 0 {
		h.setStatus("decoder host not prepared; run trafficdeck decoders sync")
		return errors.New("decoder host not prepared; run trafficdeck decoders sync")
	}
	run := filepath.Join(config.Home(), "run")
	if err := os.MkdirAll(run, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(run, "d-")
	if err != nil {
		return err
	}
	socket := filepath.Join(dir, "h.sock")
	// sockaddr_un is short even when the configured home is long. TCP stays loopback-only.
	network, address := "unix", socket
	if len(socket) > 100 {
		network, address = "tcp", "127.0.0.1:0"
	}
	if network == "tcp" {
		lis, e := net.Listen("tcp", address)
		if e != nil {
			os.RemoveAll(dir)
			return e
		}
		address = lis.Addr().String()
		lis.Close()
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "PYTHONPATH=") && !strings.HasPrefix(v, "PYTHONHOME=") && !strings.HasPrefix(v, "VIRTUAL_ENV=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	hostAddress := address
	if network == "unix" {
		hostAddress = "unix:" + address
	}
	cmd.Env = append(cmd.Env, "DECODER_HOST_ADDR="+hostAddress, "TRAFFIC_DECK_HOME="+config.Home(), "DECODER_RUNTIME_ID="+launch.RuntimeID, "DECODER_GENERATION="+launch.Generation)
	cmd.SysProcAttr = detachedProcAttr()
	output := logging.ChildLog("decoders")
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		output.Close()
		os.RemoveAll(dir)
		h.setStatus(err.Error())
		return err
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait(); close(wait) }()
	target := "unix:" + address
	if network == "tcp" {
		target = address
	}
	cc, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20), grpc.MaxCallSendMsgSize(64<<20)))
	if err != nil {
		stopDecoderProcess(cmd, wait)
		output.Close()
		os.RemoveAll(dir)
		return err
	}
	timeout := 10 * time.Second
	if v := os.Getenv("GATEWAY_DECODER_TIMEOUT"); v != "" {
		if d, e := time.ParseDuration(v); e == nil && d > 0 {
			timeout = d
		}
	}
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var client *remote.Client
	for {
		client, err = remote.New(startup, cc, timeout)
		if err == nil {
			break
		}
		select {
		case <-startup.Done():
			cc.Close()
			stopDecoderProcess(cmd, wait)
			output.Close()
			os.RemoveAll(dir)
			h.setStatus("host startup: " + err.Error())
			return err
		case <-wait:
			cc.Close()
			output.Close()
			os.RemoveAll(dir)
			h.setStatus("host exited during startup")
			return errors.New("decoder host exited during startup; see decoders log")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err = client.Register(); err != nil {
		client.Close()
		cc.Close()
		stopDecoderProcess(cmd, wait)
		output.Close()
		os.RemoveAll(dir)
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
	h.last = client.Snapshot()
	h.last.RuntimeId = launch.RuntimeID
	h.last.Generation = launch.Generation
	h.last.Running = true
	h.last.Status = launch.Status
	h.mu.Unlock()
	client.SetFailureHandler(func(err error) {
		log.Printf("decoder host stream failed: %v", err)
		h.mu.Lock()
		current := h.cmd == cmd
		h.mu.Unlock()
		if current {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	})
	log.Printf("decoder host started (runtime %s, generation %s)", launch.RuntimeID, launch.Generation)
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

func (h *DecoderHost) stop() {
	h.mu.Lock()
	if h.cancel != nil {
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

func (h *DecoderHost) monitor(ctx context.Context, cmd *exec.Cmd, wait <-chan error) {
	select {
	case <-ctx.Done():
		return
	case <-wait:
	}
	h.op.Lock()
	defer h.op.Unlock()
	select {
	case <-ctx.Done():
		return
	default:
	}
	h.mu.Lock()
	current := h.cmd == cmd
	h.mu.Unlock()
	if !current {
		return
	}
	h.stop()
	now := time.Now()
	kept := h.exits[:0]
	for _, t := range h.exits {
		if now.Sub(t) < 10*time.Minute {
			kept = append(kept, t)
		}
	}
	h.exits = append(kept, now)
	if len(h.exits) >= 5 {
		h.setStatus("host unavailable: five exits in ten minutes; restart decoders explicitly")
		return
	}
	delay := time.Second << uint(len(h.exits)-1)
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	h.setStatus(fmt.Sprintf("host unavailable; restarting in %s", delay))
	// Do not hold the operation mutex while waiting: shutdown must cancel backoff promptly.
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		<-timer.C
		h.op.Lock()
		defer h.op.Unlock()
		h.mu.Lock()
		closed := h.closed
		running := h.cmd != nil
		h.mu.Unlock()
		if closed || running {
			return
		}
		if err := h.start(context.Background(), false); err != nil {
			log.Printf("decoder host restart: %v", err)
			h.retryFailedStart()
		}
	}()
}

func (h *DecoderHost) retryFailedStart() {
	h.exits = append(h.exits, time.Now())
	if len(h.exits) >= 5 {
		h.setStatus("host unavailable: restart limit reached; restart decoders explicitly")
		return
	}
	go func() {
		time.AfterFunc(30*time.Second, func() {
			h.op.Lock()
			defer h.op.Unlock()
			h.mu.Lock()
			closed := h.closed
			running := h.cmd != nil
			h.mu.Unlock()
			if !closed && !running {
				if err := h.start(context.Background(), false); err != nil {
					h.retryFailedStart()
				}
			}
		})
	}()
}

func (h *DecoderHost) List(ctx context.Context) (*trafficv1.DecoderList, error) {
	h.mu.Lock()
	out := proto.Clone(h.last).(*trafficv1.DecoderList)
	if h.client != nil {
		snapshot := h.client.Snapshot()
		out.Decoders = snapshot.Decoders
		out.Diagnostics = snapshot.Diagnostics
	}
	h.mu.Unlock()
	// Status must not wait behind a decoder stuck in Python. It is a local snapshot.
	if selected, err := h.workspace.Status(ctx); err == nil && selected.RuntimeID == out.RuntimeId && selected.Status == "pending" {
		out.Status = "pending configuration; run trafficdeck decoders sync"
	}
	return out, nil
}

func (h *DecoderHost) Reload(ctx context.Context, req *trafficv1.ReloadDecodersRequest) (*trafficv1.DecoderList, error) {
	h.op.Lock()
	defer h.op.Unlock()
	h.mu.Lock()
	runtimeID := h.launch.RuntimeID
	client := h.client
	cc := h.conn
	h.mu.Unlock()
	if strings.EqualFold(os.Getenv("GATEWAY_DECODERS"), "off") {
		return nil, errors.New("decoders disabled by GATEWAY_DECODERS=off")
	}
	if req.GetActivate() && req.GetRuntimeId() == "" {
		return nil, errors.New("activation requires runtime_id")
	}
	var prepared *decoderworkspace.Launch
	if req.GetActivate() {
		selected, err := h.workspace.Select(ctx)
		if err != nil {
			return nil, err
		}
		if selected.RuntimeID != req.GetRuntimeId() || (runtimeID != "" && runtimeID != selected.RuntimeID) {
			return nil, errors.New("decoder runtime identity differs from selected gateway")
		}
		if len(selected.Argv) == 0 {
			return nil, errors.New("selected decoder environment is unavailable")
		}
		prepared = &selected
	} else if req.GetRuntimeId() != "" && req.GetRuntimeId() != runtimeID {
		return nil, errors.New("decoder runtime identity differs from selected gateway")
	}
	if req.GetRestart() || req.GetActivate() {
		h.stop()
		h.exits = nil
		if prepared != nil {
			h.mu.Lock()
			h.launch = *prepared
			h.mu.Unlock()
		}
		h.mu.Lock()
		needsSelection := len(h.launch.Argv) == 0
		h.mu.Unlock()
		if err := h.start(ctx, needsSelection); err != nil {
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
		if len(result.GetStale()) > 0 {
			var changed []string
			for _, registration := range result.GetStale() {
				changed = append(changed, registration.GetName()+"/"+strings.TrimPrefix(registration.GetTransport().String(), "DECODER_TRANSPORT_"))
			}
			h.setStatus("restart required for changed decoders: " + strings.Join(changed, ", "))
		}
	}
	return h.List(ctx)
}

func (h *DecoderHost) Close() {
	h.op.Lock()
	defer h.op.Unlock()
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.stop()
}
