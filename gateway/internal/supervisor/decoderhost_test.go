package supervisor

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decoderworkspace"
	"google.golang.org/grpc"
)

type helperDecoder struct {
	trafficv1.UnimplementedDecoderServiceServer
}

func helperDecoderList() *trafficv1.DecoderList {
	list := &trafficv1.DecoderList{
		ApiVersion: 1,
		Decoders: []*trafficv1.DecoderDescriptor{{
			Name:      "helper",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match:     []*trafficv1.DecoderMatchRules{{Host: []string{"helper.test"}}},
		}},
		Status: "running",
	}
	if flag := os.Getenv("TD_DECODER_BROKEN_FILE"); flag != "" {
		if _, err := os.Stat(flag); err == nil {
			list.Status = "degraded"
			list.Diagnostics = []*trafficv1.DecoderDiagnostic{{
				Source: flag,
				Name:   "broken",
				Error:  "import failed",
			}}
		}
	}
	return list
}

func (helperDecoder) ListDecoders(context.Context, *trafficv1.DecoderEmpty) (*trafficv1.DecoderList, error) {
	return helperDecoderList(), nil
}
func (helperDecoder) Reload(context.Context, *trafficv1.DecoderEmpty) (*trafficv1.DecoderReloadResponse, error) {
	var stale []*trafficv1.DecoderRegistration
	if flag := os.Getenv("TD_DECODER_STALE_FILE"); flag != "" {
		if _, err := os.Stat(flag); err == nil {
			stale = []*trafficv1.DecoderRegistration{
				{Name: "helper", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP},
				{Name: "helper", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS},
			}
		}
	} else {
		stale = []*trafficv1.DecoderRegistration{
			{Name: "helper", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP},
			{Name: "helper", Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS},
		}
	}
	return &trafficv1.DecoderReloadResponse{List: helperDecoderList(), Stale: stale}, nil
}
func (helperDecoder) Decode(stream grpc.BidiStreamingServer[trafficv1.DecodeRequest, trafficv1.DecodeResponse]) error {
	for {
		request, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		out := &trafficv1.DecodeResponse{}
		switch op := request.Op.(type) {
		case *trafficv1.DecodeRequest_Open:
			out.ConnId = op.Open.ConnId
		case *trafficv1.DecodeRequest_Chunk:
			out.ConnId = op.Chunk.ConnId
			out.Seq = op.Chunk.Seq
			out.Messages = []*trafficv1.DecoderMessage{{Payload: op.Chunk.Data, FromClient: op.Chunk.FromClient, TsUnixMicros: op.Chunk.TsUnixMicros}}
		case *trafficv1.DecodeRequest_Close:
			out.ConnId = op.Close.ConnId
			out.Seq = op.Close.Seq
		}
		if err := stream.Send(out); err != nil {
			return err
		}
	}
}

func TestDecoderHostHelperProcess(t *testing.T) {
	if os.Getenv("TD_DECODER_HELPER") != "1" {
		return
	}
	address := os.Getenv("DECODER_HOST_ADDR")
	network := "tcp"
	if strings.HasPrefix(address, "unix:") {
		network = "unix"
		address = strings.TrimPrefix(address, "unix:")
	}
	lis, err := net.Listen(network, address)
	if err != nil {
		os.Exit(3)
	}
	srv := grpc.NewServer()
	trafficv1.RegisterDecoderServiceServer(srv, helperDecoder{})
	_ = srv.Serve(lis)
	os.Exit(0)
}
func helperHost(t *testing.T) *DecoderHost {
	t.Helper()
	t.Setenv("TRAFFIC_DECK_HOME", t.TempDir())
	t.Setenv("GATEWAY_DECODERS", "")
	t.Setenv("TD_DECODER_HELPER", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRAFFICDECK_SERVICE_DECODERS", exe+" -test.run=^TestDecoderHostHelperProcess$")
	host := NewDecoderHost()
	t.Cleanup(host.Close)
	t.Cleanup(func() { _ = decoders.ReplaceRemote(nil) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := host.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return host
}
func TestDecoderHostLifecycleAndCachedClaims(t *testing.T) {
	host := helperHost(t)
	ctx := context.Background()
	state, err := host.List(ctx)
	if err != nil || !state.Running || len(state.Decoders) != 1 {
		t.Fatalf("state=%v err=%v", state, err)
	}
	matched := decoders.MatchFirst(decoders.ConnMeta{Transport: decoders.TCP, Names: []decoders.Name{{Value: "helper.test", Source: decoders.NameSourceSNI}}})
	if matched == nil {
		t.Fatal("no matching decoder claim")
	}
	session := matched.NewSession(decoders.ConnMeta{Transport: decoders.TCP, Names: []decoders.Name{{Value: "helper.test", Source: decoders.NameSourceSNI}}})
	messages, err := session.Feed(decoders.Turn{FromClient: true, Data: []byte("hello"), TSUnixMicros: 123}, "")
	if err != nil || len(messages) != 1 || string(messages[0].Payload) != "hello" || messages[0].TSUnixMicros != 123 {
		t.Fatalf("messages=%v err=%v", messages, err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Reload(ctx, &trafficv1.ReloadDecodersRequest{Restart: true, Version: "wrong"}); err == nil {
		t.Fatal("accepted wrong version")
	}
	host.Close()
	state, _ = host.List(ctx)
	if state.Running {
		t.Fatal("still running")
	}
	matched = decoders.MatchFirst(decoders.ConnMeta{Transport: decoders.TCP, Names: []decoders.Name{{Value: "helper.test", Source: decoders.NameSourceSNI}}})
	if matched == nil {
		t.Fatal("lost cached declaration")
	}
	session = matched.NewSession(decoders.ConnMeta{Transport: decoders.TCP, Names: []decoders.Name{{Value: "helper.test", Source: decoders.NameSourceSNI}}})
	if _, err := session.Feed(decoders.Turn{Data: []byte("later")}, ""); err == nil {
		t.Fatal("offline decoder did not fail")
	}
}
func TestDecoderHostReloadIdentifiesStaleTransports(t *testing.T) {
	host := helperHost(t)
	state, err := host.Reload(context.Background(), &trafficv1.ReloadDecodersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(state.Status, "helper/TCP") || !strings.Contains(state.Status, "helper/WS") {
		t.Fatalf("stale registrations lost transport identity: %s", state.Status)
	}
}

func TestDecoderHostRestartAfterExit(t *testing.T) {
	host := helperHost(t)
	host.mu.Lock()
	first := host.cmd.Process.Pid
	_ = host.cmd.Process.Kill()
	host.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		host.mu.Lock()
		cmd := host.cmd
		restarted := cmd != nil && cmd.Process.Pid != first
		host.mu.Unlock()
		if restarted {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	state, _ := host.List(context.Background())
	t.Fatalf("host did not restart: %v", state)
}
func TestDecoderHostDisabled(t *testing.T) {
	t.Setenv("TRAFFIC_DECK_HOME", t.TempDir())
	t.Setenv("GATEWAY_DECODERS", "off")
	host := NewDecoderHost()
	defer host.Close()
	if err := host.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, _ := host.List(context.Background())
	if state.Running || !strings.Contains(state.Status, "disabled") {
		t.Fatalf("%v", state)
	}
	if _, err := host.Reload(context.Background(), &trafficv1.ReloadDecodersRequest{Restart: true}); err == nil {
		t.Fatal("restart bypassed disabled mode")
	}
}

func TestDecoderHostDisabledViaConfigFile(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte("GATEWAY_DECODERS = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRAFFIC_DECK_HOME", home)
	t.Setenv("GATEWAY_DECODERS", "")
	host := NewDecoderHost()
	defer host.Close()
	if err := host.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, _ := host.List(context.Background())
	if state.Running || !strings.Contains(state.Status, "disabled") {
		t.Fatalf("%v", state)
	}
}
func TestDecoderHostLongHomeFallsBackToShortUnixSocket(t *testing.T) {
	host := helperHost(t)
	host.Close()
	// Both TRAFFIC_DECK_HOME and TMPDIR are too long for sockaddr_un; allocation must
	// still succeed over a private Unix socket (falling back to /tmp), never TCP.
	longBase := filepath.Join(t.TempDir(), strings.Repeat("long", 35))
	if err := os.MkdirAll(longBase, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRAFFIC_DECK_HOME", longBase)
	t.Setenv("TMPDIR", longBase)
	next := NewDecoderHost()
	defer next.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := next.Start(ctx); err != nil {
		t.Fatal(err)
	}
	next.mu.Lock()
	sock := next.socket
	next.mu.Unlock()
	if sock == "" || len(sock) > 100 || !strings.HasPrefix(sock, "/tmp/") {
		t.Fatalf("expected short /tmp Unix socket, got %q", sock)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("expected Unix socket file %q to exist: %v", sock, err)
	}
	state, _ := next.List(ctx)
	if !state.Running {
		t.Fatal(state)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDecoderHostCrashLoopBackoffPruningAndGiveUpLog(t *testing.T) {
	oldBase := restartBaseDelay
	restartBaseDelay = 10 * time.Millisecond
	t.Cleanup(func() { restartBaseDelay = oldBase })

	h := NewDecoderHost()
	now := time.Now()
	h.exits = []time.Time{now.Add(-11 * time.Minute), now.Add(-12 * time.Minute)}
	for i, want := range []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond} {
		delay, giveUp := h.recordExitLocked(now)
		if giveUp || delay != want {
			t.Fatalf("step %d: delay=%v giveUp=%v, want %v false", i, delay, giveUp, want)
		}
	}
	if _, giveUp := h.recordExitLocked(now); !giveUp {
		t.Fatal("5th exit in 10 minutes did not give up")
	}

	var logs syncBuffer
	oldOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(oldOut) })

	host := helperHost(t)
	// Point restarts at a failing command so monitor loops through failed starts quickly.
	t.Setenv("TRAFFICDECK_SERVICE_DECODERS", "/bin/false")
	host.mu.Lock()
	_ = host.cmd.Process.Kill()
	host.mu.Unlock()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		state, _ := host.List(context.Background())
		if !state.Running && strings.Contains(state.Status, "five exits in ten minutes") {
			if !strings.Contains(logs.String(), "five exits in ten minutes") {
				t.Fatalf("give-up was not logged: %q", logs.String())
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	state, _ := host.List(context.Background())
	t.Fatalf("host did not give up after 5 exits: status=%q logs=%q", state.Status, logs.String())
}

func TestDecoderHostReloadRejectsActivateAndBusyExclusion(t *testing.T) {
	host := helperHost(t)
	ctx := context.Background()

	if _, err := host.Reload(ctx, &trafficv1.ReloadDecodersRequest{Activate: true}); err == nil || !strings.Contains(err.Error(), "private admin service") {
		t.Fatalf("expected private admin rejection, got %v", err)
	}

	release, err := host.BeginMutation()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.Reload(ctx, &trafficv1.ReloadDecodersRequest{}); err == nil || !strings.Contains(err.Error(), "decoder busy") {
		release()
		t.Fatalf("expected busy rejection during mutation, got %v", err)
	}
	if _, err := host.BeginActivity(); err == nil || !strings.Contains(err.Error(), "decoder busy") {
		release()
		t.Fatalf("expected busy rejection for activity during mutation, got %v", err)
	}
	release()

	releaseAct, err := host.BeginActivity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.BeginMutation(); err == nil || !strings.Contains(err.Error(), "decoder busy") {
		releaseAct()
		t.Fatalf("expected busy rejection for mutation during activity, got %v", err)
	}
	releaseAct()
}

func TestDecoderHostActivateRollbackAndDoubleFailure(t *testing.T) {
	host := helperHost(t)
	ctx := context.Background()
	t.Setenv("TRAFFICDECK_SERVICE_DECODERS", "")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	goodLaunch := decoderworkspace.Launch{
		Version:  host.launch.Version,
		EnvID:    "11111111-1111-1111-1111-111111111111",
		Status:   decoderworkspace.StatusReady,
		Argv:     []string{exe, "-test.run=^TestDecoderHostHelperProcess$"},
		Expected: []string{"helper/TCP"},
	}
	host.mu.Lock()
	host.launch = goodLaunch
	host.mu.Unlock()

	// Candidate fails readiness (mismatched expected registrations); previous host restores.
	badExpected := goodLaunch
	badExpected.EnvID = "22222222-2222-2222-2222-222222222222"
	badExpected.Expected = []string{"missing/TCP"}
	published := false
	err = host.Activate(ctx, badExpected, func() error {
		published = true
		return nil
	})
	if err == nil || published {
		t.Fatalf("expected readiness failure without publish: err=%v published=%v", err, published)
	}
	state, _ := host.List(ctx)
	if !state.Running || host.ActiveEnvID() != goodLaunch.EnvID {
		t.Fatalf("previous host was not restored: running=%v env=%q status=%q", state.Running, host.ActiveEnvID(), state.Status)
	}

	// Candidate fails publication; previous host restores.
	err = host.Activate(ctx, goodLaunch, func() error {
		return io.ErrUnexpectedEOF
	})
	if err == nil || !strings.Contains(err.Error(), "publish decoder environment") {
		t.Fatalf("expected publish error, got %v", err)
	}
	state, _ = host.List(ctx)
	if !state.Running {
		t.Fatalf("previous host was not restored after publish failure: %+v", state)
	}

	// Candidate times out on a short mutation ctx; rollback uses an independent budget and restores previous host.
	slowScript := filepath.Join(t.TempDir(), "slow-host.sh")
	if err := os.WriteFile(slowScript, []byte("#!/bin/sh\nsleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	slowCandidate := goodLaunch
	slowCandidate.EnvID = "33333333-3333-3333-3333-333333333333"
	slowCandidate.Argv = []string{slowScript}
	shortCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	err = host.Activate(shortCtx, slowCandidate, func() error { return nil })
	if err == nil {
		t.Fatal("expected timeout error from slow candidate")
	}
	state, _ = host.List(ctx)
	if !state.Running || host.ActiveEnvID() != goodLaunch.EnvID {
		t.Fatalf("previous host was not restored after candidate deadline expiry: running=%v env=%q status=%q", state.Running, host.ActiveEnvID(), state.Status)
	}

	// Both candidate and rollback fail: report both errors and keep host cleanly stopped.
	host.mu.Lock()
	host.launch.Argv = []string{"/nonexistent-previous-python"}
	host.mu.Unlock()
	badCandidate := goodLaunch
	badCandidate.Argv = []string{"/nonexistent-candidate-python"}
	err = host.Activate(ctx, badCandidate, func() error { return nil })
	if err == nil || !strings.Contains(err.Error(), "nonexistent-candidate-python") || !strings.Contains(err.Error(), "restore previous decoder host") {
		t.Fatalf("expected both candidate and rollback errors, got %v", err)
	}
	state, _ = host.List(ctx)
	if state.Running || !strings.Contains(state.Status, "restore previous decoder host") {
		t.Fatalf("unexpected state after failed rollback: %+v", state)
	}
}

func TestDecoderHostCleanReloadClearsStaleWarningAndPreservesLifecycleDiagnostic(t *testing.T) {
	staleFile := filepath.Join(t.TempDir(), "override.py")
	t.Setenv("TD_DECODER_STALE_FILE", staleFile)
	host := helperHost(t)
	ctx := context.Background()

	if err := os.WriteFile(staleFile, []byte("# override\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := host.Reload(ctx, &trafficv1.ReloadDecodersRequest{})
	if err != nil {
		t.Fatalf("stale Reload: %v", err)
	}
	if !strings.Contains(state.Status, "restart required for changed decoders: helper/TCP, helper/WS") {
		t.Fatalf("status after override reload = %q, want stale warning", state.Status)
	}

	if err := os.Remove(staleFile); err != nil {
		t.Fatal(err)
	}
	state, err = host.Reload(ctx, &trafficv1.ReloadDecodersRequest{})
	if err != nil {
		t.Fatalf("clean Reload: %v", err)
	}
	if strings.Contains(state.Status, "restart required") {
		t.Fatalf("status after clean reload kept stale warning: %q", state.Status)
	}
	if state.Status != string(decoderworkspace.StatusOverride) {
		t.Fatalf("status after clean reload = %q, want %q", state.Status, decoderworkspace.StatusOverride)
	}

	const lifecycleDiag = "previous crash recovered with degraded transport"
	host.setStatus(lifecycleDiag)
	if err := os.WriteFile(staleFile, []byte("# override\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err = host.Reload(ctx, &trafficv1.ReloadDecodersRequest{})
	if err != nil {
		t.Fatalf("second stale Reload: %v", err)
	}
	if !strings.Contains(state.Status, lifecycleDiag) || !strings.Contains(state.Status, "restart required for changed decoders") {
		t.Fatalf("status with lifecycle diag + stale = %q, want both notices", state.Status)
	}

	if err := os.Remove(staleFile); err != nil {
		t.Fatal(err)
	}
	state, err = host.Reload(ctx, &trafficv1.ReloadDecodersRequest{})
	if err != nil {
		t.Fatalf("second clean Reload: %v", err)
	}
	if strings.Contains(state.Status, "restart required") {
		t.Fatalf("status after second clean reload kept stale warning: %q", state.Status)
	}
	if state.Status != lifecycleDiag {
		t.Fatalf("status after second clean reload = %q, want preserved %q", state.Status, lifecycleDiag)
	}
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDecoderHostPreservesAndRecoversDegradedStatus(t *testing.T) {
	dir := t.TempDir()
	brokenFile := filepath.Join(dir, "broken.py")
	staleFile := filepath.Join(dir, "stale.py")
	if err := os.WriteFile(brokenFile, []byte("raise RuntimeError('boom')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TD_DECODER_BROKEN_FILE", brokenFile)
	t.Setenv("TD_DECODER_STALE_FILE", staleFile)

	var logs syncLogBuffer
	prevLog := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prevLog) })

	host := helperHost(t)
	ctx := context.Background()

	if got := logs.String(); !strings.Contains(got, "decoder host started (") || !strings.Contains(got, "status degraded)") {
		t.Fatalf("startup log = %q, want decoder host started with status degraded", got)
	}

	state, err := host.List(ctx)
	if err != nil {
		t.Fatalf("List at startup: %v", err)
	}
	if !state.Running || len(state.Decoders) != 1 || len(state.Diagnostics) != 1 {
		t.Fatalf("startup state = %+v, want running with 1 healthy decoder and 1 diagnostic", state)
	}
	if state.Status != "degraded" {
		t.Fatalf("startup status = %q, want degraded", state.Status)
	}

	if err := os.WriteFile(staleFile, []byte("# stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err = host.Reload(ctx, &trafficv1.ReloadDecodersRequest{})
	if err != nil {
		t.Fatalf("degraded Reload: %v", err)
	}
	if !strings.Contains(state.Status, "degraded") || !strings.Contains(state.Status, "restart required for changed decoders") {
		t.Fatalf("degraded reload status = %q, want both degraded and stale notice", state.Status)
	}

	if err := os.Remove(brokenFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staleFile); err != nil {
		t.Fatal(err)
	}
	state, err = host.Reload(ctx, &trafficv1.ReloadDecodersRequest{})
	if err != nil {
		t.Fatalf("recovery Reload: %v", err)
	}
	if len(state.Diagnostics) != 0 || len(state.Decoders) != 1 {
		t.Fatalf("recovered state = %+v, want 1 decoder and 0 diagnostics", state)
	}
	if state.Status != string(decoderworkspace.StatusOverride) {
		t.Fatalf("recovered status = %q, want %q", state.Status, decoderworkspace.StatusOverride)
	}
}
