package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/admin"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type fakeDecoderControlServer struct {
	trafficv1.UnimplementedControlServiceServer
	list *trafficv1.DecoderList
}

func (f *fakeDecoderControlServer) ListDecoders(context.Context, *trafficv1.Empty) (*trafficv1.DecoderList, error) {
	return f.list, nil
}

func (f *fakeDecoderControlServer) ReloadDecoders(context.Context, *trafficv1.ReloadDecodersRequest) (*trafficv1.DecoderList, error) {
	return f.list, nil
}

func TestDecoderControlReceivesMaxSizedRegistry(t *testing.T) {
	// ~1.9 MiB registry (just under the 2 MiB host listing cap) must succeed with default CLI limits.
	prefix := bytes.Repeat([]byte("a"), 64<<10)
	var descriptors []*trafficv1.DecoderDescriptor
	for i := 0; i < 10; i++ {
		descriptors = append(descriptors, &trafficv1.DecoderDescriptor{
			Name:      fmt.Sprintf("big_%02d", i),
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP,
			Match: []*trafficv1.DecoderMatchRules{{
				Prefix: []*trafficv1.DecoderPrefix{
					{Magic: prefix},
					{Magic: prefix},
					{Magic: prefix},
				},
			}},
		})
	}
	want := &trafficv1.DecoderList{
		ApiVersion: 1,
		Running:    true,
		Status:     "running",
		Version:    "0.4.0",
		Decoders:   descriptors,
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	trafficv1.RegisterControlServiceServer(srv, &fakeDecoderControlServer{list: want})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	ctx := context.Background()
	listed, err := decoderControlAddr(ctx, lis.Addr().String(), func(ctx context.Context, c trafficv1.ControlServiceClient) (*trafficv1.DecoderList, error) {
		return c.ListDecoders(ctx, &trafficv1.Empty{})
	})
	if err != nil {
		t.Fatalf("ListDecoders failed: %v", err)
	}
	if len(listed.GetDecoders()) != len(descriptors) {
		t.Fatalf("ListDecoders decoders=%d want %d", len(listed.GetDecoders()), len(descriptors))
	}

	reloaded, err := decoderControlAddr(ctx, lis.Addr().String(), func(ctx context.Context, c trafficv1.ControlServiceClient) (*trafficv1.DecoderList, error) {
		return c.ReloadDecoders(ctx, &trafficv1.ReloadDecodersRequest{})
	})
	if err != nil {
		t.Fatalf("ReloadDecoders failed: %v", err)
	}
	if len(reloaded.GetDecoders()) != len(descriptors) {
		t.Fatalf("ReloadDecoders decoders=%d want %d", len(reloaded.GetDecoders()), len(descriptors))
	}
}

type fakeInterruptDecoderHost struct {
	trafficv1.UnimplementedDecoderServiceServer
	pgidFile string
	pgid     int
	childPID int
}

func (h fakeInterruptDecoderHost) ListDecoders(context.Context, *trafficv1.DecoderEmpty) (*trafficv1.DecoderList, error) {
	if h.pgidFile != "" {
		tmp := h.pgidFile + ".tmp"
		_ = os.WriteFile(tmp, []byte(fmt.Sprintf("%d %d", h.pgid, h.childPID)), 0o600)
		_ = os.Rename(tmp, h.pgidFile)
	}
	return &trafficv1.DecoderList{ApiVersion: 1}, nil
}

type fakeWSDecoderHost struct {
	trafficv1.UnimplementedDecoderServiceServer
	mode string // "ok", "feed", "close"
}

func (h fakeWSDecoderHost) ListDecoders(context.Context, *trafficv1.DecoderEmpty) (*trafficv1.DecoderList, error) {
	return &trafficv1.DecoderList{
		ApiVersion: 1,
		Running:    true,
		Decoders: []*trafficv1.DecoderDescriptor{{
			Name:      "ws-test",
			Transport: trafficv1.DecoderTransport_DECODER_TRANSPORT_WS,
			WsFrames:  []string{"text"},
			Match: []*trafficv1.DecoderMatchRules{{
				Host: []string{"ws.test"},
			}},
		}},
	}, nil
}

func (h fakeWSDecoderHost) Decode(stream trafficv1.DecoderService_DecodeServer) error {
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var resp *trafficv1.DecodeResponse
		switch op := req.Op.(type) {
		case *trafficv1.DecodeRequest_Open:
			resp = &trafficv1.DecodeResponse{ConnId: op.Open.ConnId}
		case *trafficv1.DecodeRequest_Chunk:
			c := op.Chunk
			resp = &trafficv1.DecodeResponse{ConnId: c.ConnId, Seq: c.Seq}
			if h.mode == "feed" {
				resp.Error = "feed boom"
			} else {
				resp.Messages = []*trafficv1.DecoderMessage{{
					FromClient:   c.FromClient,
					Payload:      append([]byte("ok:"), c.Data...),
					TsUnixMicros: c.TsUnixMicros,
				}}
			}
		case *trafficv1.DecodeRequest_Close:
			resp = &trafficv1.DecodeResponse{ConnId: op.Close.ConnId, Seq: op.Close.Seq}
			if h.mode == "close" {
				resp.Error = "close boom"
			}
		default:
			continue
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

func TestCLIDecoderHelper(t *testing.T) {
	mode := os.Getenv("TD_CLI_HELPER_MODE")
	switch mode {
	case "ws-host":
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
		trafficv1.RegisterDecoderServiceServer(srv, fakeWSDecoderHost{
			mode: os.Getenv("TD_CLI_WS_HOST_MODE"),
		})
		_ = srv.Serve(lis)
		os.Exit(0)
	case "host":
		// Spawn a grandchild in the same detached process group so we verify the whole
		// process group is signalled, not just the direct host process.
		child := exec.Command("sleep", "60")
		if err := child.Start(); err != nil {
			os.Exit(4)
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
		trafficv1.RegisterDecoderServiceServer(srv, fakeInterruptDecoderHost{
			pgidFile: os.Getenv("TD_CLI_HOST_PGID_FILE"),
			pgid:     syscall.Getpgrp(),
			childPID: child.Process.Pid,
		})
		_ = srv.Serve(lis)
		os.Exit(0)
	case "import":
		importCapture([]string{"--pcap", os.Getenv("TD_CLI_PCAP")})
		os.Exit(0)
	case "decoders-test":
		runDecoders([]string{"test", "--pcap", os.Getenv("TD_CLI_PCAP")})
		os.Exit(0)

	}
}

// procExited reports whether pid is no longer running (ESRCH, or a zombie waiting on
// PID 1 inside a minimal container PID namespace).
func procExited(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return true
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return os.IsNotExist(err)
	}
	if i := bytes.LastIndexByte(stat, ')'); i >= 0 && i+2 < len(stat) {
		return stat[i+2] == 'Z'
	}
	return false
}

func TestInterruptingCLIDecodingReapsDetachedHost(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Valid 24-byte little-endian classic pcap header (Ethernet link type 1).
	var pcapHdr [24]byte
	binary.LittleEndian.PutUint32(pcapHdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(pcapHdr[4:6], 2)
	binary.LittleEndian.PutUint16(pcapHdr[6:8], 4)
	binary.LittleEndian.PutUint32(pcapHdr[16:20], 65535)
	binary.LittleEndian.PutUint32(pcapHdr[20:24], 1)

	for _, mode := range []string{"import", "decoders-test"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			fifoPath := filepath.Join(dir, "capture.pcap")
			if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
			pgidFile := filepath.Join(dir, "host.pgid")
			hostScript := filepath.Join(dir, "fake-host.sh")
			scriptBody := fmt.Sprintf("#!/bin/sh\nTD_CLI_HELPER_MODE=host exec '%s' -test.run=^TestCLIDecoderHelper$\n",
				strings.ReplaceAll(exe, "'", "'\\''"))
			if err := os.WriteFile(hostScript, []byte(scriptBody), 0o700); err != nil {
				t.Fatal(err)
			}

			// Open FIFO writer in background so the CLI blocks inside copy/decode after
			// starting the detached decoder host.
			stopWriter := make(chan struct{})
			writerExited := make(chan struct{})
			go func() {
				defer close(writerExited)
				w, err := os.OpenFile(fifoPath, os.O_WRONLY, 0)
				if err != nil {
					return
				}
				_, _ = w.Write(pcapHdr[:])
				<-stopWriter
				_ = w.Close()
			}()
			t.Cleanup(func() {
				close(stopWriter)
				// Unblock O_WRONLY open if the CLI never opened the FIFO.
				if r, err := os.OpenFile(fifoPath, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
					_ = r.Close()
				}
				<-writerExited
			})

			cmd := exec.Command(exe, "-test.run=^TestCLIDecoderHelper$")
			cmd.Env = append(os.Environ(),
				"TD_CLI_HELPER_MODE="+mode,
				"TD_CLI_PCAP="+fifoPath,
				"TD_CLI_HOST_PGID_FILE="+pgidFile,
				"TRAFFIC_DECK_HOME="+filepath.Join(dir, "home"),
				"DATA_ROOT="+filepath.Join(dir, "data"),
				"GATEWAY_DECODERS=",
				"TRAFFICDECK_SERVICE_DECODERS="+hostScript,
			)
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Start(); err != nil {
				t.Fatalf("start CLI: %v", err)
			}
			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()

			var pgid, childPID int
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				if b, err := os.ReadFile(pgidFile); err == nil {
					fields := strings.Fields(string(b))
					if len(fields) == 2 {
						p, err1 := strconv.Atoi(fields[0])
						c, err2 := strconv.Atoi(fields[1])
						if err1 == nil && err2 == nil && p > 0 && c > 0 {
							pgid, childPID = p, c
							break
						}
					}
				}
				select {
				case err := <-waitCh:
					t.Fatalf("CLI exited before host handshake: %v\noutput:\n%s", err, out.String())
				case <-time.After(25 * time.Millisecond):
				}
			}
			if pgid == 0 {
				_ = cmd.Process.Kill()
				t.Fatalf("timed out waiting for detached host handshake\noutput:\n%s", out.String())
			}
			t.Cleanup(func() {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			})
			time.Sleep(100 * time.Millisecond)

			if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
				t.Fatalf("send SIGINT: %v", err)
			}
			select {
			case <-waitCh:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("CLI did not exit after SIGINT\noutput:\n%s", out.String())
			}

			reapDeadline := time.Now().Add(3 * time.Second)
			for {
				if errors.Is(syscall.Kill(pgid, 0), syscall.ESRCH) && procExited(childPID) {
					break
				}
				if time.Now().After(reapDeadline) {
					t.Fatalf("detached host group %d (child %d) still running after CLI SIGINT\noutput:\n%s", pgid, childPID, out.String())
				}
				time.Sleep(25 * time.Millisecond)
			}
		})
	}
}

func TestDecoderManagementArguments(t *testing.T) {
	abs, err := filepath.Abs("checkout")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args    string
		action  string
		install *trafficv1.InstallDecoderRequest
		preview *trafficv1.PreviewUpdateRequest
		remove  *trafficv1.RemoveDecoderRequest
	}{
		{args: "install --editable checkout", action: "install", install: &trafficv1.InstallDecoderRequest{Editable: true, Source: abs}},
		{args: "install https://example.org/demo --branch main --subdirectory pkg", action: "install", install: &trafficv1.InstallDecoderRequest{Source: "https://example.org/demo", Branch: "main", Subdirectory: "pkg"}},
		{args: "install --tag tip ssh://git@example.org/demo", action: "install", install: &trafficv1.InstallDecoderRequest{Source: "ssh://git@example.org/demo", Tag: "tip"}},
		{args: "install git@example.org:team/demo.git --branch main", action: "install", install: &trafficv1.InstallDecoderRequest{Source: "git@example.org:team/demo.git", Branch: "main"}},
		{args: "install https://example.org/demo --rev aabbcc", action: "install", install: &trafficv1.InstallDecoderRequest{Source: "https://example.org/demo", Rev: "aabbcc"}},
		{args: "update demo", action: "update", preview: &trafficv1.PreviewUpdateRequest{Name: "demo"}},
		{args: "update --all", action: "update", preview: &trafficv1.PreviewUpdateRequest{All: true}},
		{args: "remove demo", action: "remove", remove: &trafficv1.RemoveDecoderRequest{Name: "demo"}},
		{args: "prepare", action: "prepare"},
		{args: "list", action: "list"},
	} {
		got, err := parseManagement(strings.Fields(tc.args))
		if err != nil || got.yes || got.action != tc.action ||
			!proto.Equal(got.install, tc.install) ||
			!proto.Equal(got.preview, tc.preview) ||
			!proto.Equal(got.remove, tc.remove) {
			t.Errorf("%s: got %+v, err=%v", tc.args, got, err)
		}
	}
	for _, args := range []string{"install", "install URL --tag a --branch b", "install URL --rev=", "install --editable checkout --subdirectory pkg", "install --editable checkout --rev a", "install URL --no-activate", "remove", "remove a b", "update", "update a --all", "update a b", "prepare a", "list a", "add URL", "sync"} {
		if _, err := parseManagement(strings.Fields(args)); err == nil {
			t.Errorf("accepted %s", args)
		}
	}
}

type mockAdminHandler struct {
	calls chan string
}

func (m mockAdminHandler) Inspect(context.Context, *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error) {
	m.calls <- "inspect"
	return &trafficv1.DecoderEnvironmentState{Status: "builtin"}, nil
}
func (m mockAdminHandler) Install(context.Context, *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	m.calls <- "install"
	return &trafficv1.DecoderMutationResult{Changed: true, Summary: "committed"}, nil
}
func (m mockAdminHandler) Remove(_ context.Context, r *trafficv1.RemoveDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	m.calls <- "remove:" + r.GetName()
	return &trafficv1.DecoderMutationResult{Changed: true, Summary: "committed"}, nil
}
func (m mockAdminHandler) PreviewUpdate(_ context.Context, r *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error) {
	if r.GetAll() {
		m.calls <- "preview:--all"
		return &trafficv1.UpdatePreview{Changed: true, PreviewId: "opaque", Summary: "diff"}, nil
	}
	m.calls <- "preview:" + r.GetName()
	if r.GetName() == "current" {
		return &trafficv1.UpdatePreview{Changed: false, Summary: "unchanged"}, nil
	}
	return &trafficv1.UpdatePreview{Changed: true, PreviewId: "opaque", Summary: "diff"}, nil
}
func (m mockAdminHandler) ApplyUpdate(_ context.Context, r *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error) {
	m.calls <- "apply:" + r.GetPreviewId()
	return &trafficv1.DecoderMutationResult{Changed: true, Summary: "committed"}, nil
}
func (m mockAdminHandler) Prepare(context.Context, *trafficv1.PrepareDecodersRequest) (*trafficv1.DecoderMutationResult, error) {
	m.calls <- "prepare"
	return &trafficv1.DecoderMutationResult{Changed: true, Summary: "committed"}, nil
}

func TestDecoderConfirmation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TRAFFIC_DECK_HOME", home)
	calls := make(chan string, 8)
	handler := mockAdminHandler{calls: calls}
	_, unlock, err := admin.Listen(home, func() admin.Handler { return handler })
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for _, tc := range []struct {
		args, input, output string
		declined            bool
		want                []string
	}{
		{"update demo", "n", "diff\nApply", true, []string{"preview:demo"}},
		{"update demo", "yes\n", "diff\nApply", false, []string{"preview:demo", "apply:opaque"}},
		{"update --all --yes", "", "diff\ncommitted", false, []string{"preview:--all", "apply:opaque"}},
		{"update current", "", "unchanged", false, []string{"preview:current"}},
		{"remove demo", "", "Remove distribution", true, nil},
		{"remove demo", "Y", "committed", false, []string{"remove:demo"}},
		{"remove --yes demo", "", "committed", false, []string{"remove:demo"}},
	} {
		var out bytes.Buffer
		err := manageDecoders(t.Context(), strings.Fields(tc.args), strings.NewReader(tc.input), &out)
		if (err != nil) != tc.declined || !strings.Contains(out.String(), tc.output) {
			t.Errorf("%s: %q, err=%v", tc.args, out.String(), err)
		}
		if len(calls) != len(tc.want) {
			t.Fatalf("%s: %d calls want %d", tc.args, len(calls), len(tc.want))
		}
		for _, want := range tc.want {
			if got := <-calls; got != want {
				t.Errorf("%s: got %q want %q", tc.args, got, want)
			}
		}
	}
}

func TestDecoderGatewayRequired(t *testing.T) {
	home := filepath.Join(t.TempDir(), "absent")
	t.Setenv("TRAFFIC_DECK_HOME", home)
	err := manageDecoders(t.Context(), []string{"install", "https://example.org:badport/demo?api_key=SECRET"}, strings.NewReader(""), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "start the Gateway") || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("offline command created home: %v", err)
	}
}

func writeTestWSPcap(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], 1) // LINKTYPE_ETHERNET
	buf.Write(ghdr[:])

	ts := uint32(1_700_000_000)
	addTCP := func(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) {
		tcpLen := 20 + len(payload)
		ipLen := 20 + tcpLen
		pkt := make([]byte, 14+ipLen)
		binary.BigEndian.PutUint16(pkt[12:14], 0x0800) // IPv4
		ip := pkt[14:]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
		ip[8] = 64
		ip[9] = 6 // TCP
		copy(ip[12:16], srcIP[:])
		copy(ip[16:20], dstIP[:])
		tcp := ip[20:]
		binary.BigEndian.PutUint16(tcp[0:2], srcPort)
		binary.BigEndian.PutUint16(tcp[2:4], dstPort)
		binary.BigEndian.PutUint32(tcp[4:8], seq)
		binary.BigEndian.PutUint32(tcp[8:12], ack)
		tcp[12] = 5 << 4 // 20-byte header
		tcp[13] = flags
		binary.BigEndian.PutUint16(tcp[14:16], 65535)
		copy(tcp[20:], payload)

		var phdr [16]byte
		binary.LittleEndian.PutUint32(phdr[0:4], ts)
		binary.LittleEndian.PutUint32(phdr[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(phdr[12:16], uint32(len(pkt)))
		ts++
		buf.Write(phdr[:])
		buf.Write(pkt)
	}

	const (
		syn = 0x02
		rst = 0x04
		psh = 0x08
		ack = 0x10
		fin = 0x01
	)
	cliIP, srvIP := [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}

	// Connection 1: HTTP/1.1 WebSocket upgrade + one client text frame.
	req := []byte("GET /ws HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	resp := []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	wsFrame := []byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'}
	cSeq, sSeq := uint32(100), uint32(200)
	addTCP(cliIP, srvIP, 40001, 80, cSeq, 0, syn, nil)
	cSeq++
	addTCP(srvIP, cliIP, 80, 40001, sSeq, cSeq, syn|ack, nil)
	sSeq++
	addTCP(cliIP, srvIP, 40001, 80, cSeq, sSeq, ack, nil)
	addTCP(cliIP, srvIP, 40001, 80, cSeq, sSeq, psh|ack, req)
	cSeq += uint32(len(req))
	addTCP(srvIP, cliIP, 80, 40001, sSeq, cSeq, psh|ack, resp)
	sSeq += uint32(len(resp))
	addTCP(cliIP, srvIP, 40001, 80, cSeq, sSeq, psh|ack, wsFrame)
	cSeq += uint32(len(wsFrame))
	addTCP(cliIP, srvIP, 40001, 80, cSeq, sSeq, fin|ack, nil)
	addTCP(srvIP, cliIP, 80, 40001, sSeq, cSeq+1, fin|ack, nil)

	// Connection 2: unrelated HTTP request aborted by TCP RST (sets Flow.Error, not a decoder failure).
	httpReq := []byte("GET /fail HTTP/1.1\r\nHost: unrelated.test\r\n\r\n")
	cSeq2, sSeq2 := uint32(300), uint32(400)
	addTCP(cliIP, srvIP, 40002, 80, cSeq2, 0, syn, nil)
	cSeq2++
	addTCP(srvIP, cliIP, 80, 40002, sSeq2, cSeq2, syn|ack, nil)
	sSeq2++
	addTCP(cliIP, srvIP, 40002, 80, cSeq2, sSeq2, ack, nil)
	addTCP(cliIP, srvIP, 40002, 80, cSeq2, sSeq2, psh|ack, httpReq)
	cSeq2 += uint32(len(httpReq))
	addTCP(srvIP, cliIP, 80, 40002, sSeq2, cSeq2, rst|ack, nil)

	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCLIDecodersTestExitsNonZeroOnWebSocketFailures(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "ws.pcap")
	writeTestWSPcap(t, pcapPath)

	hostScript := filepath.Join(dir, "fake-ws-host.sh")
	scriptBody := fmt.Sprintf("#!/bin/sh\nTD_CLI_HELPER_MODE=ws-host exec '%s' -test.run=^TestCLIDecoderHelper$\n",
		strings.ReplaceAll(exe, "'", "'\\''"))
	if err := os.WriteFile(hostScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		mode     string
		wantFail bool
		wantText string
	}{
		{mode: "ok", wantFail: false, wantText: `"ok:hello"`},
		{mode: "feed", wantFail: true, wantText: "ws-test: feed boom"},
		{mode: "close", wantFail: true, wantText: "ws-test: close boom"},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			cmd := exec.Command(exe, "-test.run=^TestCLIDecoderHelper$")
			cmd.Env = append(os.Environ(),
				"TD_CLI_HELPER_MODE=decoders-test",
				"TD_CLI_WS_HOST_MODE="+tc.mode,
				"TD_CLI_PCAP="+pcapPath,
				"TRAFFIC_DECK_HOME="+filepath.Join(dir, "home-"+tc.mode),
				"DATA_ROOT="+filepath.Join(dir, "data-"+tc.mode),
				"GATEWAY_DECODERS=",
				"TRAFFICDECK_SERVICE_DECODERS="+hostScript,
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			if tc.wantFail {
				if err == nil {
					t.Fatalf("decoders test (%s) unexpectedly exited 0\nstdout:\n%s\nstderr:\n%s", tc.mode, stdout.String(), stderr.String())
				}
				if !strings.Contains(stderr.String(), tc.wantText) {
					t.Fatalf("stderr missing %q:\n%s", tc.wantText, stderr.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("decoders test (%s) failed: %v\nstdout:\n%s\nstderr:\n%s", tc.mode, err, stdout.String(), stderr.String())
			}
			// JSON encodes []byte payloads as base64, so decode Payload or just verify non-empty output.
			if stdout.Len() == 0 {
				t.Fatalf("expected decoded message JSON on stdout, got empty (stderr=%s)", stderr.String())
			}
			if strings.Contains(stderr.String(), "decoder host stream failed") {
				t.Fatalf("successful replay reported a decoder host failure during shutdown:\n%s", stderr.String())
			}
		})
	}
}
