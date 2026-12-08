package remote

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestPythonHostFailuresStayConnectionScoped(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	python := filepath.Clean(filepath.Join(filepath.Dir(source), "../../../decoders/host/.venv/bin/python"))
	if _, err := os.Stat(python); os.IsNotExist(err) {
		t.Skip("prepare the Python decoder host with uv sync in decoders/host")
	}
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "decoders"), 0700); err != nil {
		t.Fatal(err)
	}
	const plugin = `from trafficdeck_decoder_sdk import Decoder, MatchRules, Message, Transport
class Example(Decoder):
    name = "host-regression"
    transport = Transport.TCP
    match_rules = (MatchRules(host=["example.test"]),)
    def new_session(self, conn):
        return Session(conn.path)
class ExampleWebSocket(Example):
    transport = Transport.WS
class Session:
    def __init__(self, path): self.path = path
    def feed(self, chunk):
        if self.path == "large":
            return [Message(True, b"x" * (17 << 20))]
        if self.path == "near-limit":
            return [Message(True, b"x" * ((16 << 20) - 1024))]
        return [Message(chunk.from_client, chunk.data)]
    def close(self):
        if self.path == "close-error":
            raise ValueError("close failed")
DECODERS = [Example, ExampleWebSocket]
`
	if err := os.WriteFile(filepath.Join(home, "decoders", "example.py"), []byte(plugin), 0600); err != nil {
		t.Fatal(err)
	}
	// Keep the Unix socket below sockaddr_un's limit even with a long test name.
	run, err := os.MkdirTemp("", "td-rpc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	addr := "unix:" + filepath.Join(run, "host.sock")
	cmd := exec.Command(python, "-I", "-m", "trafficdeck_decoders.host", "--addr", addr)
	cmd.Env = append(os.Environ(), "TRAFFIC_DECK_HOME="+home)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultCallOptions(grpc.WaitForReady(true)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := New(ctx, conn, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if err := client.Register(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { decoders.ReplaceRemote(nil) })
	meta := decoders.ConnMeta{Transport: decoders.TCP, Names: []decoders.Name{{Name: "example.test", Source: "sni"}}}
	matched := decoders.Match(meta)
	if len(matched) != 1 {
		t.Fatalf("matched decoders: %v", matched)
	}
	open := func(path string) decoders.Session {
		m := meta
		m.Path = path
		return matched[0].NewSession(m)
	}
	wsMeta := meta
	wsMeta.Transport = decoders.WS
	wsMatches := decoders.Match(wsMeta)
	if len(wsMatches) != 1 || wsMatches[0].Name() != matched[0].Name() {
		t.Fatalf("same-name WS registration missing: %v", wsMatches)
	}
	ws := wsMatches[0].NewSession(wsMeta)
	defer ws.Close()
	large, healthy := open("large"), open("healthy")
	defer healthy.Close()
	messages, err := large.Feed(decoders.Turn{FromClient: true, Data: []byte("expand")}, "")
	if err == nil || !strings.Contains(err.Error(), "response exceeds 16 MiB") || len(messages) != 0 {
		t.Fatalf("oversized output: messages=%d error=%v", len(messages), err)
	}
	checkHealthy := func() {
		t.Helper()
		messages, err := healthy.Feed(decoders.Turn{FromClient: true, Data: []byte("ok")}, "")
		if err != nil || len(messages) != 1 || string(messages[0].Payload) != "ok" {
			t.Fatalf("peer connection: messages=%+v error=%v", messages, err)
		}
	}
	checkHealthy()
	wsMessages, err := ws.Feed(decoders.Turn{FromClient: true, Data: []byte("ws peer")}, "binary")
	if err != nil || len(wsMessages) != 1 || string(wsMessages[0].Payload) != "ws peer" {
		t.Fatalf("same-name WS peer failed after TCP output error: messages=%+v error=%v", wsMessages, err)
	}
	near := open("near-limit")
	messages, err = near.Feed(decoders.Turn{FromClient: true, Data: []byte("expand")}, "")
	if err != nil || len(messages) != 1 || len(messages[0].Payload) != (16<<20)-1024 {
		t.Fatalf("valid near-limit output: messages=%d error=%v", len(messages), err)
	}
	if err := near.Close(); err != nil {
		t.Fatal(err)
	}
	if err := open("close-error").Close(); err == nil || !strings.Contains(err.Error(), "close failed") {
		t.Fatalf("cleanup error was not propagated: %v", err)
	}
	checkHealthy()
}
