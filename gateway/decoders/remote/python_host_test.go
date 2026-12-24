package remote

import (
	"context"
	"encoding/json"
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

func TestCrossLanguageWireLimitsMatch(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	python := filepath.Clean(filepath.Join(filepath.Dir(source), "../../../decoders/host/.venv/bin/python"))
	if _, err := os.Stat(python); os.IsNotExist(err) {
		t.Skip("prepare the Python decoder host with uv sync in decoders/host")
	}
	script := `import json, trafficdeck_decoder_sdk as sdk, trafficdeck_decoders.service as svc
print(json.dumps({
    "max_peek": sdk.MAX_PEEK_BYTES,
    "max_chunk": sdk.MAX_CHUNK_BYTES,
    "max_response": sdk.MAX_RESPONSE_BYTES,
    "max_message": svc.MAX_MESSAGE_BYTES,
    "max_sessions": svc.MAX_SESSIONS,
}))`
	out, err := exec.Command(python, "-I", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("read Python limits: %v\n%s", err, out)
	}
	var got struct {
		MaxPeek     int `json:"max_peek"`
		MaxChunk    int `json:"max_chunk"`
		MaxResponse int `json:"max_response"`
		MaxMessage  int `json:"max_message"`
		MaxSessions int `json:"max_sessions"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("parse Python limits %q: %v", out, err)
	}
	if got.MaxPeek != decoders.MaxPeek || got.MaxChunk != MaxChunkBytes ||
		got.MaxResponse != MaxMessageBytes || got.MaxMessage != MaxMessageBytes ||
		got.MaxSessions != MaxSessions {
		t.Fatalf("Python/Go wire limit drift: python=%+v go=(peek=%d chunk=%d msg=%d sessions=%d)",
			got, decoders.MaxPeek, MaxChunkBytes, MaxMessageBytes, MaxSessions)
	}
}

func TestPythonHostFailuresStayConnectionScoped(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	python := filepath.Clean(filepath.Join(filepath.Dir(source), "../../../decoders/host/.venv/bin/python"))
	if _, err := os.Stat(python); os.IsNotExist(err) {
		t.Skip("prepare the Python decoder host with uv sync in decoders/host")
	}
	home := t.TempDir()
	// Build a lightweight test venv layering a packaged entry-point decoder on top
	// of decoders/host/.venv so python -I discovers it via importlib.metadata.
	testVenv := filepath.Join(t.TempDir(), "venv")
	if out, err := exec.Command(python, "-I", "-m", "venv", "--without-pip", testVenv).CombinedOutput(); err != nil {
		t.Fatalf("create test venv: %v\n%s", err, out)
	}
	baseSiteOut, err := exec.Command(python, "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))").Output()
	if err != nil {
		t.Fatal(err)
	}
	testPython := filepath.Join(testVenv, "bin", "python")
	testSiteOut, err := exec.Command(testPython, "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))").Output()
	if err != nil {
		t.Fatal(err)
	}
	testSite := strings.TrimSpace(string(testSiteOut))
	baseSite := strings.TrimSpace(string(baseSiteOut))
	if err := os.WriteFile(filepath.Join(testSite, "_host_base.pth"), []byte("import site; site.addsitedir("+`"`+baseSite+`"`+")\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const decoderSource = `from trafficdeck_decoder_sdk import Decoder, MatchRules, Message, Transport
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
`
	if err := os.WriteFile(filepath.Join(testSite, "host_regression_decoder.py"), []byte(decoderSource), 0600); err != nil {
		t.Fatal(err)
	}
	distInfo := filepath.Join(testSite, "host_regression_decoder-0.1.0.dist-info")
	if err := os.MkdirAll(distInfo, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distInfo, "METADATA"), []byte("Metadata-Version: 2.1\nName: host-regression-decoder\nVersion: 0.1.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ep := "[trafficdeck.decoders]\ntcp = host_regression_decoder:Example\nws = host_regression_decoder:ExampleWebSocket\n"
	if err := os.WriteFile(filepath.Join(distInfo, "entry_points.txt"), []byte(ep), 0600); err != nil {
		t.Fatal(err)
	}
	// Keep the Unix socket below sockaddr_un's limit even with a long test name.
	run, err := os.MkdirTemp("", "td-rpc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	addr := "unix:" + filepath.Join(run, "host.sock")
	cmd := exec.Command(testPython, "-I", "-m", "trafficdeck_decoders.host", "--addr", addr)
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
	meta := decoders.ConnMeta{Transport: decoders.TCP, Names: []decoders.Name{{Value: "example.test", Source: decoders.NameSourceSNI}}}
	matched := decoders.MatchFirst(meta)
	if matched == nil {
		t.Fatal("no decoder matched")
	}
	open := func(path string) decoders.Session {
		m := meta
		m.Path = path
		return matched.NewSession(m)
	}
	wsMeta := meta
	wsMeta.Transport = decoders.WS
	wsMatch := decoders.MatchFirst(wsMeta)
	if wsMatch == nil || wsMatch.Name() != matched.Name() {
		t.Fatalf("same-name WS registration missing: %v", wsMatch)
	}
	ws := wsMatch.NewSession(wsMeta)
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
