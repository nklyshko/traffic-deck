package server

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
)

func f(proto, method, authority, path string) *trafficv1.Flow {
	return &trafficv1.Flow{Protocol: proto, Method: method, Authority: authority, Path: path}
}

func TestStalledVerifierCannotHoldCommittedSession(t *testing.T) {
	const sid = "verify-timeout"
	env := newPushErrorTestEnv(t)
	ls := newFlushSession(t, env.st, sid)
	env.hub.attach(sid, ls)
	close(ls.flushDone)
	_, sub, cancel := ls.subscribe()
	defer cancel()
	if _, err := env.ing.obj.Put(pcapKey(sid), strings.NewReader("capture")); err != nil {
		t.Fatal(err)
	}
	// exec keeps the sleeper in the process that CommandContext must reap.
	t.Setenv("VERIFY_STARTED", filepath.Join(t.TempDir(), "started"))
	env.ing.tshark = filepath.Join(t.TempDir(), "tshark")
	if err := os.WriteFile(env.ing.tshark, []byte("#!/bin/sh\n: > \"$VERIFY_STARTED\"\nexec sleep 5\n"), 0700); err != nil {
		t.Fatal(err)
	}
	env.ing.verifyTimeout = 250 * time.Millisecond
	start := time.Now()
	summary, err := env.ing.finalizeSession(t.Context(), sid)
	if err != nil || summary.GetSession().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("finalization: %v, %v", summary, err)
	}
	if _, err := os.Stat(os.Getenv("VERIFY_STARTED")); err != nil {
		t.Fatalf("verifier did not run: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 3*time.Second {
		t.Fatalf("finalization waited %v for stalled verifier", elapsed)
	}
	if ev := <-sub.ch; ev.GetSessionEvent().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("terminal event = %v", ev)
	}
	if _, ok := <-sub.ch; ok || env.hub.runtime(sid) != nil {
		t.Fatal("subscriber or session still registered")
	}
	if _, err := env.ing.finalizeSession(t.Context(), sid); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second close = %v", err)
	}
}

func TestVerifyLiveVsTshark(t *testing.T) {
	tshark := []*trafficv1.Flow{
		f("HTTP/2", "GET", "example.com", "/a"),
		f("HTTP/2", "GET", "httpbin.org", "/get"),
		f("HTTP/2", "GET", "httpbin.org", "/get"), // two identical requests
		f("HTTP/2", "POST", "httpbin.org", "/post"),
	}

	// Live matches tshark exactly → no diffs.
	if diffs := verifyLiveVsTshark("s", tshark, tshark); len(diffs) != 0 {
		t.Fatalf("expected no diffs, got %v", diffs)
	}

	// Live missed one httpbin GET and produced an extra example.com flow.
	live := []*trafficv1.Flow{
		f("HTTP/2", "GET", "example.com", "/a"),
		f("HTTP/2", "GET", "example.com", "/a"), // extra (live-only count)
		f("HTTP/2", "GET", "httpbin.org", "/get"),
		f("HTTP/2", "POST", "httpbin.org", "/post"),
	}
	diffs := verifyLiveVsTshark("s", live, tshark)
	joined := strings.Join(diffs, "\n")
	if !strings.Contains(joined, "httpbin.org/get: live=1 tshark=2") {
		t.Errorf("expected missing httpbin GET diff, got:\n%s", joined)
	}
	if !strings.Contains(joined, "example.com/a: live=2 tshark=1") {
		t.Errorf("expected extra example.com diff, got:\n%s", joined)
	}
}

// TestVerifyRecordedLiveLogsDecodeFailure checks the tshark verification pass:
// a failing batch decode is logged and swallowed — it must never fail the close, since
// the live flows are already persisted by then.
func TestVerifyRecordedLiveLogsDecodeFailure(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	obj, err := objstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sid := "verify-rec"
	if _, err := obj.Put(pcapKey(sid), strings.NewReader("not a pcap")); err != nil {
		t.Fatal(err)
	}

	ing := &Ingest{obj: obj, tshark: "/nonexistent/tshark"}
	ls := &liveSession{flows: map[string]*trafficv1.Flow{}}
	ing.verifyRecordedLive(context.Background(), sid, ls, "")

	if !strings.Contains(buf.String(), "tshark decode failed") {
		t.Errorf("expected decode failure to be logged, got:\n%s", buf.String())
	}
}
