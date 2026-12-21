package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
)

func captureBegin(mode trafficv1.CaptureMode) *trafficv1.CaptureRequest {
	return &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Begin{Begin: &trafficv1.CaptureBegin{Shape: trafficv1.SourceShape_SOURCE_SHAPE_PCAP, Mode: mode}}}
}

func captureEnd() *trafficv1.CaptureRequest {
	return &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_End{End: &trafficv1.CaptureEnd{}}}
}

func packetChunk(payload []byte) *trafficv1.CaptureRequest {
	return &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Data{Data: &trafficv1.CaptureData{
		Kind: trafficv1.FileKind_FILE_KIND_PCAP, Payload: payload,
	}}}
}

func TestLiveEndMetadataFailurePreservesTail(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	db, err := sql.Open("sqlite", filepath.Join(env.root, "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER reject_end BEFORE INSERT ON session_metadata
		WHEN NEW.key='test.end' BEGIN SELECT RAISE(FAIL,'metadata fault'); END`); err != nil {
		t.Fatal(err)
	}
	begin := captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE).GetBegin()
	begin.Metadata = map[string]string{captureIsolatedKey: "true"}
	s, err := env.ing.openCapture(ctx, begin)
	if err != nil {
		t.Fatal(err)
	}
	ls := s.live
	// Only the final flush can save the flow, even on a slow test machine.
	ls.stopFlusher()
	pcap, _, _ := tlsWithoutKeyPcap(t)
	end := captureEnd()
	end.GetEnd().Metadata = map[string]string{"test.end": "x"}
	for _, frame := range []*trafficv1.CaptureRequest{packetChunk(pcap), end} {
		if err := s.accept(ctx, frame); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := env.ing.finish(s); status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "metadata fault") {
		t.Fatalf("finish = %v", err)
	}
	row, err := env.st.GetSession(ctx, s.id)
	if err != nil || row.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || ls.finalStatus() != row.GetStatus() || !strings.Contains(row.GetMetadata()[ingestErrorKey], "metadata fault") {
		t.Fatalf("session = %v, %v; subscriber status = %v", row, err, ls.finalStatus())
	}
	flows, err := env.st.ListFlows(ctx, s.id)
	if err != nil || len(flows) != 1 || row.GetFlowCount() != 1 || row.GetPcapBytes() != uint64(len(pcap)) {
		t.Fatalf("stored %d flows, %v; session = %v", len(flows), err, row)
	}
}

func TestLiveInspectionFailurePreservesTail(t *testing.T) {
	for _, fault := range []string{"pcap stat", "keylog stat", "missing pcap", "missing keylog", "short pcap", "short keylog"} {
		t.Run(fault, func(t *testing.T) {
			ctx := context.Background()
			env := newPushErrorTestEnv(t)
			begin := captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE).GetBegin()
			begin.Metadata = map[string]string{captureIsolatedKey: "true"}
			s, err := env.ing.openCapture(ctx, begin)
			if err != nil {
				t.Fatal(err)
			}
			ls := s.live
			ls.stopFlusher() // Only the final flush can save this flow.
			pcap, _, _ := tlsWithoutKeyPcap(t)
			keylog := packetChunk([]byte("# test\n"))
			keylog.GetData().Kind = trafficv1.FileKind_FILE_KIND_KEYLOG
			for _, frame := range []*trafficv1.CaptureRequest{keylog, packetChunk(pcap), captureEnd()} {
				if err := s.accept(ctx, frame); err != nil {
					t.Fatal(err)
				}
			}
			key := pcapKey(s.id)
			if strings.Contains(fault, "keylog") {
				key = keylogKey(s.id)
			}
			path, _ := env.ing.obj.LocalPath(key)
			switch {
			case strings.HasPrefix(fault, "missing"):
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case strings.HasPrefix(fault, "short"):
				if err := os.Truncate(path, 1); err != nil {
					t.Fatal(err)
				}
			default:
				env.ing.obj = &failOnceStatStore{env.ing.obj, key}
			}
			if _, err := env.ing.finish(s); status.Code(err) != codes.Internal {
				t.Errorf("finish = %v, want Internal", err)
			}
			row, err := env.st.GetSession(ctx, s.id)
			if err != nil || row.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || ls.finalStatus() != row.GetStatus() || row.GetFlowCount() != 1 || !strings.Contains(row.GetMetadata()[ingestErrorKey], key) {
				t.Errorf("session=%v err=%v live=%v", row, err, ls.finalStatus())
			}
			if flows, err := env.st.ListFlows(ctx, s.id); err != nil || len(flows) != 1 {
				t.Fatalf("stored %d flows, err=%v", len(flows), err)
			}
		})
	}
}

func TestLiveReaderFailureStopsAdmission(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	s, err := env.ing.openCapture(ctx, captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE).GetBegin())
	if err != nil {
		t.Fatal(err)
	}
	ls := s.live
	bad := packetChunk(make([]byte, 32))
	if err := s.accept(ctx, bad); err != nil && status.Code(err) != codes.Internal {
		t.Fatal(err)
	}
	select {
	case <-ls.done:
	case <-time.After(3 * time.Second):
		t.Fatal("packet reader did not exit")
	}
	if err := s.accept(ctx, bad); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("write after reader exit = %v", err)
	}
	// An idle producer may never send End or leave Recv.
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		env.ing.finish(s)
		t.Fatal("reader failure did not finalize the session")
	}
	row, err := env.st.GetSession(ctx, s.id)
	if err != nil || row.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_ERROR || ls.finalStatus() != row.GetStatus() || !strings.Contains(row.GetMetadata()[ingestErrorKey], "live decode") || status.Code(s.err) != codes.Internal || env.hub.runtime(s.id) != nil {
		t.Fatalf("session = %v, %v; subscriber status = %v, result = %v", row, err, ls.finalStatus(), s.err)
	}
}

func TestLiveReaderDistinguishesEmptyFromTruncatedHeader(t *testing.T) {
	for _, size := range []int{0, 2} {
		env := newPushErrorTestEnv(t)
		stream := &fakeUploadStream{ctx: context.Background(), chunks: []*trafficv1.CaptureRequest{
			captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE), packetChunk(make([]byte, size)), captureEnd(),
		}}
		err := env.ing.Capture(stream)
		if size == 0 && (err != nil || stream.closed.GetSession().GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED) {
			t.Fatalf("empty: %v, %v", stream.closed, err)
		}
		if size > 0 && (status.Code(err) != codes.Internal || stream.closed != nil) {
			t.Fatalf("truncated header: %v, %v", stream.closed, err)
		}
	}
}

func TestCaptureRecoveryPIDFilter(t *testing.T) {
	ctx := context.Background()
	ing := pruneTestIngest(t)
	// Apple pcap-ng packets reference process blocks by index, not by PID.
	pcap, err := binary.Append(nil, binary.LittleEndian, []uint32{
		0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0xffffffff, 0xffffffff, 28,
		1, 20, 1, 65535, 20,
		0x80000001, 16, 42, 16,
		0x80000001, 16, 99, 16,
		6, 60, 0, 0, 0, 16, 16, 0, 0, 0, 0, 0x00048001, 0, 0, 60,
		6, 60, 0, 0, 1, 16, 16, 0, 0, 0, 0, 0x00048001, 1, 0, 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	data := &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Data{Data: &trafficv1.CaptureData{Kind: trafficv1.FileKind_FILE_KIND_PCAP, Payload: pcap}}}
	end, duplicate := captureEnd(), captureEnd()
	end.GetEnd().Metadata = map[string]string{pidsCaptureKey: "42"}
	duplicate.GetEnd().Metadata = map[string]string{pidsCaptureKey: "99"}
	disconnect := make(chan struct{})
	close(disconnect)
	for _, tc := range []struct {
		name   string
		frames []*trafficv1.CaptureRequest
		pids   string
		want   []byte
	}{
		{"before end", nil, "", pcap},
		{"after end", []*trafficv1.CaptureRequest{end}, "42", pcap[:len(pcap)-60]},
		{"duplicate end", []*trafficv1.CaptureRequest{end, duplicate}, "42", pcap[:len(pcap)-60]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := append([]*trafficv1.CaptureRequest{captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE), data}, tc.frames...)
			stream := &fakeUploadStream{ctx: ctx, chunks: frames}
			err := ing.Capture(&brokenUpload{stream, disconnect})
			if len(tc.frames) == 2 {
				if status.Code(err) != codes.InvalidArgument {
					t.Fatalf("duplicate end: %v", err)
				}
			} else if err != context.Canceled {
				t.Fatalf("disconnect: %v", err)
			}
			sid := stream.opened.GetSessionId()
			sess, err := ing.st.GetSession(ctx, sid)
			if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || sess.GetMetadata()[pidsCaptureKey] != tc.pids || sess.GetPcapBytes() != uint64(len(tc.want)) {
				t.Errorf("recovered session = %v, %v", sess, err)
			}
			path, _ := ing.obj.LocalPath(pcapKey(sid))
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Errorf("unexpected packets after recovery (%d bytes): %v", len(got), err)
			}
		})
	}
}

func TestUploadFraming(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	data := func(kind trafficv1.FileKind, payload string) *trafficv1.CaptureRequest {
		return &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Data{Data: &trafficv1.CaptureData{
			Kind: kind, Payload: []byte(payload),
		}}}
	}
	const keylog = trafficv1.FileKind_FILE_KIND_KEYLOG

	end := captureEnd()
	first := data(keylog, "abc")
	for _, tc := range []struct {
		name   string
		frames []*trafficv1.CaptureRequest
	}{
		{"empty", nil},
		{"end only", []*trafficv1.CaptureRequest{end}},
		{"data first", []*trafficv1.CaptureRequest{first}},
		{"unset frame", []*trafficv1.CaptureRequest{{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := &fakeUploadStream{ctx: ctx, chunks: tc.frames}
			if err := env.ing.Capture(stream); status.Code(err) != codes.InvalidArgument || stream.closed != nil {
				t.Fatalf("upload = %v, summary = %v", err, stream.closed)
			}
		})
	}
	for name, frames := range map[string][]*trafficv1.CaptureRequest{
		"missing end":       nil,
		"duplicate end":     {end, end},
		"data after end":    {end, data(keylog, "late")},
		"unknown kind":      {data(99, "bad"), end},
		"unset after begin": {{}, end},
	} {
		t.Run(name, func(t *testing.T) {
			stream := &fakeUploadStream{ctx: ctx, chunks: append([]*trafficv1.CaptureRequest{captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE), first}, frames...)}
			err := env.ing.Capture(stream)
			if status.Code(err) != codes.InvalidArgument || stream.closed != nil {
				t.Errorf("upload = %v, summary = %v", err, stream.closed)
			}
			sess, err := env.st.GetSession(ctx, stream.opened.GetSessionId())
			if err != nil || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED || sess.GetKeylogBytes() != 3 {
				t.Errorf("recovery = %v, %v", sess, err)
			}
			if _, err := env.ing.obj.Stat(pcapKey(stream.opened.GetSessionId())); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("unexpected pcap: %v", err)
			}
		})
	}
}

func TestCaptureInterleavedFiles(t *testing.T) {
	ctx := context.Background()
	env := newPushErrorTestEnv(t)
	pcap, _, _ := tlsWithoutKeyPcap(t)
	stream := &fakeUploadStream{ctx: ctx, chunks: []*trafficv1.CaptureRequest{captureBegin(trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE)}}
	for _, d := range []*trafficv1.CaptureData{
		{Kind: trafficv1.FileKind_FILE_KIND_PCAP, Payload: pcap[:10]},
		{Kind: trafficv1.FileKind_FILE_KIND_KEYLOG, Payload: []byte("# a")},
		{Kind: trafficv1.FileKind_FILE_KIND_PCAP, Payload: pcap[10:]},
		{Kind: trafficv1.FileKind_FILE_KIND_KEYLOG, Payload: []byte("bc\n")},
	} {
		stream.chunks = append(stream.chunks, &trafficv1.CaptureRequest{Msg: &trafficv1.CaptureRequest_Data{Data: d}})
	}
	stream.chunks = append(stream.chunks, captureEnd())
	if err := env.ing.Capture(stream); err != nil {
		t.Fatal(err)
	}
	sess := stream.closed.GetSession()
	if sess.GetId() != stream.opened.GetSessionId() || sess.GetPcapBytes() != uint64(len(pcap)) || sess.GetKeylogBytes() != 6 || sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_CLOSED {
		t.Fatalf("summary = %v", sess)
	}
}
