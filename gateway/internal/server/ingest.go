package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/importer"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
	"github.com/nklyshko/traffic-deck/gateway/internal/supervisor"
)

const maxChunkBytes = 1 << 20 // advertised upload chunk size

// Accepted writes must survive cancellation. Start each budget after slow
// decoder and file work, not at RPC admission (ADR-0019).
const persistenceTimeout = 30 * time.Second

func persistenceContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), persistenceTimeout)
}

const maxSessionFileBytes = 64 << 30 // 64 GiB

// pidsCaptureKey is reported at CaptureEnd by the macOS per-process source: the pids its
// browser's network process used while the capture ran, comma-separated. Mirrors
// capture/capture_pktap/capture_pktap/pktap.py.
//
// It arrives at close rather than at open because it cannot be known earlier — the browser
// has not been launched when the session opens, and the set can still grow if Chrome
// replaces its network process midway. The kernel filter makes the cheap cut during the
// capture; this makes the exact one afterwards.
const pidsCaptureKey = "capture.pids"

// captureIsolatedKey is "true" when a packet capture source isolates traffic to the target
// app/process (Android UID NFLOG, macOS pktap), so undecoded connections belong to it and
// are recorded as hidden flows rather than only indexed out-of-band.
const captureIsolatedKey = "capture.isolated"

// Ingest implements trafficv1.IngestServiceServer: streamed capture upload (decoded
// live and/or on close) and the pushed-flow path for already-decoded sources.
type Ingest struct {
	trafficv1.UnimplementedIngestServiceServer
	st            *store.Store
	obj           objstore.Store
	tshark        string
	hub           *liveHub
	liveDecode    bool // when false, streaming uploads are archived and decoded only on close
	verifyTimeout time.Duration

	decoderHost        *supervisor.DecoderHost
	stopCapture        func(context.Context, string) error
	beforePassiveStart func(string)
}

func NewIngest(st *store.Store, obj objstore.Store, tshark string, hub *liveHub, liveDecode, tsharkVerify bool) *Ingest {
	i := &Ingest{st: st, obj: obj, tshark: tshark, hub: hub, liveDecode: liveDecode}
	if tsharkVerify {
		i.verifyTimeout = time.Minute
	}
	return i
}

const ingestErrorKey = "ingest.error"

var errFinalizing = status.Error(codes.Aborted, "session is starting or stopping")
var errCaptureClosed = status.Error(codes.FailedPrecondition, "session is closed")

func pcapKey(sid string) string   { return path.Join("sessions", sid, "capture.pcap") }
func keylogKey(sid string) string { return path.Join("sessions", sid, "key.log") }

func (i *Ingest) createSession(ctx context.Context, sid, label, source string, md map[string]string) error {
	if err := i.st.CreateSession(ctx, store.NewSession{
		ID: sid, Label: label, Source: source, Metadata: md,
		Status: trafficv1.SessionStatus_SESSION_STATUS_OPEN,
	}); err != nil {
		return status.Errorf(codes.Internal, "create session: %v", err)
	}
	return nil
}

func (i *Ingest) requireOpenSession(ctx context.Context, sid string) error {
	sess, err := i.st.GetSession(ctx, sid)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return status.Error(codes.NotFound, "session not found")
		case errors.Is(err, context.Canceled):
			return status.Error(codes.Canceled, err.Error())
		case errors.Is(err, context.DeadlineExceeded):
			return status.Error(codes.DeadlineExceeded, err.Error())
		default:
			return status.Errorf(codes.Internal, "get session: %v", err)
		}
	}
	if sess.GetStatus() != trafficv1.SessionStatus_SESSION_STATUS_OPEN {
		return status.Errorf(codes.FailedPrecondition, "session is not open (%s)", sess.GetStatus())
	}
	return nil
}

func finalized(s trafficv1.SessionStatus) bool {
	return s == trafficv1.SessionStatus_SESSION_STATUS_CLOSED || s == trafficv1.SessionStatus_SESSION_STATUS_ERROR
}

type capturePhase uint8

const (
	starting capturePhase = iota
	active
	stopping
	finished
)

type packetRecording struct {
	id             string
	obj            objstore.Store
	pcapN, keylogN uint64
}

type captureSession struct {
	releaseActivity func()
	id              string
	mu              sync.Mutex
	phase           capturePhase
	lookingUp       bool
	live            *liveSession
	// Recv never holds op: an idle producer must not delay administrative close.
	op       sync.Mutex
	packets  *packetRecording
	pushed   *pushedRecording
	end      *trafficv1.CaptureEnd
	writeErr error
	done     chan struct{}
	summary  *trafficv1.SessionSummary
	err      error
}

func (i *Ingest) openCapture(ctx context.Context, b *trafficv1.CaptureBegin) (*captureSession, error) {
	flows := b.GetShape() == trafficv1.SourceShape_SOURCE_SHAPE_FLOWS
	switch b.GetShape() {
	case trafficv1.SourceShape_SOURCE_SHAPE_PCAP:
		if b.GetMode() != trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE && b.GetMode() != trafficv1.CaptureMode_CAPTURE_MODE_BATCH_ON_CLOSE {
			return nil, status.Error(codes.InvalidArgument, "PCAP requires a packet mode")
		}
	case trafficv1.SourceShape_SOURCE_SHAPE_FLOWS:
		if b.GetMode() != 0 {
			return nil, status.Error(codes.InvalidArgument, "FLOWS cannot select a packet mode")
		}
	default:
		return nil, status.Error(codes.InvalidArgument, "CaptureBegin requires PCAP or FLOWS")
	}
	release, err := beginActivity(i.decoderHost)
	if err != nil {
		return nil, err
	}
	sid := uuid.NewString()
	s, ok := i.hub.reserve(sid)
	if !ok {
		release()
		return nil, errFinalizing
	}
	if err := i.createSession(ctx, sid, b.GetLabel(), b.GetSource(), b.GetMetadata()); err != nil {
		i.hub.remove(s)
		release()
		return nil, err
	}
	s.releaseActivity = release
	var ls *liveSession
	if flows {
		if i.beforePassiveStart != nil {
			i.beforePassiveStart(sid)
		}
		ls = newPassive()
		ls.sessionID = sid
		ls.analysisID = uuid.NewString()
		s.pushed = newPushedRecording(i.st, ls)
		err = i.createAnalysis(sid, ls.analysisID, "mitmproxy")
	} else {
		s.packets = &packetRecording{obj: i.obj, id: sid}
		if b.GetMode() == trafficv1.CaptureMode_CAPTURE_MODE_STREAMING_LIVE && i.liveDecode {
			aid := uuid.NewString()
			if err = i.obj.WriteAt(keylogKey(sid), nil, 0); err != nil {
				err = fmt.Errorf("create key log: %w", err)
			} else if err = i.createAnalysis(sid, aid, "live"); err == nil {
				keylog, _ := i.obj.LocalPath(keylogKey(sid))
				ls = i.startLive(sid, keylog, aid, b.GetMetadata()[captureIsolatedKey] == "true")
			}
		}
	}
	s.mu.Lock()
	s.live = ls
	if err != nil {
		s.phase = stopping
		s.writeErr = err
		s.mu.Unlock()
		i.complete(s)
		return nil, s.err
	}
	s.phase = active
	s.mu.Unlock()
	return s, nil
}

func (i *Ingest) createAnalysis(sid, aid, engine string) error {
	ctx, cancel := persistenceContext(context.Background())
	defer cancel()
	if err := i.st.CreateAnalysis(ctx, store.NewAnalysis{ID: aid, SessionID: sid, Engine: engine, TLSKeyLogUsed: engine == "live"}); err != nil {
		return fmt.Errorf("create analysis: %w", err)
	}
	return nil
}

func (i *Ingest) Capture(stream grpc.BidiStreamingServer[trafficv1.CaptureRequest, trafficv1.CaptureResponse]) error {
	first, err := stream.Recv()
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if first.GetBegin() == nil {
		return status.Error(codes.InvalidArgument, "CaptureBegin must be the first frame")
	}
	s, err := i.openCapture(stream.Context(), first.GetBegin())
	if err != nil {
		return err
	}
	sourceErr := s.receive(stream)
	summary, err := i.finish(s)
	if err != nil {
		return err
	}
	if sourceErr != nil {
		return sourceErr
	}
	return stream.Send(&trafficv1.CaptureResponse{Msg: &trafficv1.CaptureResponse_Closed{Closed: summary}})
}

func (i *Ingest) finish(s *captureSession) (*trafficv1.SessionSummary, error) {
	if s.stop() {
		i.complete(s)
	} else {
		<-s.done
	}
	return s.summary, s.err
}

func (s *captureSession) receive(stream grpc.BidiStreamingServer[trafficv1.CaptureRequest, trafficv1.CaptureResponse]) error {
	handle := &trafficv1.SessionHandle{SessionId: s.id, MaxChunkBytes: maxChunkBytes}
	if err := stream.Send(&trafficv1.CaptureResponse{Msg: &trafficv1.CaptureResponse_Opened{Opened: handle}}); err != nil {
		return err
	}
	// Returning the RPC cancels an idle Recv; done already guarantees accepted writes have settled.
	received := make(chan error, 1)
	go func() { received <- s.readFrames(stream) }()
	select {
	case err := <-received:
		return err
	case <-s.done:
		return errCaptureClosed
	}
}

func (s *captureSession) readFrames(stream grpc.BidiStreamingServer[trafficv1.CaptureRequest, trafficv1.CaptureResponse]) (err error) {
	defer recoverAsInternal(trafficv1.IngestService_Capture_FullMethodName, &err)
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			if s.end == nil {
				return status.Error(codes.InvalidArgument, "missing CaptureEnd")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.accept(stream.Context(), msg); err != nil {
			return err
		}
	}
}

func (s *captureSession) accept(ctx context.Context, msg *trafficv1.CaptureRequest) error {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	allowed := s.phase == active
	s.mu.Unlock()
	if !allowed || s.writeErr != nil {
		return errCaptureClosed
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if s.end != nil {
		return status.Error(codes.InvalidArgument, "unexpected frame after CaptureEnd")
	}
	switch {
	case msg.GetEnd() != nil:
		s.end = msg.GetEnd()
	case msg.GetBatch() != nil && s.pushed != nil:
		s.writeErr = s.pushed.batch(ctx, msg.GetBatch())
	case msg.GetData() != nil && s.packets != nil:
		err := s.packets.write(s.live, msg.GetData())
		if status.Code(err) == codes.Internal {
			s.writeErr = err
		}
		return err
	default:
		return status.Error(codes.InvalidArgument, "unexpected frame for capture shape")
	}
	if s.writeErr != nil {
		return status.Error(codes.Internal, s.writeErr.Error())
	}
	return nil
}

func (p *packetRecording) write(ls *liveSession, d *trafficv1.CaptureData) error {
	key, n := pcapKey(p.id), &p.pcapN
	switch d.GetKind() {
	case trafficv1.FileKind_FILE_KIND_KEYLOG:
		key, n = keylogKey(p.id), &p.keylogN
	case trafficv1.FileKind_FILE_KIND_PCAP:
	default:
		return status.Error(codes.InvalidArgument, "unknown upload file kind")
	}
	if uint64(len(d.Payload)) > maxSessionFileBytes-*n {
		return status.Error(codes.InvalidArgument, "capture exceeds per-file limit")
	}
	if err := p.obj.WriteAt(key, d.Payload, int64(*n)); err != nil {
		return status.Errorf(codes.Internal, "write chunk: %v", err)
	}
	*n += uint64(len(d.Payload))
	if ls != nil && d.Kind == trafficv1.FileKind_FILE_KIND_PCAP {
		if _, err := ls.pw.Write(d.Payload); err != nil {
			return status.Errorf(codes.Internal, "feed live decode: %v", err)
		}
	}
	return nil
}

func (i *pushedRecording) batch(ctx context.Context, batch *trafficv1.FlowBatch) error {
	ls := i.live
	var flows []*trafficv1.Flow
	dflows := make([]*decode.Flow, 0, len(batch.GetFlows()))
	for _, pf := range batch.GetFlows() {
		if i.closingFlows[pf.GetId()] {
			continue
		}
		flows = append(flows, pf)
		if pf.GetId() == "" {
			pf.Id = uuid.NewString() // keep persisted + live ids in sync
		}
		// A source update still says TCP after a decoder has claimed the connection.
		if st := i.tcpStates[pf.Id]; pf.Protocol == "TCP" && st != nil && st.dec != nil {
			pf.Protocol = decoders.ProtocolLabel(st.dec.Name())
			delete(pf.Metadata, connOutcomeKey)
		}
		dflows = append(dflows, protoToDecodeFlow(pf))
	}
	if len(dflows) > 0 {
		insertCtx, cancelInsert := persistenceContext(ctx)
		_, insertErr := i.st.InsertFlows(insertCtx, ls.sessionID, ls.analysisID, dflows)
		cancelInsert()
		if insertErr != nil {
			return fmt.Errorf("insert flows: %w", insertErr)
		}
	}
	for _, pf := range flows {
		// A rejected parent must not join the final drain of earlier batches.
		i.claimPushedTCP(pf)
		ls.markInBundle(pf.GetId())
		ls.publish(pf, true)
		i.recordWSMeta(pf)
	}

	// Persist parents before feeding their Messages: decoder state cannot be rolled back.
	msgs := batch.GetMessages()
	var decoded []*decode.Message
	for _, pm := range msgs {
		if i.closingFlows[pm.GetFlowId()] {
			continue
		}
		decoded = append(decoded, i.decodePushedMessage(protoToDecodeMessage(pm))...)
	}
	touchedFlowIDs := collectBatchFlowIDs(flows, msgs, i.closingFlows, batch.GetClosedFlowIds())
	if err := i.persistPushedDecoders(ctx, touchedFlowIDs, batch.GetClosedFlowIds(), decoded...); err != nil {
		return fmt.Errorf("persist pushed decoders: %w", err)
	}
	return nil
}

// protoToDecodeFlow converts a pushed proto Flow to the decode.Flow the store
// persists (extracting inline body bytes; pushed bodies are inline).
func protoToDecodeFlow(pf *trafficv1.Flow) *decode.Flow {
	df := &decode.Flow{
		ID:           pf.GetId(),
		FrameNumber:  pf.GetFrameNumber(),
		TSUnixMicros: pf.GetTsUnixMicros(),
		Method:       pf.GetMethod(),
		Scheme:       pf.GetScheme(),
		Authority:    pf.GetAuthority(),
		Path:         pf.GetPath(),
		Query:        pf.GetQuery(),
		Protocol:     pf.GetProtocol(),
		Status:       pf.GetStatus(),
		SrcAddr:      pf.GetSrcAddr(),
		DstAddr:      pf.GetDstAddr(),
		UserAgent:    pf.GetUserAgent(),
		ContentType:  pf.GetContentType(),
		RequestBytes: pf.GetRequestBytes(),
		TLSDecrypted: pf.GetTlsDecrypted(),
		ConnectionID: pf.GetConnectionId(),
		StreamID:     pf.GetStreamId(),
		RequestBody:  pf.GetRequestBody().GetInline(),
		ResponseBody: pf.GetResponseBody().GetInline(),
		// What the source says the bytes it pushed were encoded as on the wire (it did
		// its own decoding, so we take its word); "" when they arrived plain.
		RequestBodyEncoding:  pf.GetRequestBody().GetContentEncoding(),
		ResponseBodyEncoding: pf.GetResponseBody().GetContentEncoding(),
		Metadata:             pf.GetMetadata(),
		Error:                pf.GetError(),
		DurationMicros:       pf.GetDurationMicros(),
		Http2Fingerprint:     pf.GetHttp2Fingerprint(),
		JA3:                  pf.GetJa3(),
		JA4:                  pf.GetJa4(),
		TLSClientHello:       pf.GetTlsClientHello(),
	}
	// Proxy metadata a source stamped (e.g. mitmproxy's SocksUpstreamLayer): carry it
	// across so the viewer can show which proxy a tunnelled flow rode. Unlike Websocket,
	// nothing on the store side re-derives this, so a drop here loses it for good.
	if p := pf.GetProxy(); p != nil {
		df.Proxy = &decode.FlowProxy{
			Addr:     p.GetAddr(),
			Type:     p.GetType(),
			Username: p.GetUsername(),
			Password: p.GetPassword(),
		}
	}
	for _, h := range pf.GetRequestHeaders() {
		df.RequestHeaders = append(df.RequestHeaders, decode.Header{Name: h.GetName(), Value: h.GetValue()})
	}
	for _, h := range pf.GetResponseHeaders() {
		df.ResponseHeaders = append(df.ResponseHeaders, decode.Header{Name: h.GetName(), Value: h.GetValue()})
	}
	return df
}

func (s *captureSession) stop() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != active {
		return false
	}
	s.phase = stopping
	return true
}

func (i *Ingest) onFlushError(sid string, _ error) {
	i.stopOnWorkerFailure(sid)
}

func (i *Ingest) stopOnWorkerFailure(sid string) {
	// Workers cannot join themselves. Their errors survive a competing stop.
	if s := i.hub.runtime(sid); s != nil && s.stop() {
		go i.complete(s)
	}
}

func (i *Ingest) ForceCloseSession(ctx context.Context, req *trafficv1.CloseSessionRequest) (*trafficv1.SessionSummary, error) {
	return i.finalizeSession(ctx, req.GetSessionId())
}

func (i *Ingest) finalizeSession(ctx context.Context, sid string) (*trafficv1.SessionSummary, error) {
	release, err := beginActivity(i.decoderHost)
	if err != nil {
		return nil, err
	}
	defer release()
	s, recovery := i.hub.reserve(sid)
	s.mu.Lock()
	if s.phase == finished {
		s.mu.Unlock()
		return nil, errCaptureClosed
	}
	if !recovery && (s.phase != active || s.lookingUp) {
		s.mu.Unlock()
		return nil, errFinalizing
	}
	s.lookingUp = true
	s.mu.Unlock()
	// A lookup reserves only the administrative slot. The stream or a failing
	// worker can still take responsibility if the caller stalls or goes away.
	err = i.requireOpenSession(ctx, sid)
	if ctx.Err() != nil {
		err = status.FromContextError(ctx.Err()).Err()
	}
	s.mu.Lock()
	s.lookingUp = false
	if err != nil {
		s.mu.Unlock()
		if recovery {
			i.hub.remove(s)
		}
		return nil, err
	}
	if s.phase == finished {
		s.mu.Unlock()
		return nil, errCaptureClosed
	}
	if s.phase == stopping {
		s.mu.Unlock()
		return nil, errFinalizing
	}
	s.phase = stopping
	s.mu.Unlock()
	i.complete(s)
	return s.summary, s.err
}

func (i *Ingest) complete(s *captureSession) {
	// Admission is closed. Only the last accepted operation can still own the recorder.
	s.op.Lock()
	s.op.Unlock()
	ls := s.live
	failure := s.writeErr
	if ls != nil {
		ls.stopDecode()
		failure = errors.Join(failure, ls.flushError())
		// The reader also returns EOF for a partial magic number. Only a
		// genuinely empty packet stream is a successful empty recording.
		if err := ls.decodeErr; err != nil && !(err == io.EOF && s.packets.pcapN == 0) {
			failure = errors.Join(failure, fmt.Errorf("live decode: %w", err))
		}
	}
	if p := s.pushed; p != nil {
		// Earlier connections may still owe buffered frames even if a later batch failed.
		tcp, ws := p.detachPushedDecoders()
		failure = errors.Join(failure, p.persistPushedItems(context.Background(), tcp, ws))
	}
	if md := s.end.GetMetadata(); len(md) > 0 {
		ctx, cancel := persistenceContext(context.Background())
		failure = errors.Join(failure, i.st.SetSessionMetadata(ctx, s.id, md))
		cancel()
	}
	// A metadata or reader failure must not discard the live tail. A failed
	// flusher, however, has already attempted its write (ADR-0011 §5).
	if failure == nil || (s.packets != nil && ls != nil && ls.flushError() == nil) {
		ctx, cancel := persistenceContext(context.Background())
		err := i.requireOpenSession(ctx, s.id)
		cancel()
		if err == nil {
			err = i.commitRecording(s, failure != nil)
		} else if s.packets != nil && ls != nil {
			// A failed metadata lookup need not prevent an OPEN bundle from saving its live tail.
			ctx, cancel := persistenceContext(context.Background())
			st, statusErr := i.st.SessionStatus(ctx, s.id)
			cancel()
			err = errors.Join(err, statusErr)
			if statusErr == nil && st == trafficv1.SessionStatus_SESSION_STATUS_OPEN {
				err = errors.Join(err, i.commitRecording(s, true))
			}
		}
		failure = errors.Join(failure, err)
	}
	outcome := trafficv1.SessionStatus_SESSION_STATUS_CLOSED
	if failure != nil {
		ctx, cancel := persistenceContext(context.Background())
		defer cancel()
		var cleanup error
		outcome, cleanup = i.st.FailOpenSession(ctx, s.id)
		if outcome == trafficv1.SessionStatus_SESSION_STATUS_ERROR {
			cleanup = errors.Join(cleanup, i.st.SetSessionMetadata(ctx, s.id, map[string]string{ingestErrorKey: failure.Error()}))
			if i.stopCapture != nil {
				go i.stopFailedSource(s.id)
			}
		}
		s.err = status.Error(codes.Internal, errors.Join(failure, cleanup).Error())
		log.Printf("session %s: %v", s.id, s.err)
	} else {
		// A reporting failure after commit must never change the recorded outcome.
		ctx, cancel := persistenceContext(context.Background())
		defer cancel()
		sess, err := i.st.GetSession(ctx, s.id)
		if err != nil {
			s.err = status.Errorf(codes.Internal, "get session: %v", err)
		} else {
			s.summary = &trafficv1.SessionSummary{Session: sess}
		}
	}
	if ls != nil {
		ls.finish(s.id, outcome)
	}
	s.mu.Lock()
	s.phase = finished
	// A forced-close stream may still be in Recv indefinitely. Keep its outcome,
	// not the entire live capture and decoder buffers.
	s.live = nil
	s.packets = nil
	s.pushed = nil
	s.mu.Unlock()
	i.hub.remove(s)
	// Force-close and worker failures may outlive the producer RPC.
	if s.releaseActivity != nil {
		s.releaseActivity()
	}
	close(s.done)
}

func (i *Ingest) stopFailedSource(sid string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := i.stopCapture(ctx, sid); err != nil {
		log.Printf("session %s: stopping capture: %v", sid, err)
	}
}

func (i *Ingest) commitRecording(s *captureSession, salvageOnly bool) error {
	sid, ls := s.id, s.live
	if s.pushed != nil {
		return i.closeWithCount(sid)
	}
	ctx := context.Background()
	pruneCtx, cancel := persistenceContext(ctx)
	defer cancel()
	// Recovery has no recorder and therefore no known lower bound on either file.
	var pcapN, keylogN uint64
	if p := s.packets; p != nil {
		pcapN, keylogN = p.pcapN, p.keylogN
	}
	keylogBytes, keylogErr := i.captureFileSize(keylogKey(sid), keylogN)
	pcapBytes, foreign, pcapErr := i.pruneToCapturePIDs(pruneCtx, sid, pcapN)
	keylogLocal := ""
	if keylogBytes > 0 {
		keylogLocal, _ = i.obj.LocalPath(keylogKey(sid))
	}
	catalogCtx, cancelClose := persistenceContext(ctx)
	defer cancelClose()
	sizeErr := errors.Join(keylogErr, pcapErr)
	if sizeErr == nil {
		if err := i.st.SetSessionBytes(catalogCtx, sid, pcapBytes, keylogBytes); err != nil {
			sizeErr = fmt.Errorf("set sizes: %w", err)
		}
	}
	if salvageOnly || sizeErr != nil {
		if ls == nil {
			return sizeErr
		}
		flushCtx, cancelFlush := persistenceContext(ctx)
		defer cancelFlush()
		return errors.Join(sizeErr, i.flushLive(flushCtx, sid, ls, foreign))
	}
	if pcapBytes == 0 {
		return i.closeWithCount(sid)
	}
	if ls != nil {
		if err := i.persistLive(catalogCtx, sid, ls, foreign); err != nil {
			return fmt.Errorf("persist live: %w", err)
		}
		if i.verifyTimeout > 0 {
			// The record is durable, but subscribers still need the terminal event.
			verifyCtx, cancelVerify := context.WithTimeout(ctx, i.verifyTimeout)
			defer cancelVerify()
			i.verifyRecordedLive(verifyCtx, sid, ls, keylogLocal)
		}
		return nil
	}
	if s.packets == nil {
		// After a crash a live analysis may already have committed rows. Replaying
		// the pcap would create new flow IDs and double-count those connections.
		n, err := i.st.CountFlows(catalogCtx, sid)
		if err != nil {
			return err
		}
		if n > 0 {
			i.dropForeignFlows(catalogCtx, sid, foreign)
			return i.closeWithCount(sid)
		}
	}
	pcapLocal, _ := i.obj.LocalPath(pcapKey(sid))
	_, err := importer.Finalize(ctx, i.st, importer.FinalizeOptions{
		SessionID: sid, PcapPath: pcapLocal, KeylogPath: keylogLocal,
		TsharkPath: i.tshark, Engine: decode.EngineNative, PersistTimeout: persistenceTimeout,
	})
	return err
}

func (i *Ingest) closeWithCount(sid string) error {
	ctx, cancel := persistenceContext(context.Background())
	defer cancel()
	n, err := i.st.CountFlows(ctx, sid)
	if err != nil {
		return fmt.Errorf("count flows: %w", err)
	}
	return i.st.FinishSession(ctx, sid, trafficv1.SessionStatus_SESSION_STATUS_CLOSED, n)
}

func (i *Ingest) captureFileSize(key string, accepted uint64) (int64, error) {
	fi, err := i.obj.Stat(key)
	if errors.Is(err, fs.ErrNotExist) && accepted == 0 {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("stat %s: %w", key, err)
	}
	if fi.Size < int64(accepted) {
		return 0, fmt.Errorf("short %s: found %d bytes after accepting %d", key, fi.Size, accepted)
	}
	return fi.Size, nil
}

func (i *Ingest) pruneToCapturePIDs(ctx context.Context, sid string, accepted uint64) (int64, map[decode.ConnKey]bool, error) {
	// PID filtering can legitimately shrink the file, so check accepted bytes before the rewrite.
	size, err := i.captureFileSize(pcapKey(sid), accepted)
	if err != nil || size == 0 {
		return size, nil, err
	}
	sess, err := i.st.GetSession(ctx, sid)
	if err != nil {
		return size, nil, nil
	}
	keep := parseCapturePIDs(sess.GetMetadata()[pidsCaptureKey])
	if len(keep) == 0 {
		return size, nil, nil
	}
	pcapLocal, ok := i.obj.LocalPath(pcapKey(sid))
	if !ok || pcapLocal == "" {
		return size, nil, nil
	}
	res, err := decode.PrunePcapngByPID(pcapLocal, keep)
	if err != nil {
		// ErrNoProcessInfo is the ordinary case of a source reporting pids for a capture
		// that carries no per-packet process; it is worth one line, not an alarm.
		log.Printf("prune %s: %v", sid, err)
		return size, nil, nil
	}
	log.Printf("prune %s: kept %d of %d packets, %d -> %d bytes; wanted pids %v, capture held %v",
		sid, res.PacketsKept, res.PacketsIn, res.Before, res.After,
		sortedPIDs(keep), sortedPIDs(res.PIDsSeen))
	if res.PacketsUnknown > 0 {
		log.Printf("prune %s: %d packets kept because their pktap header could not be read",
			sid, res.PacketsUnknown)
	}
	size, err = i.captureFileSize(pcapKey(sid), uint64(res.After))
	return size, res.ForeignConns(), err
}

// parseCapturePIDs reads the comma-separated pid list a source reports. Anything
// unparseable is skipped rather than failing the whole list: a partial set still narrows
// the capture, and the alternative is to narrow nothing.
func parseCapturePIDs(s string) map[int32]bool {
	if s == "" {
		return nil
	}
	pids := map[int32]bool{}
	for _, part := range strings.Split(s, ",") {
		n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 32)
		if err != nil || n <= 0 {
			continue
		}
		pids[int32(n)] = true
	}
	return pids
}

func sortedPIDs(keep map[int32]bool) []int32 {
	out := make([]int32, 0, len(keep))
	for p := range keep {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// persistLive records the flows + WebSocket messages produced by the live decoder as a
// "live" analysis, then finishes the session. The flows are the live path's final state,
// bodies whole.
//
// foreign names connections a per-process capture proved belonged to another process. The
// live decoder saw them because the kernel filter could not exclude them, so they are
// dropped here — after everything is in the bundle and before the count is taken, so the
// session's flow count describes what the session actually holds.
func (i *Ingest) persistLive(ctx context.Context, sid string, ls *liveSession, foreign map[decode.ConnKey]bool) error {
	if err := i.flushLive(ctx, sid, ls, foreign); err != nil {
		return err
	}
	return i.closeWithCount(sid)
}

func (i *Ingest) flushLive(ctx context.Context, sid string, ls *liveSession, foreign map[decode.ConnKey]bool) error {
	// The undecoded index is evidence, not the record: a failure to keep it is logged and
	// the session still closes.
	if err := i.st.RecordUndecoded(ctx, sid, ls.undecodedSnapshot(foreign)); err != nil {
		log.Printf("session %s: undecoded connections not recorded: %v", sid, err)
	}
	if err := ls.flush(ctx, true); err != nil {
		return fmt.Errorf("final flush: %w", err)
	}
	i.dropForeignFlows(ctx, sid, foreign)
	return nil
}

// dropForeignFlows removes the flows on connections that belonged to another process.
// Best-effort: a session whose flow list could not be narrowed is still a good session,
// and the packets have already been pruned either way.
func (i *Ingest) dropForeignFlows(ctx context.Context, sid string, foreign map[decode.ConnKey]bool) {
	if len(foreign) == 0 {
		return
	}
	conns := make([][2]string, 0, len(foreign))
	for c := range foreign {
		conns = append(conns, [2]string{c.A, c.B})
	}
	n, err := i.st.DeleteFlowsByConnection(ctx, sid, conns)
	if err != nil {
		log.Printf("prune %s: drop foreign flows: %v", sid, err)
		return
	}
	if n > 0 {
		log.Printf("prune %s: dropped %d flows on %d connections owned by other processes",
			sid, n, len(conns))
	}
}

// protoToDecodeMessage converts a live proto WebSocket frame to the decode type the
// store persists (payloads are inline on the live path).
func protoToDecodeMessage(pm *trafficv1.Message) *decode.Message {
	return &decode.Message{
		ID:           pm.GetId(),
		FlowID:       pm.GetFlowId(),
		FrameNumber:  pm.GetFrameNumber(),
		TSUnixMicros: pm.GetTsUnixMicros(),
		FromClient:   pm.GetFromClient(),
		Opcode:       pm.GetOpcode(),
		ContentType:  pm.GetPayload().GetContentType(),
		Payload:      pm.GetPayload().GetInline(),
		Raw:          pm.GetRaw().GetInline(),
		// The decoder's header fields, which every live frame reaches the bundle through:
		// the flusher converts back to the decode type to write, so a field dropped here is
		// a field the session never gets. The batch path writes decode.Message directly
		// and so never showed it — a live capture came out with named opcodes and no
		// columns at all.
		Metadata: pm.GetMetadata(),
	}
}
