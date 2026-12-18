package decode

// Live decoding is authoritative by default. Instead of
// re-running `tshark -z follow,tls,raw` over the growing capture, we tap the same live
// pcap byte stream, reassemble TCP with gopacket, decrypt TLS from the key-log
// (internal/tlsdecrypt: SSL 3.0 – TLS 1.3), and feed each connection's decrypted
// application bytes to its HTTP/WebSocket parser or to a decoder's stateful Session —
// emitting flows and frames through the onFlow/onMsg callbacks.
//
// A connection this decoder can't handle (an unsupported version/suite or link type, or
// one whose key-log secret never arrived) is dropped: nothing re-decodes it on close. Only
// importing the session's capture into a new session with tshark can recover it, and only
// the first kind — see skippedFate.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	gplayers "github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/google/gopacket/reassembly"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	"github.com/nklyshko/traffic-deck/gateway/internal/quicdecrypt"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlsdecrypt"
)

// assemblerCtx carries a packet's capture time into the reassembler, so ReassembledSG can
// recover it via GetCaptureInfo — the only field the live decoder needs off the context.
type assemblerCtx struct{ ts time.Time }

func (c assemblerCtx) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: c.ts}
}

// linkTypeNFLOG is LINKTYPE_NFLOG (239), used by the Android per-app capture
// (`tcpdump -i nflog:<group>`). gopacket has no decoder for it, so we extract the
// inner IP packet ourselves (nflogIPPayload).
const linkTypeNFLOG = gplayers.LinkType(239)

// linkTypePKTAP is LINKTYPE_PKTAP (258), Apple's per-process capture on macOS
// (`tcpdump -i pktap,<iface> -Q 'proc = "…"'`) — the macOS twin of the nflog path above.
// gopacket has no decoder for it either, so we strip the tag ourselves (pktapPayload).
//
// It is kept as a raw uint32, not a gplayers.LinkType, because that type is a uint8: 258
// truncates to 2 and would decode as some unrelated link type rather than failing. So the
// classic-pcap reader's own LinkType() cannot be trusted here and newPacketReader reports
// the file's real value alongside it.
const linkTypePKTAP = 258

// packetReader is the subset of pcapgo's classic and pcapng readers that the decode loop
// uses, so LiveDecode can drive either from one code path.
type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() gplayers.LinkType
}

// newPacketReader picks the classic-pcap or pcapng reader by sniffing the file magic, so
// both a streamed dumpcap pcap (live capture) and an imported Wireshark pcapng decode with
// no tshark. The 4 magic bytes are peeked (not consumed) through a bufio.Reader, which is
// then handed to the chosen reader so it still sees the whole stream.
//
// It also reports the file's raw link type, because pcapgo narrows that field to a uint8
// (layers.LinkType) in both readers, and any DLT above 255 — DLT_PKTAP, which the macOS
// per-process capture writes — would arrive silently wrapped (258 & 0xFF = 2). 0 when it
// can't be determined, which just means "trust the reader".
func newPacketReader(r io.Reader, onDSB func(secretsType uint32, data []byte)) (packetReader, uint32, bool, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, 0, false, err // includes EOF if the session sent no pcap
	}
	// pcapng starts with a Section Header Block whose type is 0x0A0D0D0A (chosen to be
	// byte-order independent); classic pcap starts with 0xA1B2C3D4 / 0xD4C3B2A1.
	if magic[0] == 0x0A && magic[1] == 0x0D && magic[2] == 0x0D && magic[3] == 0x0A {
		opts := pcapgo.DefaultNgReaderOptions
		opts.SkipUnknownVersion = true // tolerate newer sections rather than erroring out
		lt := pcapngLinkType(br)
		rd, err := newNgReader(newNgGuard(br, onDSB), opts)
		if err != nil {
			return nil, lt, false, err
		}
		return guarded(rd), lt, false, nil
	}
	// Classic header: the link type is a uint32 at offset 20, in the file's own byte order
	// — which the magic identifies (0xA1 first = written big-endian).
	var rawLinkType uint32
	var bo binary.ByteOrder = binary.LittleEndian
	if magic[0] == 0xA1 {
		bo = binary.BigEndian
	}
	if hdr, err := br.Peek(24); err == nil {
		rawLinkType = bo.Uint32(hdr[20:24])
	}
	rd, err := pcapgo.NewReader(br)
	if err != nil {
		return nil, rawLinkType, true, err
	}
	return guarded(&classicGuard{Reader: rd, br: br, bo: bo}), rawLinkType, true, nil
}

// guarded wraps a pcap reader in the guards every format needs (see pcapguard.go).
func guarded(rd packetReader) packetReader {
	return &progressGuard{packetReader: &recoveringReader{packetReader: rd}}
}

// pcapngLinkType peeks the first Interface Description Block's LinkType without consuming
// anything, so the reader that follows still sees the whole stream.
//
// Layout: the Section Header Block starts the file — block type (4), total length (4),
// byte-order magic (4) — and the next block begins at that total length. An IDB is type 1
// and carries LinkType as a uint16 right after its own type and length. Everything is in
// the section's byte order, which the byte-order magic (0x1A2B3C4D written natively)
// reveals.
//
// Returns 0 for anything unexpected — a short read, a first block that isn't an IDB — so
// the caller falls back to the reader's own (narrowed) answer rather than guessing.
func pcapngLinkType(br *bufio.Reader) uint32 {
	const peek = 1024 // an SHB with options is far smaller; bufio's buffer is 4096
	buf, err := br.Peek(peek)
	if err != nil {
		if buf = mustPeekAtMost(br, peek); len(buf) < 16 {
			return 0
		}
	}
	bo := binary.ByteOrder(binary.LittleEndian)
	if binary.BigEndian.Uint32(buf[8:12]) == 0x1A2B3C4D {
		bo = binary.BigEndian
	} else if binary.LittleEndian.Uint32(buf[8:12]) != 0x1A2B3C4D {
		return 0 // not a byte-order magic we recognise
	}
	shbLen := bo.Uint32(buf[4:8])
	// The IDB needs its type (4), length (4) and LinkType (2) to be inside what we peeked.
	if shbLen < 16 || uint64(shbLen)+10 > uint64(len(buf)) {
		return 0
	}
	if bo.Uint32(buf[shbLen:shbLen+4]) != 1 { // 1 = Interface Description Block
		return 0
	}
	return uint32(bo.Uint16(buf[shbLen+8 : shbLen+10]))
}

// mustPeekAtMost returns the longest prefix of up to n bytes currently peekable, for a
// stream shorter than the peek window (a tiny capture, or a pipe that hasn't filled yet).
func mustPeekAtMost(br *bufio.Reader, n int) []byte {
	for ; n > 0; n-- {
		if b, err := br.Peek(n); err == nil {
			return b
		}
	}
	return nil
}

// Sinks receive what a live decode produces. OnUndecoded is called once per connection
// that ended without a flow (see UndecodedConn) — from the packet loop, or after it for
// what is only known once every parser has drained; nil discards them.
type Sinks struct {
	OnFlow      func(*Flow, bool)
	OnMsg       func(*Message)
	OnUndecoded func(*UndecodedConn)
	// CoarseCustom batches adjacent TCP segments for finite imports, not live captures.
	CoarseCustom bool
	// onEmbeddedSecrets is called whenever TLS secrets are loaded from a pcapng
	// Decryption Secrets Block.
	onEmbeddedSecrets func(count int)
}

// LiveDecode reads a live pcap byte stream from r, reassembles TCP and QUIC, decrypts TLS
// using the (growing) key-log at keylogPath and any pcapng Decryption Secrets Blocks
// embedded in r, and emits decoded flows, frames and undecoded connections to sinks.
// Returns when r reaches EOF (the capture's pipe closed).
func LiveDecode(r io.Reader, keylogPath string, sinks Sinks) error {
	keylog := tlsdecrypt.NewKeylog(keylogPath)
	onDSB := func(secretsType uint32, data []byte) {
		if secretsType != dsbSecretsTypeTLS {
			return
		}
		if n := keylog.AddBytes(data); n > 0 && sinks.onEmbeddedSecrets != nil {
			sinks.onEmbeddedSecrets(n)
		}
	}
	if rs, ok := r.(io.ReadSeeker); ok {
		prescanPcapngDSB(rs, onDSB)
	}
	reader, rawLinkType, classic, err := newPacketReader(r, onDSB)
	if err != nil {
		return err // includes EOF if the session sent no pcap
	}
	onMsg, onUndecoded := sinks.OnMsg, sinks.OnUndecoded
	if onMsg == nil {
		onMsg = func(*Message) {} // the WebSocket/custom paths call it unconditionally
	}
	if onUndecoded == nil {
		onUndecoded = func(*UndecodedConn) {}
	}
	lt := &liveTCP{
		keylog:       keylog,
		onFlow:       sinks.OnFlow,
		onMsg:        onMsg,
		onUndecoded:  onUndecoded,
		coarseCustom: sinks.CoarseCustom,
		quic:         map[string]*quicConnState{},
		udp:          map[string]*udpConv{},
	}
	asm := reassembly.NewAssembler(reassembly.NewStreamPool(lt))
	linkType := reader.LinkType()
	// A classic pcap's records sit back to back after its 24-byte header, each a 16-byte
	// header and the captured bytes, so the offset of each is the sum of those before it.
	// A pcapng block's size is not visible through the reader: there, -1 says "unknown",
	// and reading a connection back scans from the start.
	next := int64(24)
	for {
		lt.curOffset = -1
		if classic && next >= 0 {
			lt.curOffset = next
		}
		data, ci, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			next = -1 << 62 // a record skipped: every offset after it is unknown
			continue        // truncated trailing packet while the file grows — skip, keep going
		}
		next += 16 + int64(ci.CaptureLength)
		pkt := packetOf(data, linkType, rawLinkType)
		if pkt == nil {
			continue
		}
		netLayer := pkt.NetworkLayer()
		if netLayer == nil {
			continue
		}
		if tcpLayer := pkt.Layer(gplayers.LayerTypeTCP); tcpLayer != nil {
			// Carry the packet's capture time to ReassembledSG so flows are timed from
			// capture, not from when the (possibly much later) decode runs.
			asm.AssembleWithContext(netLayer.NetworkFlow(), tcpLayer.(*gplayers.TCP), assemblerCtx{ci.Timestamp})
		} else if udpLayer := pkt.Layer(gplayers.LayerTypeUDP); udpLayer != nil {
			lt.handleUDP(netLayer.NetworkFlow(), udpLayer.(*gplayers.UDP), ci.Timestamp)
		}
	}
	asm.FlushAll() // TCP only: closes each tcpStream via ReassemblyComplete
	for _, st := range lt.quic {
		st.sess.close() // QUIC has no assembler to flush it, so end each connection here
	}
	// The per-connection parser goroutines drain and emit their final flows after close()
	// EOFs their byte streams; wait for them so every flow is emitted before we return.
	// A finite-capture caller (persistence on close, DecodeNative batch import)
	// relies on this — without it the last exchange can still be in flight at return.
	lt.wg.Wait()
	// Only now is it known which HTTP-classified connections never yielded a request: their
	// parsers ran on until the byte streams closed.
	for _, p := range lt.unparsed {
		if p.flows.Load() == 0 {
			lt.reportUndecoded(p.conn)
		}
	}
	for _, c := range lt.udp {
		lt.reportUndecoded(c.record(c.id, "udp", c.client, c.server, UndecodedNotQUIC))
	}
	return nil
}

// undecoded reports a TCP connection that ended without a flow.
func (f *liveTCP) undecoded(s *tcpStream, reason, detail string) {
	f.reportUndecoded(s.undecodedRecord(reason, detail))
}

func (s *tcpStream) undecodedRecord(reason, detail string) *UndecodedConn {
	u := s.tally.record(s.connID, "tcp", s.clientAddr, net.JoinHostPort(s.serverHost, s.serverPort), reason)
	u.Detail = detail
	u.SNI = s.conn.SNI()
	if ch := s.conn.ClientHello(); ch != nil {
		u.JA4 = ch.JA4
	}
	return u
}

// pendingUnparsed is an HTTP-classified connection awaiting the verdict of its parsers:
// its record, ready to report, and the count of requests they produced. Held instead of
// the stream itself, which would keep every connection's buffers alive to the end.
type pendingUnparsed struct {
	conn  *UndecodedConn
	flows *atomic.Int32
}

// udpConv is a non-QUIC UDP conversation, tallied for the undecoded index.
type udpConv struct {
	connTally
	id, client, server string
}

// packetOf decodes one captured record by the capture's link type — unwrapping PKTAP and
// NFLOG, which gopacket does not — or returns nil for one it cannot.
func packetOf(data []byte, linkType gplayers.LinkType, rawLinkType uint32) gopacket.Packet {
	switch {
	case rawLinkType == linkTypePKTAP:
		innerLT, frame, ok := pktapPayload(data)
		if !ok {
			return nil
		}
		return gopacket.NewPacket(frame, innerLT, gopacket.Lazy)
	case linkType == linkTypeNFLOG:
		ipType, ip, ok := nflogIPPayload(data)
		if !ok {
			return nil
		}
		return gopacket.NewPacket(ip, ipType, gopacket.Lazy)
	default:
		return gopacket.NewPacket(data, linkType, gopacket.Lazy)
	}
}

// liveTCP is the gopacket StreamFactory: shared key-log + sinks for all connections.
type liveTCP struct {
	keylog       *tlsdecrypt.Keylog
	onFlow       func(*Flow, bool)
	onMsg        func(*Message)
	onUndecoded  func(*UndecodedConn)
	coarseCustom bool
	quic         map[string]*quicConnState // QUIC connections keyed by canonical UDP 4-tuple
	udp          map[string]*udpConv       // non-QUIC UDP conversations, same key

	// curOffset is the capture offset of the packet being processed, which a connection
	// first seen on it keeps as where to read it back from. Packet loop only.
	curOffset int64
	// unparsed are the connections classified as HTTP, to be checked once the parsers
	// drain for whether any request ever came out of them.
	unparsed []pendingUnparsed

	// Connection counter handed out by connID, in first-seen order. Needs no lock: New
	// and handleUDP both run on the single packet loop in LiveDecode (as the unlocked
	// quic map above already assumes).
	nextConn int

	// wg tracks the per-connection parser goroutines (HTTP/1.1, HTTP/2, WebSocket), spawned
	// via goParse, so LiveDecode can join them after FlushAll — guaranteeing every flow
	// is emitted before it returns.
	wg sync.WaitGroup
}

// goParse runs a per-connection parser goroutine tracked by wg. LiveDecode waits on wg
// before returning, so a finite-capture decode never returns while a parser is still
// draining a closed byte stream and about to emit its last flow.
func (f *liveTCP) goParse(fn func()) {
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		fn()
	}()
}

// skippedFate says what becomes of a connection the live decoder can't handle: nothing
// else decodes it on close (ADR-0009). The way back is a new session imported from the
// capture with tshark — which helps only where tshark can do what the live decoder could
// not (a version, suite or link type), never for a missing key-log secret, which tshark
// needs just the same; so it is offered conditionally. partialFate is for a loss *inside*
// a connection that is otherwise decoding — an HTTP/3 QPACK failure costs individual requests, and the
// inserts it waits on never reached the capture, so there is no way back to offer.
const (
	skippedFate = "dropped from the session (the live decode is authoritative and nothing " +
		"re-decodes it; if tshark can decode it, `trafficdeck import --engine tshark` of the " +
		"session's capture.pcap and key.log makes a new session from it)"
	partialFate = "the affected requests are missing from the session (the live decode is " +
		"authoritative and nothing re-decodes them)"
)

// connID assigns the next connection identifier, numbering in first-seen order the
// connections this decoder tracks. Requests sharing one id shared one connection, which is
// what makes HTTP/2 multiplexing legible in the viewer — that grouping is all the id
// promises. It is *not* interchangeable with the tcp.stream index the PDML path records
// under the same field: tshark numbers every TCP conversation in the capture, we number
// only the ones we follow (and share the counter with QUIC), so the two sequences diverge.
// Anything handing the id to Wireshark has to key on the connection's addresses instead.
func (f *liveTCP) connID() string {
	id := strconv.Itoa(f.nextConn)
	f.nextConn++
	return id
}

// quicConnState is one tracked QUIC connection: its HTTP/3 decoder + the address that
// initiated it (the client), so each datagram's direction can be determined.
type quicConnState struct {
	sess   *quicSession
	client string
}

// handleUDP routes a UDP datagram to its QUIC connection's HTTP/3 decoder, starting one
// when a datagram first looks like a QUIC client Initial. Non-QUIC UDP is ignored.
func (f *liveTCP) handleUDP(netFlow gopacket.Flow, udp *gplayers.UDP, ts time.Time) {
	payload := udp.Payload
	if len(payload) < 5 {
		return // too short for QUIC; tallied by nothing — a keepalive at most
	}
	src := net.JoinHostPort(netFlow.Src().String(), strconv.Itoa(int(udp.SrcPort)))
	dst := net.JoinHostPort(netFlow.Dst().String(), strconv.Itoa(int(udp.DstPort)))
	key := src + "|" + dst
	if src > dst {
		key = dst + "|" + src
	}
	st := f.quic[key]
	if st == nil {
		if !quicdecrypt.IsClientInitial(payload) {
			f.tallyUDP(key, src, dst, len(payload), ts) // not (the start of) an HTTP/3 connection
			return
		}
		st = &quicConnState{
			// "quic:" prefix as the PDML decode path uses, so a QUIC connection id can't be
			// mistaken for (or collide with) a TCP one.
			sess: newQUICSession(f, "quic:"+f.connID(),
				netFlow.Dst().String(), strconv.Itoa(int(udp.DstPort)), src),
			client: src,
		}
		st.sess.tally.start(f.curOffset, ts)
		f.quic[key] = st
	}
	st.sess.tally.add(src == st.client, len(payload), ts)
	st.sess.feed(src == st.client, payload, ts)
}

// tallyUDP counts a datagram of a non-QUIC UDP conversation for the undecoded index. The
// side that sent the first datagram seen is taken for the client.
func (f *liveTCP) tallyUDP(key, src, dst string, n int, ts time.Time) {
	c := f.udp[key]
	if c == nil {
		if len(f.udp) >= maxUDPTracked {
			return
		}
		c = &udpConv{id: "udp:" + strconv.Itoa(len(f.udp)), client: src, server: dst}
		c.start(f.curOffset, ts)
		f.udp[key] = c
	}
	c.add(src == c.client, n, ts)
}

func (f *liveTCP) New(netFlow, tcpFlow gopacket.Flow, _ *gplayers.TCP, _ reassembly.AssemblerContext) reassembly.Stream {
	// reassembly treats the first-seen packet's source as the client; with capture
	// starting at connection setup that's the real TLS client, so its peer is the server.
	s := &tcpStream{
		lt:         f,
		connID:     f.connID(),
		serverHost: netFlow.Dst().String(),
		serverPort: tcpFlow.Dst().String(),
		clientAddr: net.JoinHostPort(netFlow.Src().String(), tcpFlow.Src().String()),
	}
	s.conn = tlsdecrypt.NewConn(f.keylog, s.onApp)
	s.httpFlows = new(atomic.Int32)
	s.tally.start(f.curOffset, time.Time{})
	return s
}

// tcpStream is one reassembled TCP connection: its TLS decryptor, native protocol
// parser, or (only after native recognition fails) a protocol decoder session.
type tcpStream struct {
	transport                          transportClassifier
	lt                                 *liveTCP
	connID                             string // this connection's id; goes on every flow it carries
	serverHost, serverPort, clientAddr string
	conn                               *tlsdecrypt.Conn
	tally                              connTally     // for its UndecodedConn, should it need one
	httpFlows                          *atomic.Int32 // requests its HTTP parsers produced

	reset atomic.Bool // a TCP RST was seen (set on the packet loop, read by the HTTP parser)

	decided     bool // native handling or its custom/undecoded fallback has been selected
	matched     bool // a protocol decoder claimed it
	isHTTP      bool // decoding as HTTP/1.1
	isH2        bool // decoding as HTTP/2
	dropped     bool
	flowEmitted bool
	sess        decoders.Session
	decName     string // the decoder framing this stream; the row's Opcode, there being no
	//                    transport frame type on a raw TCP stream
	flow     *Flow
	httpSess *httpStream
	h2Sess   *h2Stream
	preBuf   []appChunk // decrypted bytes buffered until classification

	peek            peekAccumulator
	decErr          error
	customCoalescer turnCoalescer

	// HTTP CONNECT proxy tunnel: while inConnect, bytes are the plaintext handshake to the
	// proxy (buffered here until complete); after a 2xx the connection restarts decoding the
	// tunneled bytes underneath, and proxy is stamped on every flow the tunnel carries.
	// connectPending defers cleartext classification while a bounded initial prefix could
	// still complete a fragmented CONNECT request line.
	inConnect                 bool
	connReq, connResp         []byte
	connReqScan, connRespScan int
	connectLine               requestLineScan
	proxy                     *FlowProxy
	connectPending            bool
	connectPeek               []appChunk
	connectClient             []byte
	connectBytes              int

	// SOCKS proxy tunnel, the same idea in binary: non-nil while the handshake is being
	// parsed (see livesocks.go), cleared once the proxy grants the CONNECT and decoding
	// restarts on the tunnelled bytes.
	socks *socksHandshake

	// curTS is the capture time of the packet currently being processed, set on each
	// reassembled() call and read by the flow builders — so flows are timed from packet
	// capture, not wall-clock at decode. It travels with the bytes into the byteStreams
	// (see byteStream.WriteTS) because the HTTP/2 parsers run asynchronously.
	curTS time.Time
}

// Native handlers report recognition independently of whether they emit any flows.
// Only nativeNotRecognized permits a protocol decoder claim.
type nativeRecognition uint8

const (
	nativeNotRecognized nativeRecognition = iota
	nativeNeedMore
	nativeRecognized
)

// appChunk is one decrypted application record buffered before classification, with the
// capture time of the packet it came from so the replay after classification times each
// chunk correctly (the buffered chunks may span several packets).
type appChunk struct {
	fromClient bool
	data       []byte
	ts         time.Time
}

func (s *tcpStream) Accept(tcp *gplayers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection,
	_ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	*start = true // accept even if the SYN wasn't captured
	if tcp.RST {
		s.reset.Store(true) // a reset explains a request left without a response
	}
	return true
}

func (s *tcpStream) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if s.dropped {
		return
	}
	dir, _, _, _ := sg.Info()
	n, _ := sg.Lengths()
	if n == 0 {
		return
	}
	s.tally.add(dir == reassembly.TCPDirClientToServer, n, ac.GetCaptureInfo().Timestamp)
	s.reassembled(dir == reassembly.TCPDirClientToServer, sg.Fetch(n), ac.GetCaptureInfo().Timestamp)
}

// reassembled routes one direction's reassembled bytes, captured at ts. Split from
// ReassembledSG so the classification and CONNECT-tunnel logic can be driven directly in
// tests. ts is stashed on the stream (curTS) so the flow builders and the byteStreams the
// async parsers read time each message from packet capture rather than decode wall-clock.
func (s *tcpStream) reassembled(fromClient bool, data []byte, ts time.Time) {
	if s.dropped || len(data) == 0 {
		return
	}
	s.curTS = ts
	if s.inConnect {
		s.feedConnect(fromClient, data)
		return
	}
	if s.socks != nil {
		s.feedSocks(fromClient, data)
		return
	}
	s.routeData(fromClient, data, s.proxy == nil)
}

// route classifies transport (TLS vs plaintext) and dispatches bytes without checking for
// top-level proxy handshakes. Used when restarting inside an established proxy tunnel or
// after abandoning a SOCKS lookalike.
func (s *tcpStream) route(fromClient bool, data []byte) {
	s.routeData(fromClient, data, false)
}

func (s *tcpStream) routeData(fromClient bool, data []byte, detectProxy bool) {
	if s.dropped || len(data) == 0 {
		return
	}
	if s.connectPending {
		s.feedConnectPeek(fromClient, data)
		return
	}
	if s.transport.kind == transportPending {
		earlier := s.transport.feed(appChunk{fromClient, data, s.curTS})
		if s.transport.kind == transportPending {
			return
		}
		if detectProxy && fromClient && s.transport.kind == transportClear && len(earlier) == 0 {
			switch s.connectLine.recognizeConnect(data[:min(len(data), maxConnectPeek)]) {
			case nativeRecognized:
				s.inConnect = true
				s.feedConnect(true, data)
				return
			case nativeNeedMore:
				if len(data) < maxConnectPeek {
					s.connectPending = true
					s.feedConnectPeek(true, data)
					return
				}
			}
			if v := looksLikeSocks(data); v != 0 {
				s.socks = newSocksHandshake(v)
				s.feedSocks(true, data)
				return
			}
		}
		s.replayTransport(earlier)
	}
	s.dispatchTransport(fromClient, data)
}

// Limit speculative proxy buffering separately from ordinary HTTP request targets.
const maxConnectPeek = 512

func (s *tcpStream) feedConnectPeek(fromClient bool, data []byte) {
	remaining := maxConnectPeek - s.connectBytes
	result := nativeNeedMore
	if fromClient {
		s.connectClient = append(s.connectClient, data[:min(len(data), remaining)]...)
		result = s.connectLine.recognizeConnect(s.connectClient)
	}
	if result == nativeNeedMore && len(data) < remaining {
		cp := append([]byte(nil), data...)
		s.connectPeek = append(s.connectPeek, appChunk{fromClient, cp, s.curTS})
		s.connectBytes += len(cp)
		return
	}
	s.connectPeek = append(s.connectPeek, appChunk{fromClient, data, s.curTS})
	if result == nativeRecognized {
		chunks := s.connectPeek
		s.clearConnectPeek()
		s.inConnect = true
		cur := s.curTS
		for _, c := range chunks {
			if s.dropped {
				break
			}
			s.curTS = c.ts
			if s.inConnect {
				s.feedConnect(c.fromClient, c.data)
			} else {
				s.route(c.fromClient, c.data)
			}
		}
		s.curTS = cur
	} else {
		s.flushConnectPeek()
	}
}

func (s *tcpStream) flushConnectPeek() {
	if !s.connectPending {
		return
	}
	chunks := s.connectPeek
	s.clearConnectPeek()
	s.replayTransport(chunks)
}

func (s *tcpStream) clearConnectPeek() {
	s.connectPending = false
	s.connectPeek = nil
	s.connectClient = nil
	s.connectLine = requestLineScan{}
	s.connectBytes = 0
}

func (s *tcpStream) replayTransport(buffered []appChunk) {
	cur := s.curTS
	for _, c := range buffered {
		if s.dropped {
			break
		}
		s.curTS = c.ts
		s.dispatchTransport(c.fromClient, c.data)
	}
	s.curTS = cur
}

func (s *tcpStream) resetSniff() {
	s.transport = transportClassifier{}
	s.clearConnectPeek()
	s.decided = false
	s.preBuf = nil
	s.peek.reset()
}

func (s *tcpStream) dispatchTransport(fromClient bool, data []byte) {
	if s.dropped || len(data) == 0 {
		return
	}
	if s.transport.kind == transportMidstreamTLS {
		return
	}
	if s.transport.kind == transportClear {
		s.onApp(fromClient, data)
		return
	}
	s.conn.Feed(fromClient, data)
	if s.conn.Unsupported() {
		// A TLS connection we recognized but can't decrypt live (e.g. 3DES/RC4). Surface it
		// with what becomes of it (skippedFate).
		log.Printf("live decode: not decoding %s (%s) live: %s — %s",
			hostLabel(s.conn.SNI(), s.serverHost), s.serverHost, s.conn.UnsupportedReason(),
			skippedFate)
		s.dropped = true
	}
}

var crlfcrlf = []byte("\r\n\r\n")

// maxConnectHeader bounds the proxy-CONNECT handshake buffers (connReq/connResp). Real
// CONNECT request and response headers are well under this; it exists only so a peer that
// never sends the header terminator cannot grow a per-connection buffer without limit.
// Past it the stream is not a CONNECT handshake we can parse, and is dropped.
const maxConnectHeader = 64 << 10

// Keep the delimiter overlap between fragments. Once found, the cursor stays
// on the delimiter while the other half of the exchange catches up.
func connectHeaderEnd(b []byte, cursor *int) int {
	if i := bytes.Index(b[*cursor:], crlfcrlf); i >= 0 {
		*cursor += i
		return *cursor
	}
	*cursor = max(0, len(b)-len(crlfcrlf)+1)
	return -1
}

// feedConnect buffers a proxy CONNECT handshake until both the request and the proxy's
// response headers are complete, emits a flow for the CONNECT (with the proxy attached),
// and on a 2xx restarts decoding of the tunnelled bytes underneath as a fresh connection to
// the real target — so requests and WebSocket frames inside the tunnel decode like a direct
// connection. A non-2xx (e.g. a 407 that a second CONNECT with credentials follows) keeps
// this phase open for the next handshake on the same connection.
func (s *tcpStream) feedConnect(fromClient bool, data []byte) {
	if fromClient {
		s.connReq = append(s.connReq, data...)
	} else {
		s.connResp = append(s.connResp, data...)
	}
	if len(s.connReq) > maxConnectHeader || len(s.connResp) > maxConnectHeader {
		s.dropped = true
		s.connReq, s.connResp = nil, nil
		return
	}
	for s.inConnect {
		reqEnd := connectHeaderEnd(s.connReq, &s.connReqScan)
		if reqEnd < 0 {
			return // the CONNECT request header hasn't fully arrived
		}
		respEnd := connectHeaderEnd(s.connResp, &s.connRespScan)
		if respEnd < 0 {
			return // the proxy hasn't answered yet
		}
		s.connReqScan, s.connRespScan = 0, 0
		reqHead, respHead := s.connReq[:reqEnd+4], s.connResp[:respEnd+4]
		leftClient := append([]byte(nil), s.connReq[reqEnd+4:]...)
		leftServer := append([]byte(nil), s.connResp[respEnd+4:]...)

		target, headers, ua := parseConnect(reqHead)
		status := parseStatusCode(respHead)

		// The connection's peer is the proxy; the CONNECT target is the real destination.
		p := &FlowProxy{Addr: net.JoinHostPort(s.serverHost, s.serverPort), Type: "http"}
		p.Username, p.Password = parseProxyAuth(headers)
		s.proxy = p

		cf := s.newHTTPFlow() // stamps s.proxy; DstAddr is still the proxy here
		cf.TSUnixMicros = tsMicros(s.curTS)
		cf.Method = "CONNECT"
		cf.Authority = target
		cf.RequestHeaders = headers
		cf.UserAgent = ua
		cf.Status = uint32(status)
		cf.BodyDone = true // a CONNECT exchange carries no body
		s.lt.onFlow(cf, true)
		s.lt.onFlow(cf, false)

		if status >= 200 && status < 300 {
			// Tunnel established: everything after is a fresh connection to the real target.
			s.inConnect = false
			if host, port, err := net.SplitHostPort(target); err == nil {
				s.serverHost, s.serverPort = host, port
			}
			s.resetSniff()
			s.connReq, s.connResp = nil, nil
			s.route(true, leftClient)  // the tunnelled client bytes (typically a TLS ClientHello)
			s.route(false, leftServer) // and any server bytes already past the response header
			return
		}
		// Not established. Another CONNECT may follow on this connection; keep the leftovers
		// and try to parse the next handshake from what's already buffered.
		s.connReq, s.connResp = leftClient, leftServer
	}
}

var connectPrefix = []byte("CONNECT ")

func (r *requestLineScan) recognizeConnect(b []byte) nativeRecognition {
	if len(b) == 0 {
		return nativeNeedMore
	}
	if len(b) < len(connectPrefix) {
		if bytes.HasPrefix(connectPrefix, b) {
			return nativeNeedMore
		}
		return nativeNotRecognized
	}
	if !bytes.HasPrefix(b, connectPrefix) {
		return nativeNotRecognized
	}
	return r.request(b)
}

// parseStatusCode reads the numeric status from an HTTP status line ("HTTP/1.1 200 …").
func parseStatusCode(head []byte) int {
	line := head
	if i := bytes.IndexByte(head, '\n'); i >= 0 {
		line = head[:i]
	}
	f := bytes.Fields(line)
	if len(f) < 2 {
		return 0
	}
	code, _ := strconv.Atoi(string(f[1]))
	return code
}

func (s *tcpStream) ReassemblyComplete(_ reassembly.AssemblerContext) bool {
	s.replayTransport(s.transport.finish())
	s.flushConnectPeek()
	if !s.decided && len(s.preBuf) > 0 {
		s.releasePeek()
	}
	s.flushCustom()
	if s.sess != nil {
		if err := s.sess.Close(); err != nil && s.decErr == nil {
			s.decErr = err
		}
	}
	if s.matched && s.flow != nil && !s.flowEmitted {
		if s.decErr != nil {
			s.flow.Error = decoderError(s.decName, s.decErr)
		}
		// Keep claimed streams queryable even when a decoder closes cleanly with an
		// incomplete frame and zero emitted Messages (ADR-0016).
		s.lt.onFlow(s.flow, true)
		s.flowEmitted = true
	}
	if s.decErr != nil {
		s.flow.Error = decoderError(s.decName, s.decErr)
		s.lt.undecoded(s, UndecodedDecoderFailed, s.flow.Error)
	}
	if s.httpSess != nil {
		s.httpSess.close() // EOF the HTTP parser goroutines so they drain + exit
	}
	if s.h2Sess != nil {
		s.h2Sess.close()
	}
	// A custom-protocol connection's flow carries the raw streams as its bodies, so they
	// are done when the connection is. A reset is a hard drop — record it too. HTTP/1.1 is
	// annotated in its own parser; h2 uses RST_STREAM/GOAWAY.
	if s.flowEmitted && s.flow != nil {
		if s.reset.Load() && s.flow.Error == "" {
			s.flow.Error = "connection reset (TCP RST)"
		}
		s.flow.BodyDone = true
		s.lt.onFlow(s.flow, false)
	}
	// A TLS connection that yielded no application bytes. Flag it when that is a gap —
	// the handshake is missing from the capture, or the key-log never got its secret — and
	// say what becomes of it. A completed, keyed handshake with nothing after it is no gap:
	// the client never sent a request (a browser's preconnect, or one it closed unused), so
	// it is not logged as a drop.
	if s.transport.kind == transportTLS && !s.dropped && !s.decided && !s.conn.Unsupported() {
		if why := undecodedReason(s.conn); why != "" {
			log.Printf("live decode: %s (%s) not decoded live: %s — %s",
				hostLabel(s.conn.SNI(), s.serverHost), s.serverHost, why, skippedFate)
			reason, detail := UndecodedNoKey, ""
			if !s.conn.HelloSeen() || !s.conn.ClientPostHello() {
				reason = UndecodedHandshake
				if s.conn.HelloSeen() {
					detail = "client closed connection before TLS handshake completed"
				}
			}
			s.lt.undecoded(s, reason, detail)
		}
	}
	if s.dropped && s.conn.Unsupported() {
		s.lt.undecoded(s, UndecodedUnsupported, s.conn.UnsupportedReason())
	}
	if s.transport.kind == transportMidstreamTLS {
		s.lt.undecoded(s, UndecodedHandshake, "TLS records with no handshake: the connection began before the capture")
	} else if s.decided && !s.matched && !s.isHTTP && !s.isH2 {
		s.lt.undecoded(s, UndecodedUnparsed, "")
	}
	if s.isHTTP && !s.isH2 && !s.matched {
		// Recognition is not successful flow decoding. Wait for native HTTP parsing
		// to drain before indexing a recognized connection with no request.
		if s.httpFlows != nil {
			rec := s.undecodedRecord(UndecodedUnparsed, "")
			s.lt.unparsed = append(s.lt.unparsed, pendingUnparsed{rec, s.httpFlows})
		}
	}
	return true
}

// undecodedReason says why a TLS connection produced no application bytes, or "" when it
// had none to produce (a completed handshake whose secret is in the key-log).
func undecodedReason(c *tlsdecrypt.Conn) string {
	switch {
	case !c.HelloSeen():
		return "its TLS handshake did not complete in the capture"
	case !c.ClientPostHello():
		return "client closed connection before TLS handshake completed"
	case !c.Keyed():
		return "no TLS key-log secret for its handshake"
	}
	return ""
}

// hostLabel prefers the SNI for identifying a connection, falling back to the server host.
func hostLabel(sni, host string) string {
	if sni != "" {
		return sni
	}
	return host
}

// peekAccumulator maintains a bounded client/server prefix window shared by live and
// batch native-recognition paths.
type peekAccumulator struct {
	line   requestLineScan
	client []byte
	server []byte
}

func (p *peekAccumulator) append(fromClient bool, data []byte) []byte {
	n := min(len(data), decoders.MaxPeek-p.total())
	if n <= 0 {
		return nil
	}
	chunk := data[:n]
	if fromClient {
		p.client = append(p.client, chunk...)
	} else {
		p.server = append(p.server, chunk...)
	}
	return chunk
}

func (p *peekAccumulator) total() int {
	return len(p.client) + len(p.server)
}

func (p *peekAccumulator) reset() {
	*p = peekAccumulator{}
}

// onApp receives plaintext after transport/TLS handling. Both directions must pass
// native recognition before custom matching; fragmented native prefixes stay buffered.
func (s *tcpStream) onApp(fromClient bool, plain []byte) {
	if s.dropped {
		return
	}
	if !s.decided {
		// Only the peek is held; a large decrypted record must not grow this window.
		held := s.peek.append(fromClient, plain)
		if len(held) > 0 {
			s.preBuf = append(s.preBuf, appChunk{fromClient, append([]byte(nil), held...), s.curTS})
		}
		result := s.offerNative(s.peek.client)
		if holdNativePeek(result, fromClient, len(s.peek.client), s.peek.total()) {
			return
		}
		s.releasePeek()
		if len(held) < len(plain) {
			s.dispatch(fromClient, plain[len(held):])
		}
		return
	}
	s.dispatch(fromClient, plain)
}

func (s *tcpStream) releasePeek() {
	cur := s.curTS
	if len(s.preBuf) > 0 {
		s.curTS = s.preBuf[0].ts
	}
	if !s.decided {
		s.classify(s.peek.client)
	}
	buffered := s.preBuf
	s.preBuf = nil
	s.peek.reset()
	for _, c := range buffered {
		s.curTS = c.ts
		s.dispatch(c.fromClient, c.data)
	}
	s.curTS = cur
}

type nativeProto uint8

const (
	nativeProtoNone nativeProto = iota
	nativeProtoHTTP1
	nativeProtoHTTP2
)

// recognizeNative applies the shared HTTP/2-before-HTTP/1 recognition policy.
func (p *peekAccumulator) recognizeNative(client []byte) (nativeProto, nativeRecognition) {
	h2 := recognizeHTTP2(client, p.server)
	if h2 == nativeRecognized {
		return nativeProtoHTTP2, nativeRecognized
	}
	h1 := p.line.recognizeHTTP1(client, p.server)
	if h1 == nativeRecognized {
		return nativeProtoHTTP1, nativeRecognized
	}
	if h1 == nativeNeedMore || h2 == nativeNeedMore {
		return nativeProtoNone, nativeNeedMore
	}
	return nativeProtoNone, nativeNotRecognized
}

// holdNativePeek reports whether the classifier should buffer more bytes before deciding
// between native HTTP framing and custom protocol decoders.
func holdNativePeek(result nativeRecognition, fromClient bool, clientLen, totalLen int) bool {
	return result != nativeRecognized && totalLen < decoders.MaxPeek &&
		(result == nativeNeedMore || (fromClient && clientLen < PeekBytes()))
}

// Native handlers own recognition. A claim is permanent even if the parser later
// fails or emits no flows; only an explicit rejection permits custom matching.
func (s *tcpStream) offerNative(firstClient []byte) nativeRecognition {
	proto, result := s.peek.recognizeNative(firstClient)
	switch proto {
	case nativeProtoHTTP2:
		s.decided, s.isH2 = true, true
		s.h2Sess = newH2Stream(s)
	case nativeProtoHTTP1:
		s.decided, s.isHTTP = true, true
		s.httpSess = newHTTPStream(s)
	}
	return result
}

func (s *tcpStream) endpoint() tcpEndpoint {
	return tcpEndpoint{
		sni:        s.conn.SNI(),
		serverHost: s.serverHost,
		serverPort: s.serverPort,
		clientAddr: s.clientAddr,
	}
}

func (s *tcpStream) classify(firstClient []byte) {
	result := s.offerNative(firstClient)
	s.decided = true
	// EOF or the peek limit can end an unresolved native prefix. It remains
	// undecoded, rather than being offered to a custom hostname rule.
	if result != nativeNotRecognized {
		return
	}
	ep := s.endpoint()
	meta := packetTCPConnMeta(ep)
	meta.FirstClientBytes = firstClient
	if dec, sess, decErr := OpenTCPSession(meta); dec != nil {
		s.sess, s.decName, s.decErr = sess, dec.Name(), decErr
		s.flow = customFlowMeta(ep, dec.Name())
		s.flow.ConnectionID = s.connID
		s.flow.Proxy = s.proxy // a custom protocol tunnelled through a CONNECT proxy
		// Time the connection from the packet that opened it, falling back to wall-clock
		// only when the bytes carried no capture time (a test, or the untimed path).
		s.flow.TSUnixMicros = tsMicros(s.curTS)
		s.flow.TLSDecrypted = s.transport.kind == transportTLS
		s.applyTLSFingerprint(s.flow)
		s.matched = true
		log.Printf("live decode: matched %s decoder for %s (%s)", dec.Name(), s.conn.SNI(), s.serverHost)
		return
	}
}

func (s *tcpStream) dispatch(fromClient bool, plain []byte) {
	switch {
	case s.matched:
		s.feedCustom(fromClient, plain)
	case s.isHTTP:
		s.httpSess.feed(fromClient, plain)
	case s.isH2:
		s.h2Sess.feed(fromClient, plain)
	}
}

// feedCustom frames decrypted bytes into messages via a protocol decoder and publishes
// them like the WebSocket live path. The raw (undecoded) directional streams are kept on
// the flow's request/response body so the original bytes remain queryable.
func (s *tcpStream) feedCustom(fromClient bool, plain []byte) {
	s.flow.AppendBody(fromClient, plain)
	if !fromClient {
		// A raw/custom connection has no request→response boundary and lives for a long
		// time, so stop the viewer's stopwatch at the first server byte (time-to-first-byte)
		// instead of ticking for the connection's whole lifetime. Re-emit so it propagates.
		if s.flow.DurationMicros == 0 {
			s.flow.DurationMicros = uint64(max(tsMicros(s.curTS)-s.flow.TSUnixMicros, 0))
			if s.flowEmitted {
				s.lt.onFlow(s.flow, false)
			}
		}
	}
	turn := decoders.Turn{FromClient: fromClient, Data: plain, TSUnixMicros: tsMicros(s.curTS)}
	if s.lt.coarseCustom {
		s.customCoalescer.add(turn, s.feedCustomTurn)
		return
	}
	s.feedCustomTurn(turn)
}

func (s *tcpStream) flushCustom() {
	s.customCoalescer.flush(s.feedCustomTurn)
}

func (s *tcpStream) feedCustomTurn(turn decoders.Turn) {
	if s.decErr != nil {
		return
	}
	msgs, err := s.sess.Feed(turn, "")
	if err != nil {
		s.decErr = err
		s.flow.Error = decoderError(s.decName, err)
		_ = s.sess.Close()
		s.sess = nil
		if !s.flowEmitted {
			s.lt.onFlow(s.flow, true)
			s.flowEmitted = true
		}
	}
	for _, msg := range msgs {
		if !s.flowEmitted {
			s.lt.onFlow(s.flow, true)
			s.flowEmitted = true
			log.Printf("live decode: %s first frame on %s (%d bytes)", s.flow.Protocol, s.conn.SNI(), len(msg.Payload))
		}
		s.flow.MessageCount++
		s.lt.onMsg(DecodedTCPMessage(s.flow.ID, s.decName, msg))
		s.lt.onFlow(s.flow, false) // refresh the row's ⇅ count
	}
}

// nflogIPPayload extracts the inner IP packet from one LINKTYPE_NFLOG record. The
// record is a 4-byte header (family, version, resource_id) followed by little-endian
// TLVs (length incl. header, type), 4-byte aligned; NFULA_PAYLOAD (type 9) carries the
// captured IP packet. family selects IPv4 (AF_INET=2) or IPv6 (AF_INET6=10).
func nflogIPPayload(data []byte) (gopacket.LayerType, []byte, bool) {
	if len(data) < 4 {
		return 0, nil, false
	}
	family := data[0]
	for off := 4; off+4 <= len(data); {
		l := int(binary.LittleEndian.Uint16(data[off : off+2]))
		typ := binary.LittleEndian.Uint16(data[off+2 : off+4])
		if l < 4 || off+l > len(data) {
			break
		}
		if typ == 9 { // NFULA_PAYLOAD
			payload := data[off+4 : off+l]
			switch family {
			case 2: // AF_INET
				return gplayers.LayerTypeIPv4, payload, true
			case 10: // AF_INET6
				return gplayers.LayerTypeIPv6, payload, true
			default:
				return 0, nil, false
			}
		}
		off += (l + 3) &^ 3 // advance to the next 4-byte-aligned TLV
	}
	return 0, nil, false
}

// pktapPayload strips Apple's pktap_header from one LINKTYPE_PKTAP record, returning the
// link type and bytes of the real frame behind it.
//
// The header carries the per-packet metadata the capture filtered on (the owning pid and
// process name, the interface, the service class) and is versioned by length rather than
// by a version field: pth_length (offset 0) says how far to skip, so a header that grew in
// a later macOS is handled by skipping further. pth_dlt (offset 8) is the DLT of the frame
// that follows — DLT_EN10MB off a NIC, DLT_NULL on loopback — which gopacket decodes
// natively once it's told which. All fields are host-order, and the capture is written on
// the machine that reads it here, so little-endian holds for every Mac this runs on.
func pktapPayload(data []byte) (gplayers.LinkType, []byte, bool) {
	const minHeader = 12 // through pth_dlt, the two fields we read
	if len(data) < minHeader {
		return 0, nil, false
	}
	hdrLen := binary.LittleEndian.Uint32(data[0:4])
	dlt := binary.LittleEndian.Uint32(data[8:12])
	if hdrLen < minHeader || uint64(hdrLen) > uint64(len(data)) {
		return 0, nil, false // truncated or nonsense header — drop rather than misparse
	}
	return gplayers.LinkType(dlt), data[hdrLen:], true
}
