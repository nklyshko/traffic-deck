// Command gateway is the TrafficDeck gateway entry point.
//
//	gateway [run]                                      run the gateway with a foreground viewer
//	gateway serve                                      run the gRPC server
//	gateway import --pcap f [--keylog f] [--label s] [--engine tshark|native]  import a capture
//	gateway export <session-id> [-o file.tar.gz]       export a session bundle
//	gateway import-session <file> [--new-id] [--label s] import a session bundle
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/nklyshko/traffic-deck/gateway/internal/admin"
	"github.com/nklyshko/traffic-deck/gateway/internal/decoderworkspace"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/nklyshko/traffic-deck/gateway/internal/bundle"
	"github.com/nklyshko/traffic-deck/gateway/internal/config"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/importer"
	"github.com/nklyshko/traffic-deck/gateway/internal/install"
	"github.com/nklyshko/traffic-deck/gateway/internal/logging"
	"github.com/nklyshko/traffic-deck/gateway/internal/objstore"
	"github.com/nklyshko/traffic-deck/gateway/internal/server"
	"github.com/nklyshko/traffic-deck/gateway/internal/store"
	"github.com/nklyshko/traffic-deck/gateway/internal/supervisor"
	"github.com/nklyshko/traffic-deck/gateway/internal/tlsfp"
)

// Sources and services share this budget; canceled recording handlers get a fresh
// budget before their dependencies can be closed (ADR-0019).
const shutdownTimeout = 3 * time.Minute

// gracefulStopTimeout bounds how long `serve` lets in-flight RPCs finish on shutdown
// before forcing connections closed. Follow streams never finish on their own, so this is
// what makes SIGTERM end a gateway with a viewer attached.
const gracefulStopTimeout = 10 * time.Second

// shutdownSignals have to reach the teardown rather than the Go runtime's default action,
// which is to kill the process where it stands — leaving every capture source, module
// process and the MCP server running with no parent, detached from the terminal (they are
// spawned in their own session, see supervisor.detachedProcAttr) and so immune to anything
// the shell would have sent them.
//
// SIGHUP is here for closing the terminal, which is otherwise exactly that case.
var shutdownSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}

// stopViewerOnSignal waits for the first shutdown signal and passes it on to the foreground
// viewer, whose exit is what releases the teardown.
//
// Forwarding matters only for a signal aimed at this process alone: a Ctrl-C reaches the
// whole foreground group, so the viewer has already been told and `stop` is a no-op on a
// process that is on its way out. A SIGTERM or SIGHUP has not.
//
// The handlers are reset first, so a *second* signal takes the default action and kills us.
// A teardown that has wedged must still be escapable — even though escaping it is what
// leaves processes behind, which is the whole problem this function exists to avoid.
func stopViewerOnSignal(sig <-chan os.Signal, stop func() error) {
	s, ok := <-sig
	if !ok {
		return
	}
	signal.Reset(shutdownSignals...)
	log.Printf("got %s — stopping the viewer, then shutting down (signal again to force)", s)
	if err := stop(); err != nil {
		log.Printf("stopping the viewer: %v", err) // already gone, most likely
	}
}

// shutdownStep runs one teardown step, narrating it: what is starting, a tick while it is
// still going, and how long it took. Reports whether it finished before the deadline.
//
// The narration is the point as much as the bound. Teardown can legitimately take a while
// — a capture source closing its session, a batch decode on close — and in silence that is
// indistinguishable from a hang, which is what it looked like.
func shutdownStep(name string, deadline time.Time, fn func()) bool {
	if time.Now().After(deadline) {
		log.Printf("shutdown: skipping %s — out of time", name)
		return false
	}
	log.Printf("shutdown: %s…", name)
	start := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	timeout := time.NewTimer(time.Until(deadline))
	defer timeout.Stop()
	for {
		select {
		case <-done:
			log.Printf("shutdown: %s done in %s", name, time.Since(start).Round(time.Millisecond))
			return true
		case <-tick.C:
			log.Printf("shutdown: still %s — %s elapsed, %s left before giving up",
				name, time.Since(start).Round(time.Second), time.Until(deadline).Round(time.Second))
		case <-timeout.C:
			log.Printf("shutdown: %s did not finish in time; moving on", name)
			return false
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		runFused() // no args: gateway in-process + the TUI in the foreground (ADR-0010)
		return
	}
	switch os.Args[1] {
	case "run":
		runFused()
	case "serve":
		serve()
	case "version":
		printVersion()
	case "sdk":
		runSDK(os.Args[2:])
	case "decoders":
		runDecoders(os.Args[2:])
	case "pktap":
		runPktap(os.Args[2:])
	case "import":
		importCapture(os.Args[2:])
	case "export":
		exportSession(os.Args[2:])
	case "import-session":
		importSession(os.Args[2:])
	default:
		usage()
	}
}

func printVersion() {
	if prefix := install.Prefix(); prefix != "" {
		info, err := install.Read()
		if err != nil {
			log.Fatalf("reading the install record: %v", err)
		}
		fmt.Printf("trafficdeck %s\ninstalled %s in %s from %s\n",
			install.Version(), info.Date, prefix, info.SourceDir)
		return
	}
	fmt.Printf("trafficdeck %s\ndev build, checkout %s\n", install.Version(), install.Checkout())
}

// runPktap runs the macOS per-process capture tool, which the gateway cannot spawn: it needs
// sudo, and spawned sources have no terminal to prompt on. With no args it serves the RPC
// source the gateway dials, finding its address and asking for sudo itself, so that is the
// whole setup after install-pktap. Args pass through as they would to capture-pktap.sh:
// `serve …` serves with flags, anything else is one capture.
func runPktap(args []string) {
	argv := install.Resolve("TRAFFICDECK_SOURCE_PKTAP", "trafficdeck-capture-pktap", func() []string {
		if root := install.Checkout(); root != "" {
			return []string{filepath.Join(root, "capture", "capture-pktap.sh")}
		}
		return nil
	})
	if argv == nil {
		log.Fatal("pktap is not installed (it is macOS-only; `make install` includes it there)")
	}
	bin, err := exec.LookPath(argv[0])
	if err != nil {
		log.Fatal(err)
	}
	if len(args) == 0 {
		args = []string{"serve"}
	}
	log.Fatal(syscall.Exec(bin, append(argv, args...), os.Environ()))
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: trafficdeck [run|serve|version|pktap|import|export|import-session|decoders|sdk] [flags]")
	fmt.Fprintln(os.Stderr, "  (no command)  run the gateway and the TUI together")
	fmt.Fprintln(os.Stderr, "                (GATEWAY_VIEWER=tui|web|<module>|<command>|none picks the foreground viewer)")
	os.Exit(2)
}

// configureFingerprints points the TLS-fingerprint classifier at the user's directory
// (default $TRAFFIC_DECK_HOME/fingerprints) on top of the compiled-in builtin set, and
// routes load errors (malformed rows/files) to the gateway log instead of failing.
func configureFingerprints(cfg config.Config) {
	tlsfp.LogErrors = func(errs []error) {
		for _, err := range errs {
			log.Printf("tlsfp: %v", err)
		}
	}
	tlsfp.Configure(cfg.FingerprintsDir)
	if cfg.FingerprintsDir != "" {
		log.Printf("TLS fingerprints: builtin + %s", cfg.FingerprintsDir)
	}
}

func openDeps(ctx context.Context, cfg config.Config) (objstore.Store, *store.Store) {
	if cfg.DataRoot == "" {
		log.Fatal("no data root: this binary is neither installed nor inside a checkout " +
			"(`go run`, or a copied binary), so set DATA_ROOT to say which catalog it uses")
	}
	obj, err := objstore.NewFSStore(cfg.DataRoot)
	if err != nil {
		log.Fatalf("objstore: %v", err)
	}
	st, err := store.Open(ctx, cfg.DataRoot)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	return obj, st
}

// startMCP brings the MCP server up at launch (GATEWAY_MCP, on by default) so an agent
// client can attach without anyone toggling it in the TUI first. Not having it installed is
// not a failure — DefaultServices omits a service it can't locate — so that case says what's
// missing and how to turn the attempt off, rather than logging an error every launch.
func startMCP(cfg config.Config, services *supervisor.Services) {
	if !cfg.StartMCP {
		return
	}
	_, err := services.Start("mcp")
	switch {
	case errors.Is(err, supervisor.ErrServiceNotFound):
		hint := "`uv` with the repo's mcp/ dir, a trafficdeck-mcp on PATH, or TRAFFICDECK_SERVICE_MCP"
		if install.Prefix() != "" {
			hint = "the mcp component in this install, or TRAFFICDECK_SERVICE_MCP"
		}
		log.Printf("MCP server not started: no launcher found (needs %s); set GATEWAY_MCP=off to skip this", hint)
	case err != nil:
		log.Printf("auto-start mcp: %v", err)
	}
}

func ownHome() (func(*supervisor.DecoderHost), func(), func()) {
	var current atomic.Pointer[decoderworkspace.Manager]
	stop, unlock, err := admin.Listen(config.Home(), func() admin.Handler {
		if m := current.Load(); m != nil {
			return m
		}
		return nil
	})
	if err != nil {
		log.Fatalf("Gateway ownership: %v", err)
	}
	return func(h *supervisor.DecoderHost) { current.Store(decoderworkspace.NewManager(h.Workspace(), h)) }, stop, unlock
}

func serve() {
	ctx := context.Background()
	cfg := config.Load()
	logging.Setup(cfg) // tee logs to stderr + a rolling file (default on)
	configureFingerprints(cfg)
	ready, stop, unlock := ownHome()
	defer unlock()
	obj, st := openDeps(ctx, cfg)
	defer st.Close()

	lis, err := net.Listen("tcp", cfg.GatewayAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", cfg.GatewayAddr, err)
	}
	s := newGRPCServer()
	decoderHost := startDecoderHost(ctx)
	defer decoderHost.Close()
	ready(decoderHost)
	defer stop()
	sources, services := server.Register(s, st, obj, cfg.TsharkPath, cfg.GatewayAddr, cfg.LiveDecode, cfg.TsharkVerify, cfg.UpdateCheck, decoderHost)
	startMCP(cfg, services)
	// Reap spawned capture-source and service processes (and their groups) on shutdown, so a
	// browser, emulator, or MCP server they started doesn't linger after the gateway stops.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, shutdownSignals...)
	// Serve returns as soon as the listener closes, which can be before the handlers it
	// cancelled have returned; the deferred st.Close must wait for the whole teardown.
	tornDown := make(chan struct{})
	go func() {
		defer close(tornDown)
		<-sig
		// A second signal takes the default action, so a wedged teardown stays escapable.
		signal.Reset(shutdownSignals...)
		log.Println("shutting down: reaping capture sources and services (signal again to force)")
		deadline := time.Now().Add(shutdownTimeout)
		shutdownStep("stopping capture sources", deadline, sources.Close)
		shutdownStep("stopping services", deadline, services.Close)
		// Serve does not return until GracefulStop finishes, and GracefulStop waits for every
		// in-flight RPC — a viewer following a live session never ends its stream on its own,
		// so unbounded this made SIGTERM hang forever. Give connections a short grace, then
		// force them closed.
		connDeadline := time.Now().Add(gracefulStopTimeout)
		if connDeadline.After(deadline) {
			connDeadline = deadline
		}
		if !shutdownStep("closing client connections", connDeadline, s.GracefulStop) && !forceStop(s) {
			log.Fatal("shutdown incomplete: recording handlers did not finish; open sessions require manual recovery")
		}
	}()
	log.Printf("gateway listening on %s (live decode: %v, tshark verify: %v, update check: %v)",
		cfg.GatewayAddr, cfg.LiveDecode, cfg.TsharkVerify, cfg.UpdateCheck)
	if err := s.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
	<-tornDown
}

// newGRPCServer is the gateway's server. WaitForHandlers makes Stop wait for the handlers
// it cancels: an upload stream cut at shutdown auto-finalizes its session, and that write
// must finish before the store is closed under it.
func newGRPCServer() *grpc.Server {
	// Pushed flows (mitmproxy) inline full bodies; a large download can far exceed gRPC's
	// 4 MiB default, so raise the receive limit to avoid dropping those flows.
	return grpc.NewServer(grpc.MaxRecvMsgSize(256<<20), grpc.WaitForHandlers(true),
		grpc.ChainUnaryInterceptor(server.RecoveryUnaryInterceptor),
		grpc.ChainStreamInterceptor(server.RecoveryStreamInterceptor))
}

// Cancellation stops idle streams, not accepted recording work. Keep dependencies
// alive for a separate drain budget; a timeout is a failed shutdown, not permission
// to close storage under a finalizer (ADR-0019).
func forceStop(s *grpc.Server) bool {
	log.Printf("shutdown: forcing connections closed")
	return shutdownStep("waiting for recording finalization", time.Now().Add(shutdownTimeout), s.Stop)
}

// runFused is the one-command mode: start the gateway in-process and run the viewer in the
// foreground, so `trafficdeck` alone brings the whole thing up. When the viewer exits the
// gateway is shut down cleanly (capture sources reaped). If the gateway address is already
// in use we assume one is running and just attach the viewer to it. See ADR-0010.
//
// Which viewer is GATEWAY_VIEWER (see resolveViewer). With no foreground viewer the gateway
// stays up on its own and Ctrl-C ends it — everything else about the run is identical.
func runFused() {
	ctx := context.Background()
	cfg := config.Load()
	logging.Setup(cfg)
	configureFingerprints(cfg)

	v, err := resolveViewer(cfg.Viewer)
	if err != nil {
		log.Fatal(err)
	}
	if v != nil && v.screen {
		// A full-screen viewer owns the terminal: send our logs and every child's output to
		// the log file alone, or they overwrite the top of it. A viewer that only prints
		// lines — and no viewer at all — shares the terminal with us.
		logging.SetupFused(cfg)
	}

	var s *grpc.Server
	var sources *supervisor.Sources
	var services *supervisor.Services
	var stClose func()
	var decoderHost *supervisor.DecoderHost
	var stopAdmin func()
	if lis, err := net.Listen("tcp", cfg.GatewayAddr); err != nil {
		if v == nil {
			// Nothing to attach and nothing to tear down: the running gateway already
			// launched whatever serves the UI. Blocking on a signal here would do nothing.
			log.Printf("gateway address %s already in use — the running gateway already has the viewer", cfg.GatewayAddr)
			return
		}
		log.Printf("gateway address %s already in use — attaching the viewer to the running gateway", cfg.GatewayAddr)
	} else {
		ready, stop, unlock := ownHome()
		defer unlock()
		stopAdmin = stop
		obj, st := openDeps(ctx, cfg)
		stClose = st.Close
		s = newGRPCServer()
		decoderHost = startDecoderHost(ctx)
		ready(decoderHost)
		sources, services = server.Register(s, st, obj, cfg.TsharkPath, cfg.GatewayAddr, cfg.LiveDecode, cfg.TsharkVerify, cfg.UpdateCheck, decoderHost)
		startMCP(cfg, services)
		go func() { _ = s.Serve(lis) }()
		log.Printf("gateway listening on %s (live decode: %v)", cfg.GatewayAddr, cfg.LiveDecode)
		if v == nil {
			warnNoViewer(services.List())
		}
	}

	// Installed before the viewer starts, and whether or not there is one: with no handler
	// the Go runtime takes the default action for these signals and the process dies on the
	// spot, skipping every teardown step below. That is how a Ctrl-C in one-command mode
	// left capture sources and the MCP server running with no parent — the handler used to
	// be installed only on the no-viewer branch, so the common way of running TrafficDeck
	// was the one way that leaked. (Why SIGHUP is in the set: see shutdownSignals.)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, shutdownSignals...)

	var runErr error
	if v == nil {
		log.Printf("no foreground viewer (GATEWAY_VIEWER=%s) — Ctrl-C to stop", cfg.Viewer)
		<-sig
	} else {
		// The viewer runs in the foreground, inheriting the terminal. A module viewer also
		// gets the cwd and env its manifest declares, same as when it runs as a service.
		if v.url != "" {
			log.Printf("viewer %s — open %s", v.label, v.url)
		}
		cmd := exec.Command(v.argv[0], v.argv[1:]...)
		cmd.Dir = v.cwd
		cmd.Env = append(os.Environ(), "GATEWAY_ADDR="+cfg.GatewayAddr)
		if home := config.Home(); home != "" {
			cmd.Env = append(cmd.Env, "TRAFFIC_DECK_HOME="+home)
		}
		for k, val := range v.env {
			cmd.Env = append(cmd.Env, k+"="+val)
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if runErr = cmd.Start(); runErr == nil {
			go stopViewerOnSignal(sig, func() error { return cmd.Process.Signal(syscall.SIGTERM) })
			runErr = cmd.Wait()
		}
		if v.screen {
			logging.Setup(cfg) // viewer's gone, the terminal is ours again — teardown errors must show
		}
	}

	// Restore default signal handling so a second Ctrl-C/SIGTERM escapes a wedged teardown.
	signal.Reset(shutdownSignals...)

	// The teardown is narrated and bounded: the terminal is ours again but nothing here used to print, so a
	// slow teardown looked identical to a hang.
	deadline := time.Now().Add(shutdownTimeout)
	log.Printf("shutting down (up to %s, plus recording finalization)…", shutdownTimeout)
	if sources != nil {
		shutdownStep("stopping capture sources", deadline, sources.Close)
	}
	if services != nil {
		shutdownStep("stopping services", deadline, services.Close)
	}
	if s != nil {
		// GracefulStop waits for every in-flight RPC, and a follow stream never returns on
		// its own — so without a bound, one reader that will not let go hangs the exit.
		if !shutdownStep("closing client connections", deadline, s.GracefulStop) {
			if !forceStop(s) {
				log.Fatal("shutdown incomplete: recording handlers did not finish; open sessions require manual recovery")
			}
			deadline = time.Now().Add(gracefulStopTimeout)
		}
	}
	var closeHost func()
	if decoderHost != nil {
		closeHost = decoderHost.Close
	}
	teardownFused(deadline, stopAdmin, closeHost, stClose)
	log.Printf("shutdown complete")
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		log.Fatalf("run viewer: %v", runErr)
	}
}

// Draining an accepted admin mutation can outlast the ordinary shutdown budget,
// so host and store teardown always get a fresh window after stopAdmin returns.
func teardownFused(deadline time.Time, stopAdmin, closeHost, closeStore func()) {
	if stopAdmin != nil {
		shutdownStep("draining decoder admin operations", time.Now().Add(11*time.Minute), stopAdmin)
		if time.Until(deadline) < gracefulStopTimeout {
			deadline = time.Now().Add(gracefulStopTimeout)
		}
	}
	if closeHost != nil {
		shutdownStep("stopping decoder host", deadline, closeHost)
	}
	if closeStore != nil {
		shutdownStep("closing the store", deadline, closeStore)
	}
}

// viewer is the foreground viewer one-command mode runs: the built-in TUI, a module process
// marked `viewer = true`, or a bare command. Screen means it paints the terminal, so the
// gateway must stop writing there while it runs.
type viewer struct {
	label  string
	argv   []string
	cwd    string
	env    map[string]string
	url    string
	screen bool
}

// resolveViewer turns GATEWAY_VIEWER into the viewer to run, or nil for "no foreground
// viewer — keep the gateway up until Ctrl-C".
//
//	tui                 the built-in TUI (default)
//	web                 the browser viewer, trafficdeck-web
//	<module>[:<process>] a module's `viewer = true` process (docs/modules.md); the manifest
//	                    carries its command, cwd, env, url and whether it owns the screen
//	<command>           run this, e.g. `myviewer --flag`; assumed to own the screen
//	none                nothing: the gateway stays up and a module (or you) serves the UI
func resolveViewer(name string) (*viewer, error) {
	switch {
	case strings.EqualFold(name, "none"):
		return nil, nil
	case strings.EqualFold(name, "tui"):
		argv := resolveTUI()
		if argv == nil {
			return nil, errors.New("cannot find the TUI; run `trafficdeck serve` and attach it separately")
		}
		return &viewer{label: "tui", argv: argv, screen: true}, nil
	case strings.EqualFold(name, "web"):
		argv := resolveWeb()
		if argv == nil {
			return nil, errors.New("cannot find the web viewer; run `make build`, or `make install` for an installed copy")
		}
		// screen false: it prints a banner and shares the terminal with the gateway's log.
		return &viewer{label: "web", argv: argv, env: webViewerEnv()}, nil
	}

	viewers := supervisor.Viewers(supervisor.PluginsDir())
	spec, found, err := supervisor.SelectViewer(viewers, name)
	if err != nil {
		return nil, err
	}
	if found {
		return &viewer{
			label: spec.Key(), argv: spec.Argv, cwd: spec.Cwd, env: spec.Env,
			url: spec.URL, screen: spec.Screen,
		}, nil
	}

	// Not a module viewer: a command line. ponytail: split on spaces like
	// TRAFFICDECK_SERVICE_MCP, no shell quoting — a path with a space needs a wrapper
	// script until someone actually hits that.
	argv := strings.Fields(name)
	if len(argv) == 0 {
		return nil, fmt.Errorf("GATEWAY_VIEWER=%q is empty: %s", name, viewerChoices(viewers))
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return nil, fmt.Errorf("GATEWAY_VIEWER=%q: %w — %s", name, err, viewerChoices(viewers))
	}
	// A bare command gets the screen: assuming it doesn't would scribble the gateway's log
	// over a full-screen viewer, while the reverse only sends our own logs to the file.
	return &viewer{label: argv[0], argv: argv, screen: true}, nil
}

// viewerChoices names what GATEWAY_VIEWER accepts here, installed modules included — the
// answer to a typo is the list, not just "not found".
func viewerChoices(viewers []supervisor.ViewerSpec) string {
	choices := []string{`"tui"`, `"web"`, `"none"`, "a command to run"}
	for _, v := range viewers {
		choices = append(choices, strconv.Quote(v.Key()))
	}
	return "use " + strings.Join(choices, ", ")
}

// warnNoViewer says so when nothing at all is serving a UI: with no foreground viewer the
// gateway would otherwise sit there looking like it worked. Auto-start is the only thing
// that knows what a module brought up, and a module's service name isn't ours to hardcode,
// so the check is "did anything besides our own MCP server come up". Not fatal — a gateway
// with no viewer is still worth having (`trafficdeck serve` is exactly that).
func warnNoViewer(services []supervisor.ServiceInfo) {
	for _, svc := range services {
		if svc.Running && svc.Name != "mcp" {
			return
		}
	}
	log.Print("no foreground viewer and no module process is running — nothing is serving a UI. " +
		"A module enrolls by dropping its manifest in ~/.traffic-deck/plugins/ (see docs/modules.md); " +
		"otherwise attach a viewer to this gateway yourself.")
}

func resolveTUI() []string {
	return install.Resolve("TRAFFICDECK_TUI", "trafficdeck-tui", func() []string {
		root := install.Checkout()
		if root == "" {
			return nil
		}
		uv, err := exec.LookPath("uv")
		if err != nil {
			return nil
		}
		return []string{uv, "run", "--directory", filepath.Join(root, "tui"), "python", "-m", "traffic_viewer.app"}
	})
}

// resolveWeb finds trafficdeck-web. In a checkout that is the binary `make build` leaves at
// the root: a stale one is possible, but building here would hide compile errors behind a
// slow start.
func resolveWeb() []string {
	return install.Resolve("TRAFFICDECK_WEB", "trafficdeck-web", func() []string {
		root := install.Checkout()
		if root == "" {
			return nil
		}
		bin := filepath.Join(root, "trafficdeck-web")
		if _, err := os.Stat(bin); err != nil {
			return nil
		}
		return []string{bin}
	})
}

// webViewerEnv opens the browser for the one-command path, where nobody is looking for a URL
// to copy. An explicit setting wins, so a headless box can say 0.
func webViewerEnv() map[string]string {
	if _, set := os.LookupEnv("TRAFFICDECK_WEB_OPEN"); set {
		return nil
	}
	return map[string]string{"TRAFFICDECK_WEB_OPEN": "1"}
}

func parseImportFlags(fs *flag.FlagSet, args []string) (importer.Options, error) {
	var opts importer.Options
	fs.StringVar(&opts.PcapPath, "pcap", "", "path to capture .pcap")
	fs.StringVar(&opts.KeylogPath, "keylog", "", "path to NSS key.log (optional)")
	fs.StringVar(&opts.Label, "label", "", "session label")
	fs.StringVar(&opts.Engine, "engine", decode.EngineNative, "batch decode engine: native (default, in-process Go) | tshark (deprecated)")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if opts.PcapPath == "" {
		return opts, errors.New("import: --pcap is required")
	}
	if opts.Engine != decode.EngineTshark && opts.Engine != decode.EngineNative {
		return opts, fmt.Errorf("import: --engine must be %q or %q", decode.EngineTshark, decode.EngineNative)
	}
	return opts, nil
}

func importCapture(args []string) {
	opts, err := parseImportFlags(flag.NewFlagSet("import", flag.ExitOnError), args)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals...)
	defer stop()
	cfg := config.Load()
	opts.TsharkPath = cfg.TsharkPath
	res, err := runImportCapture(ctx, cfg, opts)
	if err != nil {
		stop()
		log.Fatalf("import: %v", err)
	}
	log.Printf("imported session %s: %d flows", res.SessionID, res.FlowCount)
}

func runImportCapture(ctx context.Context, cfg config.Config, opts importer.Options) (*importer.Result, error) {
	obj, st := openDeps(ctx, cfg)
	defer st.Close()

	release, err := supervisor.BeginDecode()
	if err != nil {
		return nil, err
	}
	defer release()
	decoderHost := startDecoderHost(ctx)
	defer closeHostOnCancel(ctx, decoderHost)()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return importer.Import(ctx, st, obj, opts)
}

// parsePositionalFlags parses a subcommand that takes one leading positional arg
// plus flags, tolerating either order (`export <id> -o f` or `export -o f <id>`).
// Go's flag package stops at the first non-flag arg, so we parse, take the positional,
// then parse the remaining flags. Returns the positional and ok=false if absent.
func parsePositionalFlags(fs *flag.FlagSet, args []string) (string, bool) {
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) == 0 {
		return "", false
	}
	pos := rest[0]
	_ = fs.Parse(rest[1:])
	return pos, true
}

// exportSession writes a session bundle (catalog row + flows.sqlite + pcap/key.log +
// blobs) to a self-contained .tar.gz.
func exportSession(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	out := fs.String("o", "", "output file (default: <session-id>.tar.gz)")
	sid, ok := parsePositionalFlags(fs, args)
	if !ok {
		log.Fatal("usage: gateway export <session-id> [-o file.tar.gz]")
	}
	dest := *out
	if dest == "" {
		dest = sid + ".tar.gz"
	}

	ctx := context.Background()
	cfg := config.Load()
	_, st := openDeps(ctx, cfg)
	defer st.Close()

	f, err := os.Create(dest)
	if err != nil {
		log.Fatalf("export: %v", err)
	}
	defer f.Close()
	if err := bundle.Export(ctx, st, cfg.DataRoot, sid, f); err != nil {
		os.Remove(dest)
		log.Fatalf("export: %v", err)
	}
	log.Printf("exported session %s -> %s", sid, dest)
}

// importSession registers a session bundle (.tar.gz) into this gateway's data root +
// catalog. --new-id imports a copy under a fresh id when the original
// collides; --label overrides the bundle's label.
func importSession(args []string) {
	fs := flag.NewFlagSet("import-session", flag.ExitOnError)
	newID := fs.Bool("new-id", false, "assign a fresh session id (import a copy)")
	label := fs.String("label", "", "override the session label")
	src, ok := parsePositionalFlags(fs, args)
	if !ok {
		log.Fatal("usage: gateway import-session <file.tar.gz> [--new-id] [--label s]")
	}

	ctx := context.Background()
	cfg := config.Load()
	_, st := openDeps(ctx, cfg)
	defer st.Close()

	f, err := os.Open(src)
	if err != nil {
		log.Fatalf("import-session: %v", err)
	}
	defer f.Close()
	id, err := bundle.Import(ctx, st, cfg.DataRoot, f, bundle.ImportOptions{NewID: *newID, Label: *label})
	if err != nil {
		log.Fatalf("import-session: %v", err)
	}
	log.Printf("imported session %s from %s", id, src)
}

// logOutput/setLogOutput exist so the shutdown narration can be asserted in tests; the
// standard logger has no getter.
var currentLogOutput io.Writer = os.Stderr

func logOutput() io.Writer { return currentLogOutput }

func setLogOutput(w io.Writer) {
	currentLogOutput = w
	log.SetOutput(w)
}
