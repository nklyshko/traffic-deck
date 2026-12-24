package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/adminclient"
	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/config"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/decoderworkspace"
	"github.com/nklyshko/traffic-deck/gateway/internal/install"
	"github.com/nklyshko/traffic-deck/gateway/internal/supervisor"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
)

func startDecoderHost(ctx context.Context) *supervisor.DecoderHost {
	h := supervisor.NewDecoderHost()
	if err := h.Start(ctx); err != nil {
		log.Printf("protocol decoders unavailable: %v", err)
	}
	return h
}

// closeHostOnCancel reaps the detached decoder host process group as soon as ctx is
// cancelled and returns a cleanup function that waits for any in-flight close (or closes
// the host synchronously on normal exit) so the CLI never exits while teardown runs.
func closeHostOnCancel(ctx context.Context, h *supervisor.DecoderHost) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		h.Close()
		close(done)
	})
	return func() {
		if !stop() {
			<-done
		}
		h.Close()
	}
}

func workspace() *decoderworkspace.Workspace {
	return decoderworkspace.New(config.Home(), install.Checkout(), install.Prefix(), install.Version())
}

func runSDK(args []string) {
	if len(args) == 0 || args[0] != "export" {
		log.Fatal("usage: trafficdeck sdk export <dir> [--sdk decoders|capture|all]")
	}
	fs := flag.NewFlagSet("sdk export", flag.ExitOnError)
	selector := fs.String("sdk", "all", "public SDK to export: decoders | capture | all")
	dir, ok := parsePositionalFlags(fs, args[1:])
	if !ok {
		log.Fatal("sdk export requires an output directory")
	}
	result, err := workspace().Export(context.Background(), dir, *selector)
	if err != nil {
		log.Fatal(err)
	}
	b, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(b))
}

func runDecoders(args []string) {
	if len(args) == 0 {
		log.Fatal("usage: trafficdeck decoders init|install|list|update|remove|prepare|reload|restart|test")
	}
	ctx := context.Background()
	switch args[0] {
	case "init":
		dir, opts, err := parseDecoderInit(args[1:])
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
		result, err := workspace().Init(ctx, dir, opts)
		if err != nil {
			log.Fatal(err)
		}
		printDecoderInit(result)
	case "install", "list", "update", "remove", "prepare":
		if err := manageDecoders(ctx, args, os.Stdin, os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
			log.Fatal(err)
		}
	case "reload", "restart":
		req := &trafficv1.ReloadDecodersRequest{Restart: args[0] == "restart"}
		if req.Restart {
			req.Version = install.Version()
		}
		out, err := decoderControl(ctx, func(ctx context.Context, c trafficv1.ControlServiceClient) (*trafficv1.DecoderList, error) {
			return c.ReloadDecoders(ctx, req)
		})
		if err != nil {
			log.Fatal(err)
		}
		printDecoderList(out)
	case "test":
		testDecoders(args[1:])
	default:
		log.Fatalf("unknown decoders command %q", args[0])
	}
}

func printDecoderList(v *trafficv1.DecoderList) {
	b, err := (protojson.MarshalOptions{Indent: "  ", UseProtoNames: true}).Marshal(v)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(b))
}

type managementCmd struct {
	action  string
	yes     bool
	install *trafficv1.InstallDecoderRequest
	remove  *trafficv1.RemoveDecoderRequest
	preview *trafficv1.PreviewUpdateRequest
}

func parseManagement(args []string) (managementCmd, error) {
	cmd := managementCmd{action: args[0]}
	fs := flag.NewFlagSet("decoders "+cmd.action, flag.ContinueOnError)
	switch cmd.action {
	case "install":
		cmd.install = &trafficv1.InstallDecoderRequest{}
		fs.BoolVar(&cmd.install.Editable, "editable", false, "install a local checkout editable")
		fs.StringVar(&cmd.install.Branch, "branch", "", "Git branch")
		fs.StringVar(&cmd.install.Tag, "tag", "", "Git tag")
		fs.StringVar(&cmd.install.Rev, "rev", "", "exact Git commit SHA")
		fs.StringVar(&cmd.install.Subdirectory, "subdirectory", "", "package directory in the repository")
	case "update":
		cmd.preview = &trafficv1.PreviewUpdateRequest{}
		fs.BoolVar(&cmd.yes, "yes", false, "skip confirmation")
		fs.BoolVar(&cmd.preview.All, "all", false, "preview all eligible distributions")
	case "remove":
		cmd.remove = &trafficv1.RemoveDecoderRequest{}
		fs.BoolVar(&cmd.yes, "yes", false, "skip confirmation")
	case "list", "prepare":
	default:
		return managementCmd{}, errors.New("unknown decoder management command")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return managementCmd{}, err
	}
	var pos string
	if fs.NArg() > 0 {
		pos = fs.Arg(0)
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return managementCmd{}, err
		}
		if pos == "" || fs.NArg() != 0 {
			return managementCmd{}, errors.New("expected a single non-empty argument")
		}
	}
	switch cmd.action {
	case "install":
		if pos == "" {
			return managementCmd{}, errors.New("install requires a Git URL or --editable PATH; only install trusted code")
		}
		cmd.install.Source = pos
		refs := 0
		var invalid bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name != "editable" && f.Name != "subdirectory" {
				refs++
			}
			if f.Value.String() == "" {
				invalid = true
			}
		})
		if invalid || refs > 1 || (cmd.install.Editable && (refs != 0 || cmd.install.Subdirectory != "")) {
			return managementCmd{}, errors.New("use install <url> [--branch NAME | --tag TAG | --rev SHA] [--subdirectory PATH] or install --editable PATH")
		}
		if cmd.install.Editable {
			abs, err := filepath.Abs(pos)
			if err != nil {
				return managementCmd{}, err
			}
			cmd.install.Source = abs
		}
	case "remove":
		if pos == "" {
			return managementCmd{}, errors.New("remove requires a distribution name")
		}
		cmd.remove.Name = pos
	case "update":
		if cmd.preview.All == (pos != "") {
			return managementCmd{}, errors.New("update requires either a distribution name or --all")
		}
		cmd.preview.Name = pos
	default:
		if pos != "" {
			return managementCmd{}, fmt.Errorf("%s takes no arguments", cmd.action)
		}
	}
	return cmd, nil
}

func formatEnvironmentState(s *trafficv1.DecoderEnvironmentState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Environment (%s):\n", s.GetStatus())
	b.WriteString("Installed distributions:")
	if len(s.GetDistributions()) == 0 {
		b.WriteString(" (none)")
	}
	for _, d := range s.GetDistributions() {
		loc := d.GetLocation()
		if d.GetSourceKind() == trafficv1.DecoderSourceKind_DECODER_SOURCE_KIND_EDITABLE {
			loc = "editable: " + loc
		} else {
			switch {
			case d.GetBranch() != "":
				loc += " (branch " + d.GetBranch() + ")"
			case d.GetTag() != "":
				loc += " (tag " + d.GetTag() + ")"
			case d.GetRev() != "":
				loc += " (rev " + d.GetRev() + ")"
			}
			if d.GetSubdirectory() != "" {
				loc += " [subdir " + d.GetSubdirectory() + "]"
			}
			if d.GetLockedRevision() != "" {
				loc += " @ " + d.GetLockedRevision()
			}
		}
		fmt.Fprintf(&b, "\n  %s %s %s", d.GetName(), d.GetVersion(), loc)
	}
	if rt := s.GetRuntime(); rt != nil {
		fmt.Fprintf(&b, "\nRegistered decoders (%s):", rt.GetStatus())
		if len(rt.GetDecoders()) == 0 {
			b.WriteString(" (none)")
		}
		for _, d := range rt.GetDecoders() {
			tr := d.GetTransport()
			if tr == trafficv1.DecoderTransport_DECODER_TRANSPORT_UNSPECIFIED {
				tr = trafficv1.DecoderTransport_DECODER_TRANSPORT_TCP
			}
			transport := strings.TrimPrefix(tr.String(), "DECODER_TRANSPORT_")
			fmt.Fprintf(&b, "\n  %s [%s] %s", d.GetName(), transport, d.GetSource())
		}
		for _, d := range rt.GetDiagnostics() {
			fmt.Fprintf(&b, "\n  diagnostic %s: %s", d.GetSource(), d.GetError())
		}
	}
	for _, w := range s.GetLegacyWarnings() {
		fmt.Fprintf(&b, "\nWarning: %s", w)
	}
	return b.String()
}

func manageDecoders(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	cmd, err := parseManagement(args)
	if err != nil {
		return err
	}
	confirm := func(prompt string) bool {
		if cmd.yes {
			return true
		}
		fmt.Fprintf(out, "%s [y/N] ", prompt)
		scanner := bufio.NewScanner(in)
		if !scanner.Scan() {
			return false
		}
		answer := strings.ToLower(strings.TrimSpace(scanner.Text()))
		return answer == "y" || answer == "yes"
	}
	client := adminclient.New(config.Home())
	switch cmd.action {
	case "list":
		state, err := client.Inspect(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, formatEnvironmentState(state))
		return err
	case "install":
		res, err := client.Install(ctx, cmd.install)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, res.GetSummary())
		return err
	case "remove":
		if !confirm(fmt.Sprintf("Remove distribution %q?", cmd.remove.GetName())) {
			return errors.New("removal not confirmed")
		}
		res, err := client.Remove(ctx, cmd.remove.GetName())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, res.GetSummary())
		return err
	case "prepare":
		res, err := client.Prepare(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, res.GetSummary())
		return err
	case "update":
		prev, err := client.PreviewUpdate(ctx, cmd.preview)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, prev.GetSummary()); err != nil {
			return err
		}
		if !prev.GetChanged() || prev.GetPreviewId() == "" {
			return nil
		}
		if !confirm("Apply these updates?") {
			return errors.New("update not confirmed")
		}
		res, err := client.ApplyUpdate(ctx, prev.GetPreviewId())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, res.GetSummary())
		return err
	default:
		return errors.New("unknown decoder management command")
	}
}

func decoderControl(parent context.Context, f func(context.Context, trafficv1.ControlServiceClient) (*trafficv1.DecoderList, error)) (*trafficv1.DecoderList, error) {
	return decoderControlAddr(parent, config.Load().GatewayAddr, f)
}

func decoderControlAddr(parent context.Context, addr string, f func(context.Context, trafficv1.ControlServiceClient) (*trafficv1.DecoderList, error)) (*trafficv1.DecoderList, error) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	// Default 4 MiB gRPC receive limit is intentional: the decoder host caps aggregate
	// DecoderList/Reload responses at 2 MiB (MAX_LIST_BYTES, docs/decoders.md) so control
	// clients need no custom limit; 16 MiB applies only to the Decode data stream.
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer cc.Close()
	return f(ctx, trafficv1.NewControlServiceClient(cc))
}

func testDecoders(args []string) {
	fs := flag.NewFlagSet("decoders test", flag.ExitOnError)
	pcap := fs.String("pcap", "", "capture file")
	keylog := fs.String("keylog", "", "NSS key log")
	name := fs.String("decoder", "", "only print this decoder's messages")
	_ = fs.Parse(args)
	if *pcap == "" {
		log.Fatal("decoders test requires --pcap")
	}
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals...)
	defer stop()
	if err := testDecoderCapture(ctx, *pcap, *keylog, *name); err != nil {
		stop()
		log.Fatal(err)
	}
}

func writeDecoderMessages(w io.Writer, messages []*decode.Message, name string) error {
	enc := json.NewEncoder(w)
	for _, message := range messages {
		if name == "" || message.DecoderName == name {
			if err := enc.Encode(message); err != nil {
				return err
			}
		}
	}
	return nil
}

func testDecoderCapture(ctx context.Context, pcap, keylog, name string) error {
	release, err := supervisor.BeginDecode()
	if err != nil {
		return err
	}
	defer release()
	host := startDecoderHost(ctx)
	defer closeHostOnCancel(ctx, host)()
	if err := ctx.Err(); err != nil {
		return err
	}
	state, _ := host.List(ctx)
	if !state.GetRunning() {
		return errors.New("decoder host unavailable: " + state.GetStatus())
	}
	if name != "" {
		found := false
		for _, d := range state.GetDecoders() {
			if d.GetName() == name {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("decoder %q is not loaded", name)
		}
	}
	restore := decoders.OnlyDecoder(name)
	defer restore()
	ds, err := decode.DecodeNative(ctx, pcap, keylog)
	if err != nil {
		return err
	}
	if err := writeDecoderMessages(os.Stdout, ds.Messages, name); err != nil {
		return err
	}
	failures := ds.DecoderFailures()
	for _, detail := range failures {
		fmt.Fprintf(os.Stderr, "decoder failure: %s\n", detail)
	}
	if len(failures) > 0 {
		return errors.New("capture contains decoder failures")
	}
	return nil
}
