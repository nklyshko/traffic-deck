package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/nklyshko/traffic-deck/gateway/decoders"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"github.com/nklyshko/traffic-deck/gateway/internal/config"
	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
	"github.com/nklyshko/traffic-deck/gateway/internal/decoderworkspace"
	"github.com/nklyshko/traffic-deck/gateway/internal/install"
	"github.com/nklyshko/traffic-deck/gateway/internal/sourcemgr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

func startDecoderHost(ctx context.Context) *sourcemgr.DecoderHost {
	h := sourcemgr.NewDecoderHost()
	if err := h.Start(ctx); err != nil {
		log.Printf("protocol decoders unavailable: %v", err)
	}
	return h
}

// closeHostOnCancel reaps the detached decoder host process group as soon as ctx is
// cancelled and returns a cleanup function that waits for any in-flight close (or closes
// the host synchronously on normal exit) so the CLI never exits while teardown runs.
func closeHostOnCancel(ctx context.Context, h *sourcemgr.DecoderHost) func() {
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
		log.Fatal("usage: trafficdeck decoders init|list|add|sync|update|reload|restart|test")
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
	case "add":
		fs := flag.NewFlagSet("decoders add", flag.ExitOnError)
		editable := fs.Bool("editable", false, "install a local checkout editable")
		noActivate := fs.Bool("no-activate", false, "prepare without restarting a running gateway's decoder host")
		spec, ok := parsePositionalFlags(fs, args[1:])
		if !ok {
			log.Fatal("decoders add requires a package specification or editable path")
		}
		launch, err := workspace().Add(ctx, spec, *editable)
		if err != nil {
			log.Fatal(err)
		}
		if *noActivate {
			b, _ := json.MarshalIndent(launch, "", "  ")
			fmt.Println(string(b))
		} else {
			activateDecoders(ctx, launch)
		}
	case "sync", "update":
		fs := flag.NewFlagSet("decoders "+args[0], flag.ExitOnError)
		noActivate := fs.Bool("no-activate", false, "prepare without restarting a running gateway's decoder host")
		_ = fs.Parse(args[1:])
		if fs.NArg() != 0 {
			log.Fatal("decoders sync/update accepts only --no-activate")
		}
		launch, err := workspace().Sync(ctx, args[0] == "update")
		if err != nil {
			log.Fatal(err)
		}
		if *noActivate {
			b, _ := json.MarshalIndent(launch, "", "  ")
			fmt.Println(string(b))
		} else {
			activateDecoders(ctx, launch)
		}
	case "list":
		out, launch, err := listDecoders(ctx,
			func(ctx context.Context) (*trafficv1.DecoderList, error) {
				return decoderControl(ctx, func(ctx context.Context, c trafficv1.ControlServiceClient) (*trafficv1.DecoderList, error) {
					return c.ListDecoders(ctx, &trafficv1.Empty{})
				})
			},
			func(ctx context.Context) (decoderworkspace.Launch, error) {
				return workspace().Select(ctx)
			},
		)
		if err != nil {
			log.Fatal(err)
		}
		if out != nil {
			printDecoderList(out)
			return
		}
		b, _ := json.MarshalIndent(launch, "", "  ")
		fmt.Println(string(b))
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
func isGatewayUnavailable(err error) bool {
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.DeadlineExceeded
}
func listDecoders(
	ctx context.Context,
	query func(context.Context) (*trafficv1.DecoderList, error),
	selectLocal func(context.Context) (decoderworkspace.Launch, error),
) (*trafficv1.DecoderList, decoderworkspace.Launch, error) {
	out, err := query(ctx)
	if err == nil {
		return out, decoderworkspace.Launch{}, nil
	}
	if !isGatewayUnavailable(err) {
		return nil, decoderworkspace.Launch{}, err
	}
	launch, selectErr := selectLocal(ctx)
	if selectErr != nil {
		return nil, decoderworkspace.Launch{}, selectErr
	}
	return nil, launch, nil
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
func activateDecoders(ctx context.Context, launch decoderworkspace.Launch) {
	b, _ := json.MarshalIndent(launch, "", "  ")
	fmt.Println(string(b))
	out, err := decoderControl(ctx, func(ctx context.Context, c trafficv1.ControlServiceClient) (*trafficv1.DecoderList, error) {
		return c.ReloadDecoders(ctx, &trafficv1.ReloadDecodersRequest{Restart: true, Activate: true, Version: launch.Version})
	})
	if err == nil {
		printDecoderList(out)
		return
	}
	if isGatewayUnavailable(err) {
		fmt.Fprintln(os.Stderr, "environment prepared; no gateway activated (next matching gateway launch will use it)")
		return
	}
	log.Fatalf("environment prepared, but gateway activation failed: %v", err)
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
	failed := false
	for _, u := range ds.Undecoded {
		if u.Reason == "decoder_failed" {
			failed = true
			fmt.Fprintf(os.Stderr, "decoder failure: %s\n", u.Detail)
		}
	}
	if failed {
		return errors.New("capture contains decoder failures")
	}
	return nil
}
