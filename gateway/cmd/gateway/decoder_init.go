package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/nklyshko/traffic-deck/gateway/internal/decoderworkspace"
)

func parseDecoderInit(args []string) (string, decoderworkspace.InitOptions, error) {
	var opts decoderworkspace.InitOptions
	fs := flag.NewFlagSet("decoders init", flag.ContinueOnError)
	fs.StringVar(&opts.Name, "name", "", "project/decoder name (defaults to directory basename)")
	fs.StringVar(&opts.Transport, "transport", "both", "generate registrations for: tcp | ws | both (independent TCP and WS decoders)")
	fs.BoolVar(&opts.Sync, "sync", false, "run uv sync to prepare the project's .venv (may download dependencies)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: trafficdeck decoders init <directory> [--name name] [--transport tcp|ws|both] [--sync]")
		fmt.Fprintln(fs.Output(), "Create a decoder project and export its SDK; never enroll it or restart a gateway.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return "", opts, err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return "", opts, errors.New("decoders init requires a target directory; use --help for usage")
	}
	dir := rest[0]
	if err := fs.Parse(rest[1:]); err != nil {
		return "", opts, err
	}
	if fs.NArg() != 0 {
		return "", opts, errors.New("decoders init accepts exactly one target directory")
	}
	return dir, opts, nil
}

func printDecoderInit(r decoderworkspace.InitResult) {
	fmt.Printf("Created decoder project %s at %s (transport: %s).\n", r.Name, r.Directory, r.Transport)
	fmt.Fprintln(os.Stdout, "SDK exported to wheels/. No decoder enrolled; no host restarted.")
	fmt.Printf("\nNext steps:\n  cd %s\n", shellArg(r.Directory))
	if !r.Synced {
		fmt.Println("  uv sync")
	}
	fmt.Println("  uv run pytest")
	fmt.Println("\nAfter developing and testing, explicitly enroll with:")
	fmt.Println("  trafficdeck decoders install --editable .")
	fmt.Println("\nSee the generated README.md for the protocol and development workflow.")
}

func shellArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
