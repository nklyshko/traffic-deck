package main

import (
	"errors"
	"flag"
	"testing"
)

func TestParseDecoderInit(t *testing.T) {
	for _, args := range [][]string{
		{"project", "--name", "example", "--transport", "tcp", "--sync"},
		{"--name", "example", "--transport", "tcp", "--sync", "project"},
		{"--name", "example", "project", "--transport", "tcp", "--sync"},
	} {
		dir, opts, err := parseDecoderInit(args)
		if err != nil || dir != "project" || opts.Name != "example" || opts.Transport != "tcp" || !opts.Sync {
			t.Fatalf("args=%v dir=%q opts=%+v err=%v", args, dir, opts, err)
		}
	}
	for _, dir := range []string{".", "project space # ü", "-project"} {
		args := []string{dir}
		if dir == "-project" {
			args = []string{"--", dir}
		}
		got, opts, err := parseDecoderInit(args)
		if err != nil || got != dir || opts.Name != "" || opts.Transport != "both" || opts.Sync {
			t.Fatalf("defaults: dir=%q opts=%+v err=%v", got, opts, err)
		}
	}
}

func TestParseDecoderInitRejectsBadArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"--sync"}, {"a", "b"}, {"a", "--name"}, {"--unknown", "a"}, {"a", "--unknown"}, {"a", "--sync", "b"}} {
		if _, _, err := parseDecoderInit(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if _, _, err := parseDecoderInit([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help: %v", err)
	}
}

func TestShellArg(t *testing.T) {
	if got := shellArg("project's $HOME `command`"); got != "'project'\"'\"'s $HOME `command`'" {
		t.Fatal(got)
	}
}
