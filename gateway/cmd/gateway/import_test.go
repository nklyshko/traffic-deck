package main

import (
	"flag"
	"strings"
	"testing"

	"github.com/nklyshko/traffic-deck/gateway/internal/decode"
)

func TestImportEngineSelection(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"default", nil, decode.EngineNative},
		{"native", []string{"--engine", "native"}, decode.EngineNative},
		{"tshark", []string{"--engine", "tshark"}, decode.EngineTshark},
		{"invalid", []string{"--engine", "invalid"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--pcap", "capture.pcap"}, tc.args...)
			opts, err := parseImportFlags(flag.NewFlagSet("import", flag.ContinueOnError), args)
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), "--engine") {
					t.Fatalf("expected --engine error, got %v", err)
				}
				return
			}
			if err != nil || opts.Engine != tc.want {
				t.Fatalf("engine = %q, want %q; error: %v", opts.Engine, tc.want, err)
			}
		})
	}
}

func TestImportRejectsLegacyDecoderFlag(t *testing.T) {
	_, err := parseImportFlags(flag.NewFlagSet("import", flag.ContinueOnError), []string{"--pcap", "capture.pcap", "--decoder", "tshark"})
	if err == nil || !strings.Contains(err.Error(), "-decoder") {
		t.Fatalf("expected unknown flag error, got %v", err)
	}
}
