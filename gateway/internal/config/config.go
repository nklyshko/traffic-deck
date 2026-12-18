// Package config loads gateway configuration from the environment, with
// $TRAFFIC_DECK_HOME/config.toml (default ~/.traffic-deck/config.toml) underneath it as the
// place to make a choice permanent without a shell rc. Env wins over the file.
package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/nklyshko/traffic-deck/gateway/internal/install"
)

type Config struct {
	GatewayAddr string // GATEWAY_ADDR: the gRPC listen address, and what viewers and tools dial
	DataRoot    string // root for session bundles + catalog.sqlite
	// TsharkPath is the tshark binary, used only for the batch decode: pcap import
	// (--decoder tshark), redecode --engine tshark (custom-protocol flows), a capture with
	// live decode off, and tshark-verify on close. The live decode needs no tshark.
	TsharkPath string
	// LiveDecode toggles the live pipeline. When true (default) a streaming session
	// decodes flows live, fully in-process in Go (no tshark): TCP/QUIC reassembly, TLS
	// decryption from the key-log, and HTTP/1.1, HTTP/2, HTTP/3, WebSocket and custom
	// raw-TCP framing — plaintext or TLS. When false, no live decode runs and the capture
	// is decoded only by the batch tshark pass on session close (the pre-live behavior).
	LiveDecode bool
	// TsharkVerify, on session close, compares the live-decoded flows against a tshark
	// batch decode and logs any differences. Requires LiveDecode on. The tshark decode is
	// diagnostic only, never persisted: the live decode is authoritative (ADR-0009).
	// Default false. (Env: GATEWAY_TSHARK_VERIFY.)
	TsharkVerify bool
	// StartMCP auto-starts the MCP server on launch (GATEWAY_MCP), so an agent can attach
	// without a viewer having to toggle it. Default true; set GATEWAY_MCP=off to keep it
	// down. It binds loopback and serves read-only, and a gateway with no MCP launcher
	// installed just logs that and carries on. The TUI can also toggle it with X.
	StartMCP bool
	// Viewer picks what one-command mode (`trafficdeck` with no args) runs in the
	// foreground: "tui" (default), "none" (nothing — a module serves the UI and the gateway
	// just stays up), or a command line to run instead. Kept verbatim: a command is
	// case-sensitive.
	Viewer string
	// UpdateCheck lets the gateway compare this checkout — and every module that declared a
	// source_dir — against its git remote, so a viewer can say a newer version is published
	// (ADR-0014). Default true: a check nobody enables is a check that never fires. The
	// traffic is one `git ls-remote` per checkout at launch, plus whatever a viewer asks for,
	// to the remotes the user cloned from and carrying nothing; GATEWAY_UPDATE_CHECK=off is
	// there because it is still an outbound connection made without being asked each time.
	UpdateCheck bool

	// FingerprintsDir is the directory of user TLS-fingerprint files (*.json) that
	// register additional well-known ClientHello fingerprints on top of the compiled-in
	// builtin set. Default $TRAFFIC_DECK_HOME/fingerprints; override with TRAFFICDECK_FP_DIR.
	// Empty (home undeterminable and unset) means builtin-only.
	FingerprintsDir string

	// Decoders enables the gateway-managed Python decoder host (GATEWAY_DECODERS). Default
	// true; set GATEWAY_DECODERS=off (or false in config.toml) to keep it down.
	Decoders bool
	// DecoderTimeout bounds each decoder RPC request (GATEWAY_DECODER_TIMEOUT). Default 10s.
	DecoderTimeout time.Duration

	// Logging. File logging is on by default (no env needed): logs are teed to stderr and
	// to a size-rolling file. Set GATEWAY_LOG_FILE=off to log to stderr only.
	LogFile       string // rolling log file path; "off" disables. Default <DataRoot>/logs/gateway.log
	LogMaxSizeMB  int    // rotate after the file reaches this size (MiB)
	LogMaxBackups int    // number of rotated files to retain
	LogMaxAgeDays int    // delete rotated files older than this many days (0 = keep)
	LogCompress   bool   // gzip rotated files
}

// Home is $TRAFFIC_DECK_HOME if set; otherwise <checkout>/.traffic-deck for a dev build
// (untracked in the repo, keeping dev state isolated from an installed binary) and
// ~/.traffic-deck for an installed or standalone binary. "" if no home can be resolved.
func Home() string {
	if home := os.Getenv("TRAFFIC_DECK_HOME"); home != "" {
		return home
	}
	if install.Prefix() == "" {
		if root := install.Checkout(); root != "" {
			return filepath.Join(root, ".traffic-deck")
		}
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Join(h, ".traffic-deck")
	}
	return ""
}

// SelfUpdateHint is what to tell the user to run when TrafficDeck itself is behind its remote
// (GATEWAY_UPDATE_HINT). The default follows how this binary was put here.
//
// It is settable because TrafficDeck is the one component that cannot say this for itself. A
// module carries its own `update_hint` in the manifest it writes, but TrafficDeck has no
// manifest — and one claiming this checkout would be deduplicated away, since the gateway's
// own entry comes first (ADR-0014). So an installer that lays TrafficDeck down beside other
// checkouts and rebuilds them together sets this to its own one-shot script, and the
// notification then offers one action instead of a different one per component.
//
// Read on demand rather than from Config, so updates.List stays a plain func() the checker can
// hold: the cost is one config.toml read per update check, a few times a day.
func SelfUpdateHint() string {
	def := "git pull && make build"
	if install.Prefix() != "" {
		def = "make install"
	}
	return loadFile().str("GATEWAY_UPDATE_HINT", def)
}

// source resolves one setting: the environment first, then $TRAFFIC_DECK_HOME/config.toml,
// then the built-in default. Env wins so a one-off `GATEWAY_VIEWER=web trafficdeck` still
// overrides the file, and the file exists so a permanent choice doesn't have to live in a
// shell rc.
type source map[string]string

// loadFile reads config.toml into env-var-keyed strings. The keys *are* the env var names
// (`GATEWAY_VIEWER = "web"`), matched case-insensitively — one name per setting to document
// and no mapping table to keep in sync. A malformed or unreadable file is logged and
// ignored rather than fatal, like a bad plugin manifest: config is not worth refusing to
// start over.
func loadFile() source {
	home := Home()
	if home == "" {
		return nil
	}
	path := filepath.Join(home, "config.toml")
	var raw map[string]any
	if _, err := toml.DecodeFile(path, &raw); err != nil {
		if !os.IsNotExist(err) {
			log.Printf("config: ignoring %s: %v", path, err)
		}
		return nil
	}
	s := make(source, len(raw))
	for k, v := range raw {
		if _, ok := v.(map[string]any); ok {
			// Decoder package declarations have their own parser and sync lifecycle.
			if k != "decoders" {
				log.Printf("config: ignoring [%s] in %s: settings are flat, keyed by env var name", k, path)
			}
			continue
		}
		s[strings.ToUpper(k)] = fmt.Sprint(v)
	}
	return s
}

func (s source) str(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	if v := s[key]; v != "" {
		return v
	}
	return def
}

func (s source) boolean(key string, def bool) bool {
	switch strings.ToLower(s.str(key, "")) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func (s source) integer(key string, def int) int {
	if n, err := strconv.Atoi(s.str(key, "")); err == nil {
		return n
	}
	return def
}

func (s source) duration(key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(s.str(key, "")); err == nil && d > 0 {
		return d
	}
	return def
}

// defaultDataRoot keeps an installed gateway and each checkout's dev gateway on separate
// catalogs: they run different schemas, and a gateway refuses a database written by a newer
// one, so sharing would let a dev migration lock the installed gateway out (ADR-0017 §3).
// "" for a binary that is neither (`go run`, a copied binary): it has no catalog of its own,
// and ./data would give it a different one in every directory, so it must be told.
func defaultDataRoot() string {
	if home := Home(); home != "" && install.Prefix() != "" {
		return filepath.Join(home, "data")
	}
	if root := install.Checkout(); root != "" {
		return filepath.Join(root, "data")
	}
	return ""
}

// Load reads config from the environment and $TRAFFIC_DECK_HOME/config.toml (env wins),
// with sensible local-dev defaults.
func Load() Config {
	s := loadFile()
	dataRoot := s.str("DATA_ROOT", defaultDataRoot())
	logFile := "off" // no data root to put it under: stderr only, never the working directory
	if dataRoot != "" {
		logFile = filepath.Join(dataRoot, "logs", "gateway.log")
	}
	fpDir := "" // builtin fingerprints only
	if home := Home(); home != "" {
		fpDir = filepath.Join(home, "fingerprints")
	}
	if !s.boolean("GATEWAY_RECORD_LIVE", true) {
		// Said once rather than silently ignored: someone who set it expects tshark to
		// re-decode every capture on close, and that no longer happens (ADR-0009).
		log.Printf("config: GATEWAY_RECORD_LIVE=off is no longer supported and is ignored — " +
			"the live decode is authoritative; to decode a capture with tshark, import its " +
			"capture.pcap and key.log as a new session with `trafficdeck import --decoder tshark`")
	}
	viewer := install.Viewer()
	if viewer == "" {
		viewer = "tui"
	}
	return Config{
		GatewayAddr:     s.str("GATEWAY_ADDR", "127.0.0.1:7331"),
		DataRoot:        dataRoot,
		TsharkPath:      s.str("TSHARK_PATH", "tshark"),
		LiveDecode:      s.boolean("GATEWAY_LIVE_DECODE", true),
		TsharkVerify:    s.boolean("GATEWAY_TSHARK_VERIFY", false),
		StartMCP:        s.boolean("GATEWAY_MCP", true),
		Viewer:          s.str("GATEWAY_VIEWER", viewer),
		UpdateCheck:     s.boolean("GATEWAY_UPDATE_CHECK", true),
		FingerprintsDir: s.str("TRAFFICDECK_FP_DIR", fpDir),
		Decoders:        s.boolean("GATEWAY_DECODERS", true),
		DecoderTimeout:  s.duration("GATEWAY_DECODER_TIMEOUT", 10*time.Second),
		LogFile:         s.str("GATEWAY_LOG_FILE", logFile),
		LogMaxSizeMB:    s.integer("GATEWAY_LOG_MAX_SIZE_MB", 50),
		LogMaxBackups:   s.integer("GATEWAY_LOG_MAX_BACKUPS", 10),
		LogMaxAgeDays:   s.integer("GATEWAY_LOG_MAX_AGE_DAYS", 30),
		LogCompress:     s.boolean("GATEWAY_LOG_COMPRESS", true),
	}
}
