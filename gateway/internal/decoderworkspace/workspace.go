package decoderworkspace

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/nklyshko/traffic-deck/gateway/internal/install"
	"golang.org/x/sys/unix"
)

type Status string

const (
	StatusBuiltin      Status = "builtin"
	StatusReady        Status = "ready"
	StatusPending      Status = "pending"
	StatusSyncRequired Status = "sync-required"
	StatusUnavailable  Status = "unavailable"
	StatusOverride     Status = "override"
)

// Workspace is bound to an executable-selected install or checkout, never cwd.
type Workspace struct {
	home     string
	checkout string
	prefix   string
	version  string
}

func New(home, checkout, prefix string, version ...string) *Workspace {
	if prefix != "" {
		checkout = ""
	}
	v := ""
	if len(version) > 0 {
		v = version[0]
	}
	return &Workspace{home: home, checkout: checkout, prefix: prefix, version: v}
}

// Launch describes selection, not activation of a live gateway.
type Launch struct {
	Argv        []string `json:"argv"`
	Version     string   `json:"version"`
	EnvID       string   `json:"env_id,omitempty"`
	Status      Status   `json:"status"`
	DesiredHash string   `json:"desired_hash"`
	ActiveHash  string   `json:"active_hash,omitempty"`
	Diagnostics []string `json:"diagnostics,omitempty"`
}

type declarations struct {
	Packages     []string `toml:"packages" json:"packages"`
	Dependencies []string `toml:"dependencies" json:"dependencies"`
	Editable     []string `toml:"editable" json:"editable"`
}

func (d declarations) hash() string { b, _ := json.Marshal(d); return digest(b) }

func declarationState(d declarations) (desired, editable string, err error) {
	var parts []string
	for _, path := range d.Editable {
		for _, name := range []string{"pyproject.toml", "uv.lock"} {
			b, readErr := os.ReadFile(filepath.Join(path, name))
			value := "missing"
			if readErr == nil {
				value = digest(b)
			} else if !os.IsNotExist(readErr) {
				return "", "", readErr
			}
			parts = append(parts, path, name, value)
		}
	}
	editable = digest([]byte(strings.Join(parts, "\x00")))
	return stateHash(d, editable), editable, nil
}

func stateHash(d declarations, editable string) string {
	// Old path-based locks may have silently discarded direct version constraints.
	return digest([]byte("flat-index-v1\x00" + d.hash() + "\x00" + editable))
}

func (d declarations) custom() bool {
	return len(d.Packages)+len(d.Dependencies)+len(d.Editable) > 0
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (w *Workspace) buildVersion() string {
	if w.version != "" {
		return w.version
	}
	if w.prefix != "" {
		var info install.Info
		if _, err := toml.DecodeFile(filepath.Join(w.prefix, "install.toml"), &info); err == nil {
			if info.Version != "" {
				return info.Version
			}
		}
	}
	return install.Version()
}

func versionDir(ver string) string {
	if ver == "" || ver == "." || ver == ".." {
		return "default"
	}
	var b strings.Builder
	b.Grow(len(ver))
	for _, r := range ver {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '+' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "." || out == ".." || strings.Trim(out, ".") == "" {
		return digest([]byte(ver))[:12]
	}
	return out
}

func (w *Workspace) envRoot() string {
	if w.home == "" {
		return ""
	}
	return filepath.Join(w.home, "decoder-env", versionDir(w.buildVersion()))
}

// A clean checkout has no host interpreter yet. Only explicit Sync may prepare it;
// Select and installed startup never provision Python environments.
func (w *Workspace) prepareDevHost(ctx context.Context) error {
	if executable(w.python()) == nil {
		return nil
	}
	unlock, err := lock(ctx, filepath.Join(w.checkout, ".decoder-build", "prepare.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if executable(w.python()) == nil {
		return nil
	}
	hostDir := filepath.Join(w.checkout, "decoders", "host")
	// An inherited UV_PROJECT_ENVIRONMENT must not redirect writes to another venv.
	env := []string{"UV_PROJECT_ENVIRONMENT=" + filepath.Join(hostDir, ".venv")}
	_, err = command(ctx, hostDir, env, "uv", "sync", "--locked", "--no-dev")
	return err
}

func (w *Workspace) python() string {
	if w.prefix != "" {
		return filepath.Join(w.prefix, "venvs", "decoder_host", "bin", "python")
	}
	if w.checkout != "" {
		return filepath.Join(w.checkout, "decoders", "host", ".venv", "bin", "python")
	}
	return ""
}

func command(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s failed: %w: %s", filepath.Base(name), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

const decodersConfigFile = "decoders.toml"

func readConfig(home string) (map[string]any, declarations, error) {
	raw := map[string]any{}
	var d declarations
	if home == "" {
		return raw, d, nil
	}
	_, err := toml.DecodeFile(filepath.Join(home, decodersConfigFile), &raw)
	if os.IsNotExist(err) {
		return raw, d, nil
	}
	if err != nil {
		return nil, d, err
	}
	for key, target := range map[string]*[]string{"packages": &d.Packages, "dependencies": &d.Dependencies, "editable": &d.Editable} {
		v, ok := raw[key]
		if !ok {
			continue
		}
		switch a := v.(type) {
		case []any:
			for _, v := range a {
				s, ok := v.(string)
				if !ok {
					return nil, d, fmt.Errorf("decoders.%s must contain strings", key)
				}
				*target = append(*target, s)
			}
		case []string:
			*target = append(*target, a...)
		default:
			return nil, d, fmt.Errorf("decoders.%s must be an array", key)
		}
	}
	for _, section := range []struct {
		key   string
		specs []string
	}{
		{"packages", d.Packages},
		{"dependencies", d.Dependencies},
	} {
		for idx, s := range section.specs {
			if err := validateSpec(s); err != nil {
				return nil, d, fmt.Errorf("decoders.%s[%d]: %w", section.key, idx, err)
			}
		}
	}
	for _, p := range d.Editable {
		if !filepath.IsAbs(p) {
			return nil, d, errors.New("editable projects must have absolute paths")
		}
	}
	return raw, d, nil
}

const pep508Ident = `[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?`

var directRefPrefix = regexp.MustCompile(
	`^(` + pep508Ident + `)(?:[ \t]*\[[ \t]*(?:` + pep508Ident + `(?:[ \t]*,[ \t]*` + pep508Ident + `)*[ \t]*)?\])?[ \t]*@[ \t]*`,
)

type parsedSpec struct {
	name      string
	rawURL    string
	hasURL    bool
	marker    string
	hasMarker bool
}

func withPackageName(name string, err error) error {
	if name == "" || err == nil {
		return err
	}
	return fmt.Errorf("package %q: %w", name, err)
}

func splitURLAndMarker(s string) (parsedSpec, error) {
	rawURL := s
	var tail string
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		rawURL = s[:idx]
		tail = strings.TrimLeft(s[idx:], " \t")
	}
	if rawURL == "" {
		return parsedSpec{}, errors.New("invalid URL in package specification")
	}
	p := parsedSpec{rawURL: rawURL, hasURL: true}
	if tail != "" {
		if !strings.HasPrefix(tail, ";") {
			return parsedSpec{}, errors.New("invalid package specification")
		}
		marker := strings.TrimSpace(tail[1:])
		if marker == "" {
			return parsedSpec{}, errors.New("invalid environment marker in package specification")
		}
		p.marker = marker
		p.hasMarker = true
	}
	return p, nil
}

// PEP 508 direct-reference URLs may contain semicolons in path segments, so an
// environment marker after a URL must be preceded by whitespace and ';'.
func parseSpec(s string) (parsedSpec, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.ContainsAny(s, "\x00\r\n\f\v") {
		return parsedSpec{}, errors.New("invalid package specification")
	}
	if loc := directRefPrefix.FindStringSubmatchIndex(trimmed); loc != nil {
		name := trimmed[loc[2]:loc[3]]
		p, err := splitURLAndMarker(trimmed[loc[1]:])
		if err != nil {
			return parsedSpec{}, withPackageName(name, err)
		}
		p.name = name
		return p, nil
	}
	firstToken := trimmed
	if idx := strings.IndexAny(trimmed, " \t"); idx >= 0 {
		firstToken = trimmed[:idx]
	}
	if strings.Contains(firstToken, "://") {
		return splitURLAndMarker(trimmed)
	}
	reqPart, marker, hasMarker := strings.Cut(trimmed, ";")
	if strings.Contains(reqPart, "@") || strings.Contains(reqPart, "://") {
		return parsedSpec{}, errors.New("invalid package specification")
	}
	p := parsedSpec{}
	if hasMarker {
		marker = strings.TrimSpace(marker)
		if marker == "" {
			return parsedSpec{}, errors.New("invalid environment marker in package specification")
		}
		p.marker = marker
		p.hasMarker = true
	}
	return p, nil
}

func validateSpec(s string) error {
	p, err := parseSpec(s)
	if err != nil {
		return err
	}
	if p.hasMarker && strings.Contains(p.marker, "://") {
		return withPackageName(p.name, errors.New("URLs are not allowed in environment markers"))
	}
	if p.hasURL {
		return withPackageName(p.name, validateSpecURL(p.rawURL))
	}
	return nil
}

// Package declarations are persisted to decoders.toml before sync (ADR-0016 §6.4),
// so URLs are restricted to supported non-secret components up front.
func validateSpecURL(raw string) error {
	if raw == "" || strings.ContainsAny(raw, " \t") {
		return errors.New("invalid URL in package specification")
	}
	// Never return url.Parse's error verbatim: *url.Error embeds the raw URL and its
	// inner error can echo malformed credentials (e.g. invalid port ":SECRET").
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URL in package specification")
	}
	if u.Opaque != "" {
		return errors.New("invalid URL in package specification")
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "http", "git+https", "git+http", "git+ssh":
		if u.Host == "" {
			return errors.New("package specification URL must include a host")
		}
	case "file", "git+file":
		if u.Path == "" {
			return errors.New("file package specification URL must include a path")
		}
	default:
		return fmt.Errorf("unsupported URL scheme %q in package specification", u.Scheme)
	}
	if u.User != nil {
		return errors.New("credential URLs are not allowed; use Git credential configuration")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return errors.New("URL query parameters are not allowed in package specifications")
	}
	if u.Fragment != "" {
		for _, part := range strings.Split(u.Fragment, "&") {
			key, val, ok := strings.Cut(part, "=")
			if !ok || val == "" {
				return errors.New("unsupported URL fragment in package specification")
			}
			switch strings.ToLower(key) {
			case "subdirectory", "sha256", "sha384", "sha512":
			default:
				return errors.New("unsupported URL fragment in package specification")
			}
		}
	}
	return nil
}

// Add persists the desired declaration even when its subsequent Sync fails.
func (w *Workspace) Add(ctx context.Context, spec string, editable bool) (Launch, error) {
	if w.home == "" {
		return Launch{}, errors.New("decoder workspace requires a home directory")
	}
	if editable {
		p, err := filepath.Abs(spec)
		if err != nil {
			return Launch{}, err
		}
		spec = filepath.Clean(p)
		if _, err = editableName(spec); err != nil {
			return Launch{}, err
		}
	} else if err := validateSpec(spec); err != nil {
		return Launch{}, err
	}
	unlock, err := lock(ctx, filepath.Join(w.home, "decoder-config.lock"))
	if err != nil {
		return Launch{}, err
	}
	raw, d, err := readConfig(w.home)
	if err == nil {
		target := &d.Packages
		if editable {
			target = &d.Editable
		}
		found := false
		for _, v := range *target {
			if v == spec {
				found = true
			}
		}
		if !found {
			*target = append(*target, spec)
		}
		raw["packages"] = d.Packages
		raw["dependencies"] = d.Dependencies
		raw["editable"] = d.Editable
		err = writeTOML(filepath.Join(w.home, decodersConfigFile), raw)
	}
	unlock()
	if err != nil {
		return Launch{}, err
	}
	return w.Sync(ctx, false)
}

var safeID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type activeState struct {
	EnvID              string `toml:"env_id"`
	TrafficDeckVersion string `toml:"trafficdeck_version"`
	SourceDigest       string `toml:"source_digest,omitempty"`
	Prefix             string `toml:"prefix,omitempty"`
	DesiredHash        string `toml:"desired_hash"`
}

func resolveExistingPath(p string) string {
	p = filepath.Clean(p)
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		tail = append([]string{filepath.Base(p)}, tail...)
		p = parent
	}
}

func pathWithin(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// followSymlinkChain resolves symlinks even when the final target no longer exists
// (such as a moved prefix whose old location was deleted).
func followSymlinkChain(path string) (string, bool) {
	cur := path
	sawSymlink := false
	for range 16 {
		fi, err := os.Lstat(cur)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return cur, sawSymlink
		}
		link, err := os.Readlink(cur)
		if err != nil {
			return cur, sawSymlink
		}
		sawSymlink = true
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(cur), link)
		}
		cur = filepath.Clean(link)
	}
	return cur, sawSymlink
}

func (w *Workspace) prefixMismatch(recordedPrefix, python, envDir string) bool {
	if w.prefix == "" {
		return false
	}
	currentPrefix := resolveExistingPath(w.prefix)
	if recordedPrefix != "" && resolveExistingPath(recordedPrefix) != currentPrefix {
		return true
	}
	if target, isLink := followSymlinkChain(python); isLink {
		resolvedTarget := resolveExistingPath(target)
		if !pathWithin(resolvedTarget, currentPrefix) && !pathWithin(resolvedTarget, resolveExistingPath(envDir)) {
			return true
		}
	}
	return false
}

func (w *Workspace) devSourceDigest() (string, error) {
	if w.prefix != "" || w.checkout == "" {
		return "", nil
	}
	_, source, err := w.sourceFiles(hostPackages)
	return source, err
}

func hostArgv(python string, extra ...string) []string {
	argv := make([]string, 0, 4+len(extra))
	argv = append(argv, python, "-I", "-m", "trafficdeck_decoders.host")
	return append(argv, extra...)
}

func (w *Workspace) builtinLaunch(ver, desired string) (Launch, error) {
	result := Launch{Version: ver, DesiredHash: desired, Status: StatusBuiltin}
	if w.python() == "" {
		result.Status = StatusUnavailable
		return result, errors.New("no selected TrafficDeck install or checkout")
	}
	if err := executable(w.python()); err != nil {
		result.Status = StatusUnavailable
		return result, err
	}
	result.Argv = hostArgv(w.python())
	return result, nil
}

func syncRequiredLaunch(ver, desired, msg string) Launch {
	return Launch{Version: ver, DesiredHash: desired, Status: StatusSyncRequired, Diagnostics: []string{msg}}
}

// Select performs no builds, downloads, Python invocations, or writes.
func (w *Workspace) Select(_ context.Context) (Launch, error) {
	// Invalid edits block sync, not an independently validated active generation.
	_, d, configErr := readConfig(w.home)
	var desired string
	if configErr == nil {
		desired, _, configErr = declarationState(d)
	}
	ver := w.buildVersion()
	sourceDigest, err := w.devSourceDigest()
	if err != nil {
		return Launch{Version: ver, DesiredHash: desired, Status: StatusUnavailable}, err
	}
	root := w.envRoot()
	var active activeState
	activeErr := os.ErrNotExist
	if root != "" {
		_, activeErr = toml.DecodeFile(filepath.Join(root, "active.toml"), &active)
	}
	if activeErr == nil {
		if !safeID.MatchString(active.EnvID) {
			return Launch{Version: ver, DesiredHash: desired, Status: StatusUnavailable},
				errors.New("invalid active decoder environment pointer")
		}
		envDir := filepath.Join(root, "envs", active.EnvID)
		python := filepath.Join(envDir, ".venv", "bin", "python")
		var staleMsg string
		switch {
		case active.TrafficDeckVersion != ver:
			staleMsg = fmt.Sprintf("decoder environment was built for TrafficDeck %s (current: %s); run trafficdeck decoders sync", active.TrafficDeckVersion, ver)
		case sourceDigest != "" && active.SourceDigest != sourceDigest:
			staleMsg = "first-party decoder sources changed; run trafficdeck decoders sync"
		case w.prefixMismatch(active.Prefix, python, envDir):
			staleMsg = "installed TrafficDeck prefix moved; run trafficdeck decoders sync"
		}
		if staleMsg != "" {
			if configErr == nil && !d.custom() {
				return w.builtinLaunch(ver, desired)
			}
			return syncRequiredLaunch(ver, desired, staleMsg), nil
		}
		if err := executable(python); err != nil {
			return Launch{Version: ver, EnvID: active.EnvID, DesiredHash: desired, Status: StatusUnavailable},
				fmt.Errorf("selected decoder environment unavailable: %w", err)
		}
		launch := Launch{
			Argv:        hostArgv(python),
			Version:     ver,
			EnvID:       active.EnvID,
			Status:      StatusReady,
			DesiredHash: desired,
			ActiveHash:  active.DesiredHash,
		}
		if configErr != nil || desired != active.DesiredHash {
			launch.Status = StatusPending
		}
		if configErr != nil {
			launch.Diagnostics = []string{"pending configuration: check decoders.toml and run trafficdeck decoders sync"}
		}
		return launch, nil
	}
	if configErr != nil {
		return Launch{Version: ver, Status: StatusUnavailable}, configErr
	}
	if !os.IsNotExist(activeErr) {
		return Launch{Version: ver, DesiredHash: desired, Status: StatusUnavailable}, activeErr
	}
	if d.custom() {
		return syncRequiredLaunch(ver, desired,
			"configured decoder packages need an explicit sync; run trafficdeck decoders sync"), nil
	}
	return w.builtinLaunch(ver, desired)
}

func executable(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("%s is not executable", path)
	}
	return nil
}

// Sync builds a new environment at its final path, probes discovery, atomically
// updates active.toml, and prunes older environments (keeping at most the previous
// active one for any still-running host). When decoders.toml is empty, Sync makes no
// uv calls or writes to $TRAFFIC_DECK_HOME (probing standalone decoders/*.py files
// when present, or removing an obsolete active.toml to return to the prebuilt host).
func (w *Workspace) Sync(ctx context.Context, update bool) (Launch, error) {
	if w.prefix == "" && w.checkout != "" {
		if err := w.prepareDevHost(ctx); err != nil {
			return Launch{}, err
		}
	}
	_, d, err := readConfig(w.home)
	if err != nil {
		return Launch{}, err
	}
	root := w.envRoot()
	if !d.custom() {
		if root == "" {
			return w.selectAndProbe(ctx, d)
		}
		if _, err := os.Stat(filepath.Join(root, "active.toml")); err != nil {
			return w.selectAndProbe(ctx, d)
		}
	} else if root == "" {
		return Launch{}, errors.New("decoder workspace requires a home directory")
	}
	unlock, err := lock(ctx, filepath.Join(root, "sync.lock"))
	if err != nil {
		return Launch{}, err
	}
	defer unlock()
	_, d, err = readConfig(w.home)
	if err != nil {
		return Launch{}, err
	}
	if !d.custom() {
		return w.clearActiveLocked(ctx, root, d)
	}
	if executable(w.python()) != nil {
		return Launch{}, fmt.Errorf("prepared decoder host Python unavailable: %s", w.python())
	}
	artifacts, source, err := w.artifacts(ctx, hostPackages)
	if err != nil {
		return Launch{}, err
	}
	ver := w.buildVersion()
	desired, _, err := declarationState(d)
	if err != nil {
		return Launch{}, err
	}
	if !update {
		selected, selectErr := w.Select(ctx)
		if selectErr == nil && selected.EnvID != "" && selected.Status == StatusReady && selected.DesiredHash == desired {
			if err := w.probeDiscovery(ctx, "", nil, selected.Argv[0], selected.Version, d); err != nil {
				return Launch{}, err
			}
			return selected, nil
		}
	}
	nonce := make([]byte, 16)
	if _, err = rand.Read(nonce); err != nil {
		return Launch{}, err
	}
	envID := hex.EncodeToString(nonce)
	dir := filepath.Join(root, "envs", envID)
	if err = os.MkdirAll(filepath.Join(dir, "wheels"), 0700); err != nil {
		return Launch{}, err
	}
	// Failed builds are disposable; the active environment is never touched or removed.
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(dir)
		}
	}()
	for _, a := range artifacts {
		if err = copyFile(a.Path, filepath.Join(dir, "wheels", filepath.Base(a.Path))); err != nil {
			return Launch{}, err
		}
	}
	proj, err := project(d, artifacts)
	if err != nil {
		return Launch{}, err
	}
	if err = writeTOML(filepath.Join(dir, "pyproject.toml"), proj); err != nil {
		return Launch{}, err
	}
	var prev activeState
	prevID := ""
	if _, err = toml.DecodeFile(filepath.Join(root, "active.toml"), &prev); err == nil {
		if safeID.MatchString(prev.EnvID) {
			prevID = prev.EnvID
			prevLock := filepath.Join(root, "envs", prevID, "uv.lock")
			if _, statErr := os.Stat(prevLock); statErr == nil {
				if err = copyFile(prevLock, filepath.Join(dir, "uv.lock")); err != nil {
					return Launch{}, fmt.Errorf("preserve selected lock: %w", err)
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return Launch{}, err
	}
	args := []string{"sync", "--python", w.python(), "--no-python-downloads"}
	if update {
		args = append(args, "--upgrade", "--refresh")
	}
	env := []string{"UV_PROJECT_ENVIRONMENT=" + filepath.Join(dir, ".venv"), "UV_PYTHON_DOWNLOADS=never", "UV_NO_SOURCES=false"}
	if _, err = command(ctx, dir, env, "uv", args...); err != nil {
		return Launch{}, err
	}
	python := filepath.Join(dir, ".venv", "bin", "python")
	if err = executable(python); err != nil {
		return Launch{}, err
	}
	if _, err = command(ctx, dir, env, "uv", "pip", "check", "--python", python); err != nil {
		return Launch{}, err
	}
	if err = w.probeDiscovery(ctx, dir, env, python, ver, d); err != nil {
		return Launch{}, err
	}
	var recordedPrefix string
	if w.prefix != "" {
		recordedPrefix = resolveExistingPath(w.prefix)
	}
	next := activeState{
		EnvID:              envID,
		TrafficDeckVersion: ver,
		SourceDigest:       source,
		Prefix:             recordedPrefix,
		DesiredHash:        desired,
	}
	if err = writeTOML(filepath.Join(root, "active.toml"), next); err != nil {
		return Launch{}, err
	}
	success = true
	pruneOldEnvs(filepath.Join(root, "envs"), envID, prevID)
	pruneDirtyVersionDirs(filepath.Join(w.home, "decoder-env"), versionDir(ver))
	return Launch{
		Argv:        hostArgv(python),
		Version:     ver,
		EnvID:       envID,
		Status:      StatusReady,
		DesiredHash: desired,
		ActiveHash:  desired,
	}, nil
}

func hasLocalDecoderFiles(home string) bool {
	if home == "" {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(home, "decoders"))
	if err != nil {
		return !os.IsNotExist(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".py") {
			return true
		}
	}
	return false
}

func (w *Workspace) selectAndProbe(ctx context.Context, d declarations) (Launch, error) {
	launch, err := w.Select(ctx)
	if err != nil {
		return launch, err
	}
	// Empty sync without local files stays a zero-subprocess no-op (ADR-0017 / ADR-0016 §6.4).
	if launch.Status == StatusBuiltin && len(launch.Argv) > 0 && hasLocalDecoderFiles(w.home) {
		if err := w.probeDiscovery(ctx, "", nil, launch.Argv[0], launch.Version, d); err != nil {
			return Launch{}, err
		}
	}
	return launch, nil
}

func (w *Workspace) probeDiscovery(ctx context.Context, dir string, extraEnv []string, python, ver string, d declarations) error {
	probeArgv := hostArgv(python, "--probe")
	probeEnv := append(append([]string(nil), extraEnv...), "TRAFFIC_DECK_HOME="+w.home, "TRAFFICDECK_VERSION="+ver)
	out, probeErr := command(ctx, dir, probeEnv, probeArgv[0], probeArgv[1:]...)
	var probe struct {
		APIVersion         int               `json:"api_version"`
		Diagnostics        []probeDiagnostic `json:"diagnostics"`
		EntryPointPackages []string          `json:"entry_point_packages"`
		InstalledPackages  []string          `json:"installed_packages"`
	}
	unmarshalErr := json.Unmarshal(out, &probe)
	if probeErr != nil {
		if unmarshalErr == nil && probe.APIVersion == 1 && len(probe.Diagnostics) > 0 {
			return fmt.Errorf("decoder discovery probe diagnostics: %s", formatProbeDiagnostics(probe.Diagnostics))
		}
		return fmt.Errorf("decoder discovery probe: %w", probeErr)
	}
	if unmarshalErr != nil {
		return fmt.Errorf("invalid decoder discovery probe: %w", unmarshalErr)
	}
	if probe.APIVersion != 1 {
		return fmt.Errorf("decoder discovery probe contract: got %d, want 1", probe.APIVersion)
	}
	// Any discovery diagnostic (including local files) intentionally blocks activation (ADR-0016 §6.5).
	if len(probe.Diagnostics) > 0 {
		return fmt.Errorf("decoder discovery probe diagnostics: %s", formatProbeDiagnostics(probe.Diagnostics))
	}
	var installed map[string]bool
	if probe.InstalledPackages != nil {
		installed = make(map[string]bool, len(probe.InstalledPackages))
		for _, pkg := range probe.InstalledPackages {
			installed[normalize(pkg)] = true
		}
	}
	required, err := requiredDecoderPackages(d, installed)
	if err != nil {
		return err
	}
	if len(required) > 0 {
		found := make(map[string]bool, len(probe.EntryPointPackages))
		for _, pkg := range probe.EntryPointPackages {
			found[normalize(pkg)] = true
		}
		var missing []string
		for _, pkg := range required {
			if !found[pkg] {
				missing = append(missing, pkg)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("configured decoder package(s) exported no trafficdeck.decoders entry points: %s", strings.Join(missing, ", "))
		}
	}
	return nil
}

func (w *Workspace) clearActiveLocked(ctx context.Context, root string, d declarations) (Launch, error) {
	desired, _, err := declarationState(d)
	if err != nil {
		return Launch{Status: StatusUnavailable}, err
	}
	launch, err := w.builtinLaunch(w.buildVersion(), desired)
	if err != nil {
		return launch, err
	}
	if err := w.probeDiscovery(ctx, "", nil, launch.Argv[0], launch.Version, d); err != nil {
		return Launch{}, err
	}
	var prev activeState
	_, _ = toml.DecodeFile(filepath.Join(root, "active.toml"), &prev)
	if err := os.Remove(filepath.Join(root, "active.toml")); err != nil && !os.IsNotExist(err) {
		return Launch{}, err
	}
	pruneOldEnvs(filepath.Join(root, "envs"), prev.EnvID, "")
	return launch, nil
}

// pruneOldEnvs removes superseded environments while keeping keepA (current) and
// keepB (immediately previous, which a still-running gateway may still execute).
func pruneOldEnvs(envsDir, keepA, keepB string) {
	entries, err := os.ReadDir(envsDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == keepA || name == keepB {
			continue
		}
		_ = os.RemoveAll(filepath.Join(envsDir, name))
	}
}

func isDirtyVersion(ver string) bool {
	return strings.HasSuffix(ver, ".dirty") || strings.Contains(ver, ".dirty.")
}

// Dirty installs get content-hashed version dirs; prune superseded dirty version dirs
// on sync so repeated ALLOW_DIRTY=1 reinstalls do not accumulate stale environments,
// while leaving clean version dirs intact for rollback.
func pruneDirtyVersionDirs(baseDir, keep string) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == keep || !isDirtyVersion(name) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(baseDir, name))
	}
}

func editableName(path string) (string, error) {
	var p struct {
		Project struct {
			Name string `toml:"name"`
		} `toml:"project"`
	}
	if _, err := toml.DecodeFile(filepath.Join(path, "pyproject.toml"), &p); err != nil {
		return "", err
	}
	if !packageName.MatchString(p.Project.Name) {
		return "", errors.New("editable project needs a static valid project.name")
	}
	return normalize(p.Project.Name), nil
}

var packageName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
var requirementName = regexp.MustCompile(`^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s|$|[\[;@=<>!~(])`)

func normalize(s string) string {
	return regexp.MustCompile(`[-_.]+`).ReplaceAllString(strings.ToLower(s), "-")
}

func requirementPackageName(spec string) (string, error) {
	m := requirementName.FindStringSubmatch(spec)
	if m == nil {
		return "", fmt.Errorf("cannot determine distribution name from package specification %q", spec)
	}
	return normalize(m[1]), nil
}

// requiredDecoderPackages returns the normalized distribution names that must export
// at least one trafficdeck.decoders entry point: configured packages and editable
// projects, excluding ordinary helper dependencies. When installed is non-nil (reported
// by --probe), marker-qualified requirements that uv sync did not install for the target
// interpreter are skipped.
func requiredDecoderPackages(d declarations, installed map[string]bool) ([]string, error) {
	seen := map[string]bool{}
	for _, spec := range d.Packages {
		name, err := requirementPackageName(spec)
		if err != nil {
			return nil, err
		}
		if installed != nil {
			if p, err := parseSpec(spec); err == nil && p.hasMarker && !installed[name] {
				continue
			}
		}
		seen[name] = true
	}
	for _, path := range d.Editable {
		name, err := editableName(path)
		if err != nil {
			return nil, err
		}
		seen[name] = true
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func project(d declarations, wheels []Wheel) (map[string]any, error) {
	deps := append(append([]string{}, d.Packages...), d.Dependencies...)
	sources := map[string]any{}
	// A path source replaces user version constraints; an explicit index preserves them.
	const index = "trafficdeck-wheels"
	for _, a := range wheels {
		deps = append(deps, a.Name+"=="+a.Version)
		sources[a.Name] = map[string]any{"index": index}
	}
	for _, path := range d.Editable {
		name, err := editableName(path)
		if err != nil {
			return nil, err
		}
		if _, ok := sources[name]; ok {
			return nil, fmt.Errorf("editable project %s conflicts with a pinned first-party distribution", name)
		}
		sources[name] = map[string]any{"path": path, "editable": true}
		deps = append(deps, name)
	}
	return map[string]any{
		"project": map[string]any{
			"name":            "trafficdeck-decoder-environment",
			"version":         "0.0.0",
			"requires-python": ">=3.12",
			"dependencies":    deps,
		},
		"tool": map[string]any{
			"uv": map[string]any{
				"package": false,
				"sources": sources,
				"index": []map[string]any{{
					"name": index, "url": "./wheels", "format": "flat", "explicit": true,
				}},
			},
		},
	}, nil
}

func lock(ctx context.Context, path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func writeTOML(path string, v any) error {
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(v); err != nil {
		return err
	}
	return atomicWrite(path, b.Bytes(), 0600)
}

func atomicWrite(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return atomicWrite(to, b, 0600)
}

type probeDiagnostic struct {
	Source string `json:"source"`
	Name   string `json:"name"`
	Error  string `json:"error"`
}

func formatProbeDiagnostics(diags []probeDiagnostic) string {
	parts := make([]string, 0, len(diags))
	for _, diag := range diags {
		prefix := diag.Source
		if diag.Name != "" {
			if prefix != "" {
				prefix += " (" + diag.Name + ")"
			} else {
				prefix = diag.Name
			}
		}
		switch {
		case prefix != "" && diag.Error != "":
			parts = append(parts, prefix+": "+diag.Error)
		case diag.Error != "":
			parts = append(parts, diag.Error)
		case prefix != "":
			parts = append(parts, prefix)
		}
	}
	return strings.Join(parts, "; ")
}

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
