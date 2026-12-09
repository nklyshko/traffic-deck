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

// Status describes the decoder environment selection state.
type Status string

const (
	StatusBuiltin      Status = "builtin"
	StatusReady        Status = "ready"
	StatusPending      Status = "pending"
	StatusSyncRequired Status = "sync-required"
	StatusUnavailable  Status = "unavailable"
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
	return digest([]byte(d.hash() + "\x00" + editable))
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

func (w *Workspace) envRoot() string {
	if w.prefix == "" && w.checkout != "" {
		return filepath.Join(w.checkout, ".decoder-build", "decoder-env")
	}
	if w.home == "" {
		return ""
	}
	return filepath.Join(w.home, "decoder-env")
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
	_, err = command(ctx, filepath.Join(w.checkout, "decoders", "host"), nil, "uv", "sync", "--locked", "--no-dev")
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
		return nil, fmt.Errorf("%s failed: %w: %s", filepath.Base(name), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func readConfig(home string) (map[string]any, declarations, error) {
	raw := map[string]any{}
	var d declarations
	if home == "" {
		return raw, d, nil
	}
	_, err := toml.DecodeFile(filepath.Join(home, "config.toml"), &raw)
	if os.IsNotExist(err) {
		return raw, d, nil
	}
	if err != nil {
		return nil, d, err
	}
	if v, ok := raw["decoders"]; ok {
		table, ok := v.(map[string]any)
		if !ok {
			return nil, d, errors.New("config decoders must be a table")
		}
		for key, target := range map[string]*[]string{"packages": &d.Packages, "dependencies": &d.Dependencies, "editable": &d.Editable} {
			v, ok := table[key]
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
	}
	for _, s := range append(append([]string{}, d.Packages...), d.Dependencies...) {
		if err := validateSpec(s); err != nil {
			return nil, d, err
		}
	}
	for _, p := range d.Editable {
		if !filepath.IsAbs(p) {
			return nil, d, errors.New("editable projects must have absolute paths")
		}
	}
	return raw, d, nil
}

var credentialURL = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*://)[^/\s]*@`)

func validateSpec(s string) error {
	if strings.TrimSpace(s) == "" || strings.HasPrefix(strings.TrimSpace(s), "-") || strings.ContainsAny(s, "\x00\r\n") {
		return errors.New("invalid package specification")
	}
	if credentialURL.MatchString(s) {
		return errors.New("credential URLs are not allowed; use Git credential configuration")
	}
	lower := strings.ToLower(s)
	for _, key := range []string{"password=", "token=", "access_token=", "auth="} {
		if strings.Contains(lower, key) {
			return errors.New("credentials must not be recorded in package specifications")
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
		table, _ := raw["decoders"].(map[string]any)
		if table == nil {
			table = map[string]any{}
			raw["decoders"] = table
		}
		table["packages"] = d.Packages
		table["dependencies"] = d.Dependencies
		table["editable"] = d.Editable
		err = writeTOML(filepath.Join(w.home, "config.toml"), raw)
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
	DesiredHash        string `toml:"desired_hash"`
}

func (w *Workspace) devSourceDigest() (string, error) {
	if w.prefix != "" || w.checkout == "" {
		return "", nil
	}
	_, source, err := w.sourceFiles(hostPackages)
	return source, err
}

func (w *Workspace) builtinLaunch(ver, desired string, status Status, diagnostics ...string) (Launch, error) {
	result := Launch{Version: ver, DesiredHash: desired, Status: status, Diagnostics: diagnostics}
	if w.python() == "" {
		result.Status = StatusUnavailable
		return result, errors.New("no selected TrafficDeck install or checkout")
	}
	if err := executable(w.python()); err != nil {
		result.Status = StatusUnavailable
		return result, err
	}
	result.Argv = []string{w.python(), "-I", "-m", "trafficdeck_decoders.host"}
	return result, nil
}

// Select performs no builds, downloads, Python invocations, or writes.
func (w *Workspace) Select(_ context.Context) (Launch, error) {
	_, d, err := readConfig(w.home)
	if err != nil {
		return Launch{Status: StatusUnavailable}, err
	}
	desired, _, err := declarationState(d)
	if err != nil {
		return Launch{Status: StatusUnavailable}, err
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
		if active.TrafficDeckVersion != ver {
			if !d.custom() {
				return w.builtinLaunch(ver, desired, StatusBuiltin)
			}
			return w.builtinLaunch(ver, desired, StatusSyncRequired,
				fmt.Sprintf("decoder environment was built for TrafficDeck %s (current: %s); run trafficdeck decoders sync", active.TrafficDeckVersion, ver))
		}
		if sourceDigest != "" && active.SourceDigest != sourceDigest {
			if !d.custom() {
				return w.builtinLaunch(ver, desired, StatusBuiltin)
			}
			return w.builtinLaunch(ver, desired, StatusSyncRequired,
				"first-party decoder sources changed; run trafficdeck decoders sync")
		}
		python := filepath.Join(root, "envs", active.EnvID, ".venv", "bin", "python")
		if err := executable(python); err != nil {
			return Launch{Version: ver, EnvID: active.EnvID, DesiredHash: desired, Status: StatusUnavailable},
				fmt.Errorf("selected decoder environment unavailable: %w", err)
		}
		status := StatusReady
		if desired != active.DesiredHash {
			status = StatusPending
		}
		return Launch{
			Argv:        []string{python, "-I", "-m", "trafficdeck_decoders.host"},
			Version:     ver,
			EnvID:       active.EnvID,
			Status:      status,
			DesiredHash: desired,
			ActiveHash:  active.DesiredHash,
		}, nil
	}
	if !os.IsNotExist(activeErr) {
		return Launch{Version: ver, DesiredHash: desired, Status: StatusUnavailable}, activeErr
	}
	if d.custom() {
		return w.builtinLaunch(ver, desired, StatusSyncRequired,
			"configured decoder packages need an explicit sync; using built-in host only")
	}
	return w.builtinLaunch(ver, desired, StatusBuiltin)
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
// active one for any still-running host). When [decoders] is empty, Sync is a no-op
// (or removes an obsolete active.toml to return to the prebuilt host).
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
		return w.syncEmpty(ctx, root)
	}
	if root == "" {
		return Launch{}, errors.New("decoder workspace requires a home directory")
	}
	if executable(w.python()) != nil {
		return Launch{}, fmt.Errorf("prepared decoder host Python unavailable: %s", w.python())
	}
	artifacts, source, err := w.artifacts(ctx, true, hostPackages)
	if err != nil {
		return Launch{}, err
	}
	ver := w.buildVersion()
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
		return w.clearActiveLocked(ctx, root)
	}
	desired, _, err := declarationState(d)
	if err != nil {
		return Launch{}, err
	}
	if !update {
		selected, selectErr := w.Select(ctx)
		if selectErr == nil && selected.EnvID != "" && selected.Status == StatusReady && selected.DesiredHash == desired {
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
	out, err := command(ctx, dir, append(env, "TRAFFIC_DECK_HOME="+w.home, "TRAFFICDECK_VERSION="+ver), python, "-I", "-m", "trafficdeck_decoders.host", "--probe")
	if err != nil {
		return Launch{}, fmt.Errorf("decoder discovery probe: %w", err)
	}
	var probe struct {
		APIVersion  int               `json:"api_version"`
		Diagnostics []json.RawMessage `json:"diagnostics"`
	}
	if err = json.Unmarshal(out, &probe); err != nil {
		return Launch{}, fmt.Errorf("invalid decoder discovery probe: %w", err)
	}
	if probe.APIVersion != 1 {
		return Launch{}, fmt.Errorf("decoder discovery probe contract: got %d, want 1", probe.APIVersion)
	}
	if len(probe.Diagnostics) > 0 {
		return Launch{}, fmt.Errorf("decoder discovery probe diagnostics: %s", out)
	}
	next := activeState{
		EnvID:              envID,
		TrafficDeckVersion: ver,
		SourceDigest:       source,
		DesiredHash:        desired,
	}
	if err = writeTOML(filepath.Join(root, "active.toml"), next); err != nil {
		return Launch{}, err
	}
	success = true
	pruneOldEnvs(filepath.Join(root, "envs"), envID, prevID)
	return Launch{
		Argv:        []string{python, "-I", "-m", "trafficdeck_decoders.host"},
		Version:     ver,
		EnvID:       envID,
		Status:      StatusReady,
		DesiredHash: desired,
		ActiveHash:  desired,
	}, nil
}

func (w *Workspace) syncEmpty(ctx context.Context, root string) (Launch, error) {
	if root != "" {
		if _, err := os.Stat(filepath.Join(root, "active.toml")); err == nil {
			unlock, lockErr := lock(ctx, filepath.Join(root, "sync.lock"))
			if lockErr != nil {
				return Launch{}, lockErr
			}
			defer unlock()
			return w.clearActiveLocked(ctx, root)
		}
	}
	return w.Select(ctx)
}

func (w *Workspace) clearActiveLocked(ctx context.Context, root string) (Launch, error) {
	var prev activeState
	_, _ = toml.DecodeFile(filepath.Join(root, "active.toml"), &prev)
	if err := os.Remove(filepath.Join(root, "active.toml")); err != nil && !os.IsNotExist(err) {
		return Launch{}, err
	}
	pruneOldEnvs(filepath.Join(root, "envs"), prev.EnvID, "")
	return w.Select(ctx)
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

func normalize(s string) string {
	return regexp.MustCompile(`[-_.]+`).ReplaceAllString(strings.ToLower(s), "-")
}

func project(d declarations, wheels []Wheel) (map[string]any, error) {
	deps := append(append([]string{}, d.Packages...), d.Dependencies...)
	sources := map[string]any{}
	for _, a := range wheels {
		deps = append(deps, a.Name+"=="+a.Version)
		sources[a.Name] = map[string]any{"path": filepath.ToSlash(filepath.Join("wheels", filepath.Base(a.Path)))}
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

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
