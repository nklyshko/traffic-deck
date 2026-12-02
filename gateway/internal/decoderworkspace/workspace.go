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
	"golang.org/x/sys/unix"
)

// Workspace is bound to an executable-selected install or checkout, never cwd.
type Workspace struct{ home, checkout, prefix string }

func New(home, checkout, prefix string) *Workspace {
	if prefix != "" {
		checkout = ""
	}
	return &Workspace{home: home, checkout: checkout, prefix: prefix}
}

// Launch describes selection, not activation of a live gateway.
type Launch struct {
	Argv        []string `json:"argv"`
	RuntimeID   string   `json:"runtime_id"`
	Generation  string   `json:"generation"`
	Status      string   `json:"status"`
	DesiredHash string   `json:"desired_hash"`
	ActiveHash  string   `json:"active_hash"`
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
func (d declarations) custom() bool { return len(d.Packages)+len(d.Dependencies)+len(d.Editable) > 0 }
func digest(b []byte) string        { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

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
func (w *Workspace) abi(ctx context.Context) (string, error) {
	p := w.python()
	if p == "" {
		return "", errors.New("no selected TrafficDeck install or checkout")
	}
	out, err := command(ctx, "", nil, p, "-I", "-c", `import json,sys,sysconfig; print(json.dumps([sys.implementation.name,sys.implementation.cache_tag,sysconfig.get_config_var("SOABI"),sysconfig.get_platform(),list(sys.version_info[:3])]))`)
	if err != nil {
		return "", fmt.Errorf("prepared decoder host Python unavailable: %w", err)
	}
	var identity []any
	if err = json.Unmarshal(out, &identity); err != nil || len(identity) < 4 {
		return "", errors.New("invalid Python ABI response")
	}
	normalized, _ := json.Marshal(identity)
	return string(normalized), nil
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

// Select performs no builds, downloads or writes, even when a sync is required.
func (w *Workspace) Select(ctx context.Context) (Launch, error) {
	_, d, err := readConfig(w.home)
	if err != nil {
		return Launch{}, err
	}
	desired, _, err := declarationState(d)
	if err != nil {
		return Launch{Status: "unavailable"}, err
	}
	result := Launch{DesiredHash: desired}
	artifacts, source, err := w.artifacts(ctx, false, hostPackages)
	if err != nil {
		result.Status = "unavailable"
		return result, err
	}
	abi, err := w.abi(ctx)
	if err != nil {
		result.Status = "unavailable"
		return result, err
	}
	result.RuntimeID = runtimeID(artifacts, abi, source)
	root := filepath.Join(w.home, "decoder-runtimes", result.RuntimeID)
	var active activePointer
	err = os.ErrNotExist
	if w.home != "" {
		_, err = toml.DecodeFile(filepath.Join(root, "active.toml"), &active)
	}
	if err == nil {
		if !safeID.MatchString(active.Generation) {
			result.Status = "unavailable"
			return result, errors.New("invalid active decoder generation")
		}
		path := filepath.Join(root, "generations", active.Generation)
		var meta generationMetadata
		if _, err = toml.DecodeFile(filepath.Join(path, "generation.toml"), &meta); err != nil {
			result.Status = "unavailable"
			return result, fmt.Errorf("selected decoder generation unavailable: %w", err)
		}
		if meta.RuntimeID != result.RuntimeID || meta.Generation != active.Generation {
			result.Status = "unavailable"
			return result, errors.New("selected decoder generation identity mismatch")
		}
		if err = validateGeneration(path, meta, artifacts); err != nil {
			result.Status = "unavailable"
			return result, fmt.Errorf("selected decoder generation unavailable: %w", err)
		}
		python := filepath.Join(path, ".venv", "bin", "python")
		if err = executable(python); err != nil {
			result.Status = "unavailable"
			return result, fmt.Errorf("selected decoder generation unavailable: %w", err)
		}
		result.Argv = []string{python, "-I", "-m", "trafficdeck_decoders.host"}
		result.Generation = active.Generation
		result.ActiveHash = meta.DesiredHash
		result.Status = "ready"
		if result.DesiredHash != result.ActiveHash {
			result.Status = "pending"
		}
		return result, nil
	}
	if !os.IsNotExist(err) {
		result.Status = "unavailable"
		return result, err
	}
	if err = executable(w.python()); err != nil {
		result.Status = "unavailable"
		return result, err
	}
	result.Argv = []string{w.python(), "-I", "-m", "trafficdeck_decoders.host"}
	result.Status = "builtin"
	if d.custom() {
		result.Status = "sync-required"
		result.Diagnostics = []string{"configured decoder packages need an explicit sync for this runtime; using built-ins only"}
	}
	return result, nil
}
func (w *Workspace) Status(ctx context.Context) (Launch, error) { return w.Select(ctx) }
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

var safeID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type activePointer struct {
	Generation string `toml:"generation"`
}
type generationMetadata struct {
	RuntimeID    string       `toml:"runtime_id"`
	Generation   string       `toml:"generation"`
	DesiredHash  string       `toml:"desired_hash"`
	LockHash     string       `toml:"lock_sha256"`
	ProjectHash  string       `toml:"project_sha256"`
	EditableHash string       `toml:"editable_metadata_sha256"`
	PythonABI    string       `toml:"python_abi"`
	SourceDigest string       `toml:"source_digest"`
	Requested    declarations `toml:"requested"`
	Artifacts    []Wheel      `toml:"artifacts"`
}

func validateGeneration(dir string, meta generationMetadata, expected []Wheel) error {
	b, err := os.ReadFile(filepath.Join(dir, "uv.lock"))
	if err != nil {
		return err
	}
	if digest(b) != meta.LockHash || stateHash(meta.Requested, meta.EditableHash) != meta.DesiredHash {
		return errors.New("generation metadata or lock checksum mismatch")
	}
	b, err = os.ReadFile(filepath.Join(dir, "pyproject.toml"))
	if err != nil {
		return err
	}
	if digest(b) != meta.ProjectHash {
		return errors.New("generation project checksum mismatch")
	}
	actual, err := wheelsAt(filepath.Join(dir, "wheels"), hostPackages)
	if err != nil {
		return err
	}
	if runtimeID(actual, "", "") != runtimeID(expected, "", "") || runtimeID(meta.Artifacts, "", "") != runtimeID(expected, "", "") {
		return errors.New("generation first-party artifact checksum mismatch")
	}
	return nil
}

func runtimeID(wheels []Wheel, abi, source string) string {
	parts := []string{abi, source}
	for _, a := range wheels {
		parts = append(parts, a.Name, a.Version, a.SHA256)
	}
	return digest([]byte(strings.Join(parts, "\x00")))
}

// Sync builds at final paths; only the atomic pointer write can change selection.
func (w *Workspace) Sync(ctx context.Context, update bool) (Launch, error) {
	if w.home == "" {
		return Launch{}, errors.New("decoder workspace requires a home directory")
	}
	if w.prefix == "" && w.checkout != "" {
		if err := w.prepareDevHost(ctx); err != nil {
			return Launch{}, err
		}
	}
	artifacts, source, err := w.artifacts(ctx, true, hostPackages)
	if err != nil {
		return Launch{}, err
	}
	abi, err := w.abi(ctx)
	if err != nil {
		return Launch{}, err
	}
	id := runtimeID(artifacts, abi, source)
	root := filepath.Join(w.home, "decoder-runtimes", id)
	unlock, err := lock(ctx, filepath.Join(root, "sync.lock"))
	if err != nil {
		return Launch{}, err
	}
	defer unlock()
	_, d, err := readConfig(w.home)
	if err != nil {
		return Launch{}, err
	}
	desired, editableHash, err := declarationState(d)
	if err != nil {
		return Launch{}, err
	}
	if !update {
		selected, selectErr := w.Select(ctx)
		if selectErr == nil && selected.RuntimeID == id && selected.Generation != "" && selected.Status == "ready" && selected.DesiredHash == desired {
			return selected, nil
		}
	}
	nonce := make([]byte, 16)
	if _, err = rand.Read(nonce); err != nil {
		return Launch{}, err
	}
	gen := hex.EncodeToString(nonce)
	dir := filepath.Join(root, "generations", gen)
	if err = os.MkdirAll(filepath.Join(dir, "wheels"), 0700); err != nil {
		return Launch{}, err
	}
	// Failed generations are disposable; the active one is never touched or removed.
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
	project, err := project(d, artifacts)
	if err != nil {
		return Launch{}, err
	}
	if err = writeTOML(filepath.Join(dir, "pyproject.toml"), project); err != nil {
		return Launch{}, err
	}
	var active activePointer
	if _, err = toml.DecodeFile(filepath.Join(root, "active.toml"), &active); err == nil {
		if !safeID.MatchString(active.Generation) {
			return Launch{}, errors.New("invalid active decoder generation")
		}
		if err = copyFile(filepath.Join(root, "generations", active.Generation, "uv.lock"), filepath.Join(dir, "uv.lock")); err != nil {
			return Launch{}, fmt.Errorf("preserve selected lock: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return Launch{}, err
	}
	args := []string{"sync", "--python", w.python(), "--no-python-downloads"}
	if update {
		args = append(args, "--upgrade")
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
	out, err := command(ctx, dir, append(env, "TRAFFIC_DECK_HOME="+w.home, "DECODER_RUNTIME_ID="+id, "DECODER_GENERATION="+gen), python, "-I", "-m", "trafficdeck_decoders.host", "--probe")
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
	lockBytes, err := os.ReadFile(filepath.Join(dir, "uv.lock"))
	if err != nil {
		return Launch{}, err
	}
	projectBytes, err := os.ReadFile(filepath.Join(dir, "pyproject.toml"))
	if err != nil {
		return Launch{}, err
	}
	meta := generationMetadata{RuntimeID: id, Generation: gen, DesiredHash: desired, LockHash: digest(lockBytes), ProjectHash: digest(projectBytes), EditableHash: editableHash, PythonABI: abi, SourceDigest: source, Requested: d, Artifacts: artifacts}
	if err = writeTOML(filepath.Join(dir, "generation.toml"), meta); err != nil {
		return Launch{}, err
	}
	if err = writeTOML(filepath.Join(root, "active.toml"), activePointer{Generation: gen}); err != nil {
		return Launch{}, err
	}
	success = true
	return Launch{Argv: []string{python, "-I", "-m", "trafficdeck_decoders.host"}, RuntimeID: id, Generation: gen, Status: "ready", DesiredHash: desired, ActiveHash: desired}, nil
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
	return map[string]any{"project": map[string]any{"name": "trafficdeck-decoder-environment", "version": "0.0.0", "requires-python": ">=3.12", "dependencies": deps}, "tool": map[string]any{"uv": map[string]any{"package": false, "sources": sources}}}, nil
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
