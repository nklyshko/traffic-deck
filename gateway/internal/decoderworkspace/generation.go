package decoderworkspace

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/google/uuid"
)

type pointer struct {
	ID       string `toml:"env_id"`
	Previous string `toml:"previous,omitempty"`
	Runtime  string `toml:"runtime_hash"`
}

func (w *Workspace) root() string         { return filepath.Join(w.home, "decoder-env") }
func (w *Workspace) dir(id string) string { return filepath.Join(w.root(), "envs", id) }

func (w *Workspace) current() (pointer, error) {
	var p pointer
	_, err := toml.DecodeFile(filepath.Join(w.root(), "current.toml"), &p)
	if errors.Is(err, os.ErrNotExist) {
		return pointer{}, nil
	}
	if err != nil {
		return p, err
	}
	for _, id := range []string{p.ID, p.Previous} {
		if id != "" && uuid.Validate(id) != nil {
			return p, errors.New("invalid decoder generation pointer")
		}
	}
	if p.Runtime == "" {
		return p, errors.New("incomplete decoder generation pointer")
	}
	return p, nil
}

func (w *Workspace) legacyWarnings() []string {
	var warnings []string
	if _, err := os.Stat(filepath.Join(w.home, "decoders.toml")); err == nil {
		warnings = append(warnings, "legacy decoders.toml ignored; reinstall packages with trafficdeck decoders install")
	}
	if paths, _ := filepath.Glob(filepath.Join(w.home, "decoders", "*.py")); len(paths) > 0 {
		warnings = append(warnings, "standalone decoder files in decoders/*.py ignored; convert to packages with trafficdeck decoders init")
	}
	return warnings
}

func (w *Workspace) collect(p pointer, keep ...string) {
	protected := map[string]bool{}
	for _, id := range append([]string{p.ID, p.Previous}, keep...) {
		if id != "" {
			protected[id] = true
		}
	}
	if entries, err := os.ReadDir(w.dir("")); err == nil {
		for _, e := range entries {
			id := e.Name()
			if !e.IsDir() || uuid.Validate(id) != nil || protected[id] {
				continue
			}
			if err := os.RemoveAll(w.dir(id)); err != nil {
				log.Printf("decoder generation cleanup: %v", err)
			}
		}
	}
	if entries, err := os.ReadDir(w.root()); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), ".pending-") {
				_ = os.Remove(filepath.Join(w.root(), e.Name()))
			}
		}
	}
}

// wheelRuntimeDigest hashes the functional content of first-party host/SDK/proto
// wheels (code, ABI/platform WHEEL metadata, entry points, and METADATA headers
// with only the build-provenance +local version suffix stripped) so Go/UI-only
// TrafficDeck upgrades reuse the existing decoder environment without rebuilding.
func wheelRuntimeDigest(wheels []Wheel) (string, error) {
	var out strings.Builder
	for _, wheel := range wheels {
		baseVer, _, _ := strings.Cut(wheel.Version, "+")
		out.WriteString(wheel.Name)
		out.WriteByte(0)
		out.WriteString(baseVer)
		out.WriteByte(0)

		z, err := zip.OpenReader(wheel.Path)
		if err != nil {
			return "", err
		}
		files := slices.Clone(z.File)
		sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
		for _, f := range files {
			if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, ".dist-info/RECORD") {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				z.Close()
				return "", err
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				z.Close()
				return "", err
			}
			normName := normalizeDistInfoPath(f.Name)
			if strings.HasSuffix(f.Name, ".dist-info/METADATA") {
				data = stripMetadataLocalVersion(data)
			}
			out.WriteString(normName)
			out.WriteByte(0)
			out.WriteString(digest(data))
			out.WriteByte(0)
		}
		z.Close()
	}
	return digest([]byte(out.String())), nil
}

func normalizeDistInfoPath(name string) string {
	dir, rest, ok := strings.Cut(name, ".dist-info/")
	if !ok {
		return name
	}
	base, _, hasLocal := strings.Cut(dir, "+")
	if !hasLocal {
		return name
	}
	return base + ".dist-info/" + rest
}

func stripMetadataLocalVersion(data []byte) []byte {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSuffix(line, "\r")
		if trimmed == "" {
			break // end of RFC822 headers
		}
		if strings.HasPrefix(trimmed, "Version:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Version:"))
			base, _, _ := strings.Cut(val, "+")
			lines[i] = "Version: " + base
			break
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func (w *Workspace) runtime() (string, []Wheel, error) {
	py, err := filepath.EvalSymlinks(w.python())
	if err != nil {
		return "", nil, err
	}
	// The executable path alone misses an in-place interpreter upgrade.
	b, err := os.ReadFile(py)
	if err != nil {
		return "", nil, err
	}
	parts := []string{py, digest(b), runtime.GOOS, runtime.GOARCH, w.checkout, w.prefix}
	cfg, err := os.ReadFile(filepath.Join(filepath.Dir(w.python()), "..", "pyvenv.cfg"))
	if err == nil {
		for _, line := range strings.Split(string(cfg), "\n") {
			if strings.HasPrefix(line, "version") || strings.HasPrefix(line, "implementation") {
				parts = append(parts, line)
			}
		}
	} else if !os.IsNotExist(err) {
		return "", nil, err
	}
	var wheels []Wheel
	if w.prefix != "" {
		wheels, err = wheelsAt(filepath.Join(w.prefix, "wheels"), hostPackages)
		if err != nil {
			return "", nil, err
		}
		wd, err := wheelRuntimeDigest(wheels)
		if err != nil {
			return "", nil, err
		}
		parts = append(parts, wd)
	} else {
		_, source, err := w.sourceFiles(hostPackages)
		if err != nil {
			return "", nil, err
		}
		parts = append(parts, source)
	}
	return digest([]byte(strings.Join(parts, "\x00"))), wheels, nil
}

func (w *Workspace) Select(_ context.Context) (Launch, error) {
	ver := w.buildVersion()
	p, err := w.current()
	if err != nil {
		return Launch{Status: StatusUnavailable, Version: ver}, err
	}
	if p.ID == "" {
		return w.builtinLaunch(ver, "")
	}
	hash, _, err := w.runtime()
	dir := w.dir(p.ID)
	python := filepath.Join(dir, ".venv/bin/python")
	if err == nil {
		err = executable(python)
	}
	if err == nil {
		_, err = os.Stat(filepath.Join(dir, ".venv/pyvenv.cfg"))
	}
	if err == nil {
		_, err = readProject(dir)
	}
	if err == nil {
		_, err = readLock(dir)
	}
	if err != nil || hash != p.Runtime {
		reason := "decoder runtime changed"
		if err != nil {
			reason = err.Error()
		}
		return syncRequiredLaunch(ver, hash, reason+"; run trafficdeck decoders prepare, update or remove"), nil
	}
	return Launch{
		Version:     ver,
		Status:      StatusReady,
		EnvID:       p.ID,
		Argv:        hostArgv(python),
		DesiredHash: hash,
		ActiveHash:  hash,
	}, nil
}

func (w *Workspace) probe(ctx context.Context, l *Launch, names []string) error {
	env := []string{"TRAFFIC_DECK_HOME=" + w.home, "TRAFFICDECK_VERSION=" + l.Version}
	out, err := runCommand(ctx, "", env, true, l.Argv[0], hostArgv(l.Argv[0], "--probe")[1:]...)
	var result struct {
		API      int `json:"api_version"`
		Decoders []struct {
			Name      string
			Transport int
		} `json:"decoders"`
		Packages    []string          `json:"entry_point_packages"`
		Diagnostics []probeDiagnostic `json:"diagnostics"`
	}
	parseErr := json.Unmarshal(out, &result)
	if len(result.Diagnostics) > 0 {
		return fmt.Errorf("decoder discovery: %s", formatProbeDiagnostics(result.Diagnostics))
	}
	if err != nil {
		return err
	}
	if parseErr != nil || result.API != 1 {
		return errors.New("invalid decoder probe response")
	}
	for _, name := range names {
		if !slices.Contains(result.Packages, name) {
			return fmt.Errorf("%s exported no working trafficdeck.decoders entry points", name)
		}
	}
	l.Expected = []string{}
	for _, d := range result.Decoders {
		// Omitted/0 transport means TCP for v1 hosts and SDKs (decoder.proto).
		switch d.Transport {
		case 0, 2:
			l.Expected = append(l.Expected, d.Name+"/TCP")
		case 1:
			l.Expected = append(l.Expected, d.Name+"/WS")
		default:
			return errors.New("unsupported decoder transport")
		}
	}
	if len(names) > 0 && len(l.Expected) == 0 {
		return errors.New("decoder package registered no decoders")
	}
	return nil
}

func (w *Workspace) publish(next pointer) error {
	if next.ID != "" {
		// Make the generation directory entry durable before publishing its name.
		for _, path := range []string{w.dir(next.ID), w.dir("")} {
			d, err := os.Open(path)
			if err != nil {
				return err
			}
			err = d.Sync()
			d.Close()
			if err != nil {
				return err
			}
		}
	}
	return writeTOML(filepath.Join(w.root(), "current.toml"), next)
}
