package decoderworkspace

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
)

//go:embed scaffold/*.tmpl
var scaffold embed.FS

type InitOptions struct {
	Name      string
	Transport string
	Sync      bool
}

type InitResult struct {
	Directory string
	Name      string
	Module    string
	Transport string
	Synced    bool
}

type scaffoldData struct {
	Name, Module  string
	Registrations []scaffoldRegistration
}

type scaffoldRegistration struct {
	Class, Transport, Suffix string
}

var decoderProjectName = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)

func projectIdentity(name string) (string, string, error) {
	name = normalize(name)
	if len(name) > 64 || !decoderProjectName.MatchString(name) {
		return "", "", errors.New("project name must normalize to a lowercase decoder id of 1-64 characters starting with a letter; use --name")
	}
	module := strings.ReplaceAll(name, "-", "_")
	// A distribution name may be valid while its derived Python import is not.
	for _, keyword := range strings.Fields("and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield") {
		if module == keyword {
			return "", "", fmt.Errorf("project name %q is a Python keyword; use --name", name)
		}
	}
	if _, reserved := projects[name]; reserved {
		return "", "", fmt.Errorf("project name %q is reserved for TrafficDeck", name)
	}
	return name, module, nil
}

func emptyProjectTarget(dir string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("decoder project target must be a directory, not a file or symlink")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("decoder project target is not empty; choose a new or empty directory")
	}
	return nil
}

// Init prepares an authoring project, never the gateway's runtime configuration.
// Rendering and SDK export finish in staging before any project files are published.
func (w *Workspace) Init(ctx context.Context, target string, opts InitOptions) (InitResult, error) {
	if target == "" {
		return InitResult{}, errors.New("decoders init requires a target directory")
	}
	dir, err := filepath.Abs(target)
	if err != nil {
		return InitResult{}, err
	}
	name := opts.Name
	if name == "" {
		name = filepath.Base(dir)
	}
	name, module, err := projectIdentity(name)
	if err != nil {
		return InitResult{}, err
	}
	transport := opts.Transport
	tcp := scaffoldRegistration{Class: "ExampleTCPDecoder", Transport: "TCP", Suffix: "tcp"}
	ws := scaffoldRegistration{Class: "ExampleWebSocketDecoder", Transport: "WS", Suffix: "ws"}
	var registrations []scaffoldRegistration
	switch transport {
	case "", "both":
		transport = "both"
		registrations = []scaffoldRegistration{tcp, ws}
	case "tcp":
		registrations = []scaffoldRegistration{tcp}
	case "ws":
		registrations = []scaffoldRegistration{ws}
	default:
		return InitResult{}, errors.New("transport must be tcp, ws, or both")
	}
	if err = emptyProjectTarget(dir); err != nil {
		return InitResult{}, err
	}
	if err = ctx.Err(); err != nil {
		return InitResult{}, err
	}
	stage, err := os.MkdirTemp("", "trafficdeck-decoder-init-")
	if err != nil {
		return InitResult{}, err
	}
	defer os.RemoveAll(stage)
	_, err = w.Export(ctx, filepath.Join(stage, "wheels"), "decoders")
	if err != nil {
		return InitResult{}, fmt.Errorf("export decoder SDK: %w", err)
	}
	data := scaffoldData{Name: name, Module: module, Registrations: registrations}
	files := map[string]string{
		"pyproject.toml":                 "pyproject.tmpl",
		"README.md":                      "readme.tmpl",
		".gitignore":                     "gitignore.tmpl",
		"src/" + module + "/__init__.py": "package.tmpl",
		"src/" + module + "/decoder.py":  "decoder.tmpl",
		"tests/test_decoder.py":          "test.tmpl",
	}
	for dest, source := range files {
		text, err := scaffold.ReadFile("scaffold/" + source)
		if err != nil {
			return InitResult{}, err
		}
		tmpl, err := template.New(source).Option("missingkey=error").Parse(string(text))
		if err != nil {
			return InitResult{}, err
		}
		path := filepath.Join(stage, filepath.FromSlash(dest))
		if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return InitResult{}, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return InitResult{}, err
		}
		err = tmpl.Execute(f, data)
		closeErr := f.Close()
		if err != nil {
			return InitResult{}, err
		}
		if closeErr != nil {
			return InitResult{}, closeErr
		}
	}
	if err = ctx.Err(); err != nil {
		return InitResult{}, err
	}
	if err = publishProject(stage, dir); err != nil {
		return InitResult{}, err
	}
	result := InitResult{Directory: dir, Name: name, Module: module, Transport: transport}
	if opts.Sync {
		// An inherited UV_PROJECT_ENVIRONMENT must not redirect writes to another venv.
		env := []string{"UV_PROJECT_ENVIRONMENT=" + filepath.Join(dir, ".venv")}
		if _, err = command(ctx, dir, env, "uv", "sync"); err != nil {
			return result, fmt.Errorf("project created at %s, but environment preparation failed: %w; run uv sync from that directory to retry", dir, err)
		}
		result.Synced = true
	}
	return result, nil
}

func publishProject(stage, dir string) error {
	if err := emptyProjectTarget(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0755); err != nil && !os.IsExist(err) {
		return err
	}
	// Keep an existing empty directory (including the caller's cwd) in place. Exclusive
	// creation also refuses concurrent additions instead of overwriting their content.
	return filepath.WalkDir(stage, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(stage, path)
		if err != nil || rel == "." {
			return err
		}
		if rel == filepath.Join("wheels", ".sdk-export.lock") {
			return nil
		}
		dest := filepath.Join(dir, rel)
		if entry.IsDir() {
			return os.Mkdir(dest, 0755)
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		dst, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		_, err = io.Copy(dst, src)
		closeErr := dst.Close()
		if err != nil {
			return err
		}
		return closeErr
	})
}
