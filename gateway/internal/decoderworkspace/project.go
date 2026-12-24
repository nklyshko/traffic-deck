package decoderworkspace

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const rootPackage = "trafficdeck-decoder-environment"

type source struct {
	Git          string `toml:"git,omitempty"`
	Path         string `toml:"path,omitempty"`
	Editable     bool   `toml:"editable,omitempty"`
	Branch       string `toml:"branch,omitempty"`
	Tag          string `toml:"tag,omitempty"`
	Rev          string `toml:"rev,omitempty"`
	Subdirectory string `toml:"subdirectory,omitempty"`
	Index        string `toml:"index,omitempty"`
}

type project struct {
	Project struct {
		Name         string   `toml:"name"`
		Version      string   `toml:"version"`
		Python       string   `toml:"requires-python"`
		Dependencies []string `toml:"dependencies"`
	} `toml:"project"`
	Tool struct {
		UV struct {
			Package bool              `toml:"package"`
			Sources map[string]source `toml:"sources"`
			Index   []map[string]any  `toml:"index,omitempty"`
		} `toml:"uv"`
	} `toml:"tool"`
}

func (p project) normalizedSources() map[string]source {
	out := make(map[string]source, len(p.Tool.UV.Sources))
	for n, s := range p.Tool.UV.Sources {
		out[normalize(n)] = s
	}
	return out
}

func (p project) external() []string {
	var names []string
	for n := range p.normalizedSources() {
		if !slices.Contains(hostPackages, n) && n != rootPackage {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

func readProject(dir string) (project, error) {
	var p project
	_, err := toml.DecodeFile(filepath.Join(dir, "pyproject.toml"), &p)
	if err == nil && (p.Project.Name != rootPackage || p.Tool.UV.Sources == nil) {
		err = errors.New("invalid managed decoder project")
	}
	return p, err
}

func (w *Workspace) seed(dir string, old pointer, wheels []Wheel) (project, error) {
	var p project
	p.Project.Name = rootPackage
	p.Project.Version = "0.0.0"
	p.Project.Python = ">=3.12"
	sources := make(map[string]source)
	p.Tool.UV.Sources = sources
	if old.ID != "" {
		prior, err := readProject(w.dir(old.ID))
		if err != nil {
			return p, err
		}
		priorSources := prior.normalizedSources()
		for _, n := range prior.external() {
			sources[n] = priorSources[n]
			p.Project.Dependencies = append(p.Project.Dependencies, n)
		}
		if err := copyFile(filepath.Join(w.dir(old.ID), "uv.lock"), filepath.Join(dir, "uv.lock")); err != nil {
			return p, err
		}
	}
	// A flat explicit index keeps uv enforcing decoder authors' SDK constraints
	// against application wheels without a copy in each generation.
	if w.prefix != "" {
		const index = "trafficdeck-wheels"
		p.Tool.UV.Index = []map[string]any{{"name": index, "url": filepath.Join(w.prefix, "wheels"), "format": "flat", "explicit": true}}
		for _, wheel := range wheels {
			p.Project.Dependencies = append(p.Project.Dependencies, wheel.Name+"=="+wheel.Version)
			sources[wheel.Name] = source{Index: index}
		}
	} else {
		for _, n := range hostPackages {
			p.Project.Dependencies = append(p.Project.Dependencies, n)
			sources[n] = source{Path: filepath.Join(w.checkout, projects[n]), Editable: true}
		}
	}
	return p, writeTOML(filepath.Join(dir, "pyproject.toml"), p)
}

var (
	fullRevision   = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)
	scpGitSource   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)@([A-Za-z0-9][A-Za-z0-9.-]*):([^?\s#@\r\n:]+)$`)
	urlCredentials = regexp.MustCompile(`(?i)((?:https?|ssh)://)[^/\s@]+@`)
	headerSecret   = regexp.MustCompile(`(?i)((?:authorization|cookie|set-cookie)\s*[:=]\s*)\S+(?:\s+\S+)?`)
	paramSecret    = regexp.MustCompile(`(?i)((?:token|password|secret|api[_-]?key)[=:]\s*)[^\s,;&"']+`)
)

func parseGitSource(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		m := scpGitSource.FindStringSubmatch(raw)
		if m == nil {
			return nil, status.Error(codes.InvalidArgument, "use an HTTPS or SSH repository without credentials, query or fragment")
		}
		p := strings.TrimPrefix(m[3], "/")
		if p == "" || strings.HasPrefix(p, "/") {
			return nil, status.Error(codes.InvalidArgument, "use an HTTPS or SSH repository without credentials, query or fragment")
		}
		return &url.URL{
			Scheme: "ssh",
			User:   url.User(m[1]),
			Host:   m[2],
			Path:   "/" + p,
		}, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "ssh") || u.Hostname() == "" || strings.HasPrefix(u.Hostname(), "-") || u.Path == "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(u.Path, "@\r\n") {
		return nil, status.Error(codes.InvalidArgument, "use an HTTPS or SSH repository without credentials, query or fragment")
	}
	if u.User != nil {
		_, hasPass := u.User.Password()
		if u.Scheme != "ssh" || hasPass || u.User.Username() == "" || strings.HasPrefix(u.User.Username(), "-") {
			return nil, status.Error(codes.InvalidArgument, "use an HTTPS or SSH repository without credentials, query or fragment")
		}
	}
	return u, nil
}

func redactSecrets(s string) string {
	s = urlCredentials.ReplaceAllString(s, "${1}[redacted]@")
	s = headerSecret.ReplaceAllString(s, "${1}[redacted]")
	s = paramSecret.ReplaceAllString(s, "${1}[redacted]")
	return s
}

func validateSourceProject(data []byte, expectedName string) (string, error) {
	var doc struct {
		Project struct {
			Name        string                       `toml:"name"`
			Dynamic     []string                     `toml:"dynamic"`
			EntryPoints map[string]map[string]string `toml:"entry-points"`
		} `toml:"project"`
	}
	md, err := toml.Decode(string(data), &doc)
	if err != nil {
		return "", fmt.Errorf("invalid pyproject.toml: %w", err)
	}
	if !md.IsDefined("project") {
		return "", errors.New("package pyproject.toml must declare a [project] table")
	}
	for _, d := range doc.Project.Dynamic {
		if strings.EqualFold(d, "name") {
			return "", errors.New("package pyproject.toml must declare a static project.name")
		}
		if strings.EqualFold(d, "entry-points") {
			return "", errors.New("package pyproject.toml must declare static trafficdeck.decoders entry points")
		}
	}
	if !packageName.MatchString(doc.Project.Name) {
		return "", errors.New("package pyproject.toml needs a static valid project.name")
	}
	norm := normalize(doc.Project.Name)
	if expectedName != "" && norm != expectedName {
		return "", fmt.Errorf("package pyproject.toml static name %q does not match distribution %q", norm, expectedName)
	}
	if len(doc.Project.EntryPoints["trafficdeck.decoders"]) == 0 {
		return "", errors.New("package pyproject.toml must declare trafficdeck.decoders entry points")
	}
	return norm, nil
}

func gitHasCommit(ctx context.Context, dir string, env []string, rev string) bool {
	_, err := command(ctx, dir, env, "git", "cat-file", "-e", rev+"^{commit}")
	return err == nil
}

// validateGitSource reads the package's own pyproject.toml at the exact locked
// commit so dynamic or backend-synthesized names cannot bypass the static PEP 621
// contract. Uses git directly rather than relying on uv's private cache layout.
func (w *Workspace) validateGitSource(ctx context.Context, s source, rev, expectedName string) error {
	tmp, err := os.MkdirTemp("", "td-git-meta-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	if _, err := command(ctx, tmp, env, "git", "init", "--bare", "--quiet"); err != nil {
		return errors.New(redactSecrets(err.Error()))
	}
	refspec := "HEAD"
	switch {
	case s.Branch != "":
		refspec = "refs/heads/" + s.Branch
	case s.Tag != "":
		refspec = "refs/tags/" + s.Tag
	case s.Rev != "":
		refspec = s.Rev
	}
	_, fetchErr := command(ctx, tmp, env, "git", "fetch", "--quiet", "--depth=1", "--no-tags", s.Git, refspec)
	if fetchErr != nil || !gitHasCommit(ctx, tmp, env, rev) {
		if _, err := command(ctx, tmp, env, "git", "fetch", "--quiet", s.Git, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"); err != nil {
			return errors.New(redactSecrets(err.Error()))
		}
	}
	tomlRel := "pyproject.toml"
	if s.Subdirectory != "" {
		tomlRel = path.Join(filepath.ToSlash(s.Subdirectory), "pyproject.toml")
	}
	data, err := command(ctx, tmp, env, "git", "show", rev+":"+tomlRel)
	if err != nil {
		return fmt.Errorf("source repository missing %s at %s: %s", tomlRel, rev, redactSecrets(err.Error()))
	}
	if _, err := validateSourceProject(data, expectedName); err != nil {
		return fmt.Errorf("%s: %w", expectedName, err)
	}
	return nil
}

func installArgs(r *trafficv1.InstallDecoderRequest) ([]string, error) {
	args := []string{"add", "--frozen"}
	if r.GetEditable() {
		if !filepath.IsAbs(r.GetSource()) || r.GetBranch()+r.GetTag()+r.GetRev()+r.GetSubdirectory() != "" {
			return nil, status.Error(codes.InvalidArgument, "expected an absolute editable checkout without Git options")
		}
		n, err := editableName(r.GetSource())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if slices.Contains(hostPackages, n) || n == rootPackage {
			return nil, status.Error(codes.InvalidArgument, "reserved first-party distribution")
		}
		return append(args, "--editable", r.GetSource()), nil
	}
	u, err := parseGitSource(r.GetSource())
	if err != nil {
		return nil, err
	}
	if r.GetRev() != "" && !fullRevision.MatchString(r.GetRev()) {
		return nil, status.Error(codes.InvalidArgument, "--rev requires a full commit SHA")
	}
	for _, item := range []struct{ flag, ref string }{
		{"--tag", r.GetTag()},
		{"--branch", r.GetBranch()},
		{"--rev", r.GetRev()},
	} {
		if item.ref != "" {
			if len(args) > 2 || strings.HasPrefix(item.ref, "-") || strings.ContainsAny(item.ref, "\n\r\t ") {
				return nil, status.Error(codes.InvalidArgument, "specify one valid Git reference")
			}
			args = append(args, item.flag, item.ref)
		}
	}
	if sub := r.GetSubdirectory(); sub != "" {
		if !filepath.IsLocal(sub) || filepath.Clean(sub) != sub || strings.ContainsAny(sub, "&#?%") {
			return nil, status.Error(codes.InvalidArgument, "expected a repository-relative subdirectory")
		}
		u.Fragment = "subdirectory=" + sub
	}
	return append(args, "git+"+u.String()), nil
}

func (w *Workspace) uv(ctx context.Context, dir string, args ...string) error {
	env := []string{
		"UV_PROJECT_ENVIRONMENT=" + filepath.Join(dir, ".venv"),
		"UV_PYTHON=" + w.python(),
		"UV_PYTHON_DOWNLOADS=never",
		"GIT_TERMINAL_PROMPT=0",
		"UV_NO_PROGRESS=1",
	}
	_, err := command(ctx, dir, env, "uv", args...)
	if err != nil {
		return errors.New(redactSecrets(err.Error()))
	}
	return nil
}

func resolveEditablePath(dir, p string) string {
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	p = filepath.Clean(p)
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

func sameSource(dir string, a, b source) bool {
	if a.Editable || b.Editable {
		return a.Editable && b.Editable && resolveEditablePath(dir, a.Path) == resolveEditablePath(dir, b.Path)
	}
	return a == b
}

func (w *Workspace) add(ctx context.Context, dir string, p project, r *trafficv1.InstallDecoderRequest) (string, bool, error) {
	args, err := installArgs(r)
	if err != nil {
		return "", false, err
	}
	if err = w.uv(ctx, dir, args...); err != nil {
		return "", false, err
	}
	after, err := readProject(dir)
	if err != nil {
		return "", false, err
	}
	beforeSources := p.normalizedSources()
	afterSources := after.normalizedSources()
	for n, s := range beforeSources {
		if !sameSource(dir, s, afterSources[n]) {
			if slices.Contains(hostPackages, n) {
				return "", false, status.Errorf(codes.InvalidArgument, "reserved first-party distribution %s", n)
			}
			return "", false, status.Errorf(codes.AlreadyExists, "%s already installed from another source; remove it first", n)
		}
	}
	if _, ok := afterSources[rootPackage]; ok {
		return "", false, status.Error(codes.InvalidArgument, "reserved first-party distribution")
	}
	beforeExt := p.external()
	for _, n := range after.external() {
		if !slices.Contains(beforeExt, n) {
			return n, true, nil
		}
	}
	return "", false, nil
}

type resolution struct {
	Name    string `toml:"name"`
	Version string `toml:"version"`
	Source  struct {
		Git      string `toml:"git"`
		Editable string `toml:"editable"`
	} `toml:"source"`
}

func (r resolution) revision() string { _, rev, _ := strings.Cut(r.Source.Git, "#"); return rev }

func formatResolution(version, rev string) string {
	if version == "" {
		return "(absent)"
	}
	if rev != "" {
		return version + " @ " + rev
	}
	return version
}

type resolutions map[string]resolution

func readLock(dir string) (resolutions, error) {
	var doc struct {
		Packages []resolution `toml:"package"`
	}
	if _, err := toml.DecodeFile(filepath.Join(dir, "uv.lock"), &doc); err != nil {
		return nil, err
	}
	out := resolutions{}
	for _, r := range doc.Packages {
		out[normalize(r.Name)] = r
	}
	if _, ok := out[rootPackage]; !ok {
		return nil, errors.New("invalid managed uv.lock")
	}
	return out, nil
}

func diffResolutions(old, next resolutions, external []string) []*trafficv1.PackageChange {
	seen := map[string]bool{}
	var names []string
	for _, rs := range []resolutions{old, next} {
		for n := range rs {
			if n == rootPackage || seen[n] {
				continue
			}
			if old[n] != next[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	var changes []*trafficv1.PackageChange
	for _, n := range names {
		changes = append(changes, &trafficv1.PackageChange{
			Name:        n,
			IsDecoder:   slices.Contains(external, n),
			OldVersion:  old[n].Version,
			NewVersion:  next[n].Version,
			OldRevision: old[n].revision(),
			NewRevision: next[n].revision(),
		})
	}
	return changes
}

func formatPreviewSummary(changes []*trafficv1.PackageChange, skipped []*trafficv1.SkippedDistribution) string {
	var lines []string
	for _, c := range changes {
		lines = append(lines, fmt.Sprintf("%s: %s -> %s", c.Name, formatResolution(c.OldVersion, c.OldRevision), formatResolution(c.NewVersion, c.NewRevision)))
	}
	for _, s := range skipped {
		lines = append(lines, fmt.Sprintf("skipped %s: %s", s.Name, s.Reason))
	}
	return strings.Join(lines, "\n")
}

func resolveTargets(p project, name string, all bool) ([]string, []*trafficv1.SkippedDistribution, error) {
	sources := p.normalizedSources()
	ext := p.external()
	if !all {
		norm := normalize(name)
		if norm == "" {
			return nil, nil, status.Error(codes.InvalidArgument, "update requires either a distribution name or --all")
		}
		if !slices.Contains(ext, norm) {
			return nil, nil, status.Errorf(codes.NotFound, "decoder distribution %q is not installed", norm)
		}
		s := sources[norm]
		if s.Editable {
			return nil, []*trafficv1.SkippedDistribution{{Name: norm, Reason: "editable local checkout"}}, nil
		}
		if s.Rev != "" {
			return nil, []*trafficv1.SkippedDistribution{{Name: norm, Reason: "pinned to exact commit " + s.Rev}}, nil
		}
		return []string{norm}, nil, nil
	}
	var targets []string
	var skipped []*trafficv1.SkippedDistribution
	for _, n := range ext {
		s := sources[n]
		switch {
		case s.Editable:
			skipped = append(skipped, &trafficv1.SkippedDistribution{Name: n, Reason: "editable local checkout"})
		case s.Rev != "":
			skipped = append(skipped, &trafficv1.SkippedDistribution{Name: n, Reason: "pinned to exact commit " + s.Rev})
		case s.Git != "":
			targets = append(targets, n)
		}
	}
	return targets, skipped, nil
}
