package decoderworkspace

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrBusy indicates that another decoder mutation, capture, import, redecode or
// host lifecycle operation holds the exclusion guard.
var ErrBusy = errors.New("decoder manager busy")

type Host interface {
	BeginMutation() (func(), error)
	List(context.Context) (*trafficv1.DecoderList, error)
	Activate(context.Context, Launch, func() error) error
	ActiveEnvID() string
}

type Manager struct {
	w          *Workspace
	host       Host
	mu         sync.Mutex
	preview    *preview
	previewTTL time.Duration
	deadline   time.Duration
}

type preview struct {
	next    pointer
	expires time.Time
	timer   *time.Timer
}

func NewManager(w *Workspace, h Host) *Manager {
	m := &Manager{
		w:          w,
		host:       h,
		previewTTL: 10 * time.Minute,
		deadline:   10 * time.Minute,
	}
	for _, warn := range w.legacyWarnings() {
		log.Print(warn)
	}
	if release, err := h.BeginMutation(); err == nil {
		defer release()
		if p, err := w.current(); err == nil {
			w.collect(p, h.ActiveEnvID())
		}
	}
	return m
}

func (m *Manager) Inspect(ctx context.Context, _ *trafficv1.InspectDecodersRequest) (*trafficv1.DecoderEnvironmentState, error) {
	state := &trafficv1.DecoderEnvironmentState{
		LegacyWarnings: m.w.legacyWarnings(),
	}
	live, err := m.host.List(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, redactSecrets(err.Error()))
	}
	state.Runtime = live

	curHash, _, rtErr := m.w.runtime()
	state.CurrentRuntimeHash = curHash

	p, err := m.w.current()
	if err != nil {
		state.Compatible = false
		state.Status = err.Error()
		return state, nil
	}
	state.EnvId = p.ID
	state.RuntimeHash = p.Runtime

	if p.ID == "" {
		state.Compatible = rtErr == nil
		state.Status = string(StatusBuiltin)
		if rtErr != nil {
			state.Status = rtErr.Error()
		}
		return state, nil
	}

	dir := m.w.dir(p.ID)
	proj, projErr := readProject(dir)
	lock, lockErr := readLock(dir)
	if projErr == nil {
		sources := proj.normalizedSources()
		for _, n := range proj.external() {
			s := sources[n]
			res := lock[n]
			dist := &trafficv1.InstalledDistribution{
				Name:           n,
				Version:        res.Version,
				Branch:         s.Branch,
				Tag:            s.Tag,
				Rev:            s.Rev,
				Subdirectory:   s.Subdirectory,
				LockedRevision: res.revision(),
			}
			if s.Editable {
				dist.SourceKind = trafficv1.DecoderSourceKind_DECODER_SOURCE_KIND_EDITABLE
				dist.Location = resolveEditablePath(dir, s.Path)
			} else if s.Git != "" {
				dist.SourceKind = trafficv1.DecoderSourceKind_DECODER_SOURCE_KIND_GIT
				dist.Location = s.Git
				dist.UpdateEligible = s.Rev == ""
			}
			state.Distributions = append(state.Distributions, dist)
		}
	}

	selected, selErr := m.w.Select(ctx)
	switch {
	case selErr != nil:
		state.Compatible = false
		state.Status = selErr.Error()
	case selected.Status == StatusReady:
		state.Compatible = true
		state.Status = string(StatusReady)
	default:
		state.Compatible = false
		if len(selected.Diagnostics) > 0 {
			state.Status = selected.Diagnostics[0]
		} else {
			state.Status = string(selected.Status)
		}
	}
	if projErr != nil {
		state.Compatible = false
		state.Status = "damaged decoder project: " + projErr.Error()
	} else if lockErr != nil {
		state.Compatible = false
		state.Status = "damaged decoder lock: " + lockErr.Error()
	}
	return state, nil
}

func (m *Manager) Install(ctx context.Context, req *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := m.mutate(ctx, "install", func(ctx context.Context, old pointer) error {
		var err error
		out, err = m.runInstall(ctx, old, req)
		return err
	})
	return out, err
}

func (m *Manager) Remove(ctx context.Context, req *trafficv1.RemoveDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := m.mutate(ctx, "remove", func(ctx context.Context, old pointer) error {
		var err error
		out, err = m.runRemove(ctx, old, req)
		return err
	})
	return out, err
}

func (m *Manager) PreviewUpdate(ctx context.Context, req *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error) {
	var out *trafficv1.UpdatePreview
	err := m.mutate(ctx, "preview", func(ctx context.Context, old pointer) error {
		var err error
		out, err = m.runPreview(ctx, old, req)
		return err
	})
	return out, err
}

func (m *Manager) ApplyUpdate(ctx context.Context, req *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := m.mutate(ctx, "apply", func(ctx context.Context, old pointer) error {
		var err error
		out, err = m.runApply(ctx, old, req)
		return err
	})
	return out, err
}

func (m *Manager) Prepare(ctx context.Context, _ *trafficv1.PrepareDecodersRequest) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := m.mutate(ctx, "prepare", func(ctx context.Context, old pointer) error {
		var err error
		out, err = m.runPrepare(ctx, old)
		return err
	})
	return out, err
}

func (m *Manager) mutate(ctx context.Context, action string, fn func(context.Context, pointer) error) error {
	if !m.mu.TryLock() {
		return status.Error(codes.ResourceExhausted, "another decoder operation is running")
	}
	defer m.mu.Unlock()
	release, err := m.host.BeginMutation()
	if err != nil {
		if errors.Is(err, ErrBusy) || isBusyErr(err) {
			return status.Error(codes.ResourceExhausted, err.Error())
		}
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	defer release()
	timeout := m.deadline
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	old, err := m.w.current()
	if err != nil {
		return status.Error(codes.DataLoss, err.Error())
	}
	if err := fn(ctx, old); err != nil {
		if status.Code(err) == codes.Unknown {
			return status.Errorf(codes.FailedPrecondition, "%s: %s", action, redactSecrets(err.Error()))
		}
		return err
	}
	return nil
}

func isBusyErr(err error) bool {
	return err != nil && (errors.Is(err, ErrBusy) || containsBusy(err.Error()))
}

func containsBusy(msg string) bool {
	return len(msg) >= len("decoder busy") && (msg[:len("decoder busy")] == "decoder busy")
}

func (m *Manager) discard() {
	if v := m.preview; v != nil {
		v.timer.Stop()
		m.preview = nil
		_ = os.RemoveAll(m.w.dir(v.next.ID))
	}
}

func (m *Manager) activePreviewID() string {
	if m.preview != nil && time.Now().Before(m.preview.expires) {
		return m.preview.next.ID
	}
	return ""
}

func (m *Manager) remember(next pointer) time.Time {
	m.discard()
	ttl := m.previewTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	expires := time.Now().Add(ttl)
	v := &preview{next: next, expires: expires}
	v.timer = time.AfterFunc(ttl, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.preview == v {
			m.discard()
		}
	})
	m.preview = v
	return expires
}

func (m *Manager) prepareRuntime(ctx context.Context) (string, []Wheel, error) {
	if m.w.checkout != "" {
		if err := m.w.prepareDevHost(ctx); err != nil {
			return "", nil, err
		}
	}
	return m.w.runtime()
}

func (m *Manager) runInstall(ctx context.Context, old pointer, req *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	hash, wheels, err := m.prepareRuntime(ctx)
	if err != nil {
		return nil, err
	}
	next := pointer{ID: uuid.NewString(), Previous: old.ID, Runtime: hash}
	dir := m.w.dir(next.ID)
	retain := false
	defer func() {
		if !retain {
			_ = os.RemoveAll(dir)
		}
	}()
	p, err := m.w.seed(dir, old, wheels)
	if err != nil {
		return nil, err
	}
	addedName, changed, err := m.w.add(ctx, dir, p, req)
	if err != nil {
		return nil, err
	}
	if !changed {
		state, _ := m.Inspect(ctx, nil)
		return &trafficv1.DecoderMutationResult{Changed: false, EnvId: old.ID, Summary: "Already installed", State: state}, nil
	}
	p, err = readProject(dir)
	if err != nil {
		return nil, err
	}
	if _, _, err := m.w.resolve(ctx, dir, p, nil); err != nil {
		return nil, err
	}
	if s := p.normalizedSources()[addedName]; s.Git != "" {
		lock, err := readLock(dir)
		if err != nil {
			return nil, err
		}
		if err := m.w.validateGitSource(ctx, s, lock[addedName].revision(), addedName); err != nil {
			return nil, err
		}
	}
	res, err := m.syncValidateAndCommit(ctx, next, dir, p.external(), "Decoder environment committed")
	if err != nil {
		return nil, err
	}
	retain = next.ID != ""
	return res, nil
}

func (m *Manager) runRemove(ctx context.Context, old pointer, req *trafficv1.RemoveDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	hash, wheels, err := m.prepareRuntime(ctx)
	if err != nil {
		return nil, err
	}
	name := normalize(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "remove requires a distribution name")
	}
	next := pointer{ID: uuid.NewString(), Previous: old.ID, Runtime: hash}
	dir := m.w.dir(next.ID)
	retain := false
	defer func() {
		if !retain {
			_ = os.RemoveAll(dir)
		}
	}()
	p, err := m.w.seed(dir, old, wheels)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(p.external(), name) {
		return nil, status.Errorf(codes.NotFound, "decoder distribution %q is not installed", name)
	}
	if err := m.w.uv(ctx, dir, "remove", "--frozen", name); err != nil {
		return nil, err
	}
	p, err = readProject(dir)
	if err != nil {
		return nil, err
	}
	names := p.external()
	if len(names) == 0 {
		next.ID = ""
		return m.commitBuiltin(ctx, next, fmt.Sprintf("Removed %s; restored bundled decoder host", name))
	}
	if _, _, err := m.w.resolve(ctx, dir, p, nil); err != nil {
		return nil, err
	}
	res, err := m.syncValidateAndCommit(ctx, next, dir, names, fmt.Sprintf("Removed %s", name))
	if err != nil {
		return nil, err
	}
	retain = true
	return res, nil
}

func (m *Manager) runPreview(ctx context.Context, old pointer, req *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error) {
	hash, wheels, err := m.prepareRuntime(ctx)
	if err != nil {
		return nil, err
	}
	next := pointer{ID: uuid.NewString(), Previous: old.ID, Runtime: hash}
	dir := m.w.dir(next.ID)
	retain := false
	defer func() {
		if !retain {
			_ = os.RemoveAll(dir)
		}
	}()
	p, err := m.w.seed(dir, old, wheels)
	if err != nil {
		return nil, err
	}
	targets, skipped, err := resolveTargets(p, req.GetName(), req.GetAll())
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		summary := "No eligible decoder packages"
		if len(skipped) > 0 {
			summary = formatPreviewSummary(nil, skipped)
		}
		return &trafficv1.UpdatePreview{Changed: false, Skipped: skipped, Summary: summary}, nil
	}
	changed, pkgChanges, err := m.w.resolve(ctx, dir, p, targets)
	if err != nil {
		return nil, err
	}
	if !changed {
		summary := "Already up to date"
		if len(skipped) > 0 {
			summary += "\n" + formatPreviewSummary(nil, skipped)
		}
		return &trafficv1.UpdatePreview{Changed: false, Skipped: skipped, Summary: summary}, nil
	}
	sources := p.normalizedSources()
	for _, c := range pkgChanges {
		if !c.GetIsDecoder() || c.GetNewRevision() == "" || c.GetNewRevision() == c.GetOldRevision() {
			continue
		}
		if s := sources[c.GetName()]; s.Git != "" {
			if err := m.w.validateGitSource(ctx, s, c.GetNewRevision(), c.GetName()); err != nil {
				return nil, err
			}
		}
	}
	expires := m.remember(next)
	retain = true
	return &trafficv1.UpdatePreview{
		PreviewId:     next.ID,
		ExpiresUnixMs: expires.UnixMilli(),
		Changed:       true,
		Changes:       pkgChanges,
		Skipped:       skipped,
		Summary:       formatPreviewSummary(pkgChanges, skipped),
	}, nil
}

func (m *Manager) runApply(ctx context.Context, old pointer, req *trafficv1.ApplyUpdateRequest) (*trafficv1.DecoderMutationResult, error) {
	hash, _, err := m.prepareRuntime(ctx)
	if err != nil {
		return nil, err
	}
	v := m.preview
	if v == nil || req.GetPreviewId() == "" || v.next.ID != req.GetPreviewId() || v.next.Previous != old.ID || v.next.Runtime != hash || time.Now().After(v.expires) {
		return nil, status.Error(codes.Aborted, "stale update preview; preview the update again")
	}
	dir := m.w.dir(v.next.ID)
	next := v.next
	v.timer.Stop()
	m.preview = nil
	retain := false
	defer func() {
		if !retain {
			_ = os.RemoveAll(dir)
		}
	}()
	p, err := readProject(dir)
	if err != nil {
		return nil, err
	}
	res, err := m.syncValidateAndCommit(ctx, next, dir, p.external(), "Decoder environment updated")
	if err != nil {
		return nil, err
	}
	retain = true
	return res, nil
}

func (m *Manager) runPrepare(ctx context.Context, old pointer) (*trafficv1.DecoderMutationResult, error) {
	hash, wheels, err := m.prepareRuntime(ctx)
	if err != nil {
		return nil, err
	}
	next := pointer{ID: uuid.NewString(), Previous: old.ID, Runtime: hash}
	dir := m.w.dir(next.ID)
	retain := false
	defer func() {
		if !retain {
			_ = os.RemoveAll(dir)
		}
	}()
	p, err := m.w.seed(dir, old, wheels)
	if err != nil {
		return nil, err
	}
	names := p.external()
	if len(names) == 0 {
		next.ID = ""
		return m.commitBuiltin(ctx, next, "Bundled decoder host ready")
	}
	if _, _, err := m.w.resolve(ctx, dir, p, nil); err != nil {
		return nil, err
	}
	res, err := m.syncValidateAndCommit(ctx, next, dir, names, "Decoder environment prepared")
	if err != nil {
		return nil, err
	}
	retain = true
	return res, nil
}

func (m *Manager) commitBuiltin(ctx context.Context, next pointer, summary string) (*trafficv1.DecoderMutationResult, error) {
	launch, err := m.w.builtinLaunch(m.w.buildVersion(), "")
	if err != nil {
		return nil, err
	}
	if err := m.w.probe(ctx, &launch, nil); err != nil {
		return nil, err
	}
	if err := m.host.Activate(ctx, launch, func() error { return m.w.publish(next) }); err != nil {
		return nil, err
	}
	m.discard()
	m.w.collect(next, m.host.ActiveEnvID(), m.activePreviewID())
	state, _ := m.Inspect(ctx, nil)
	return &trafficv1.DecoderMutationResult{Changed: true, EnvId: "", Summary: summary, State: state}, nil
}

func (m *Manager) syncValidateAndCommit(ctx context.Context, next pointer, dir string, names []string, summary string) (*trafficv1.DecoderMutationResult, error) {
	if err := m.w.uv(ctx, dir, "sync", "--locked", "--no-dev"); err != nil {
		return nil, err
	}
	python := filepath.Join(dir, ".venv/bin/python")
	if err := m.w.uv(ctx, dir, "pip", "check", "--python", python); err != nil {
		return nil, err
	}
	launch := Launch{
		Version:     m.w.buildVersion(),
		EnvID:       next.ID,
		Status:      StatusReady,
		Argv:        hostArgv(python),
		ActiveHash:  next.Runtime,
		DesiredHash: next.Runtime,
	}
	if err := m.w.probe(ctx, &launch, names); err != nil {
		return nil, err
	}
	if err := m.host.Activate(ctx, launch, func() error { return m.w.publish(next) }); err != nil {
		return nil, err
	}
	m.discard()
	m.w.collect(next, m.host.ActiveEnvID(), m.activePreviewID())
	state, _ := m.Inspect(ctx, nil)
	return &trafficv1.DecoderMutationResult{Changed: true, EnvId: next.ID, Summary: summary, State: state}, nil
}

func (w *Workspace) resolve(ctx context.Context, dir string, p project, targets []string) (bool, []*trafficv1.PackageChange, error) {
	before, err := readLock(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, nil, err
	}
	args := []string{"lock"}
	for _, name := range targets {
		args = append(args, "--upgrade-package", name)
	}
	if err := w.uv(ctx, dir, args...); err != nil {
		return false, nil, err
	}
	after, err := readLock(dir)
	if err != nil {
		return false, nil, err
	}
	sources := p.normalizedSources()
	ext := p.external()
	changed := false
	for _, name := range ext {
		if sources[name].Git == "" {
			continue
		}
		rev := after[name].revision()
		if !fullRevision.MatchString(rev) {
			return false, nil, fmt.Errorf("missing locked Git revision for %s", name)
		}
		if prior, ok := before[name]; ok && prior.revision() != rev {
			if !slices.Contains(targets, name) {
				return false, nil, fmt.Errorf("refusing unexpected revision change for %s", name)
			}
			changed = true
		}
	}
	if !changed {
		return false, nil, nil
	}
	return true, diffResolutions(before, after, ext), nil
}
