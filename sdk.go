package keep

// SDK is the high-level client: the recommended interface for services.
// Secrets fetched through it are leased once, then auto-renewed in the
// background for the life of the process (renew at refresh_after with
// jitter, back off on failure, serve the last good value past the soft
// lease). Callers just ask for current values — no lease bookkeeping on
// their side. All state is in memory: a restart simply re-leases on first
// use.

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"time"
)

type SDK struct {
	c        *Client
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	leases   map[string]*Renewed
	healthMu sync.RWMutex
	healthFn func() string
	base     Status // captured once: start time, revision, host
	models   modelCache
}

// modelCache holds the service's model profiles as last fetched, and the
// names this process has asked for.
type modelCache struct {
	mu        sync.Mutex
	profiles  map[string]ModelProfile // nil until the first successful fetch
	fetchedAt time.Time
	used      map[string]int64 // name -> version last handed out
	fetch     sync.Mutex       // one fetch at a time
	looping   bool
	// refresh and recheck override the intervals below; tests set them
	// before first use. Zero means the default.
	refresh, recheck time.Duration
}

// modelRefresh is how often the profiles are fetched again once a process
// has asked for one; modelRecheck is how old the cached set must be before
// an unknown name triggers a fresh look.
const (
	modelRefresh = 5 * time.Minute
	modelRecheck = 15 * time.Second
)

func (m *modelCache) refreshEvery() time.Duration {
	if m.refresh > 0 {
		return m.refresh
	}
	return modelRefresh
}

func (m *modelCache) recheckAfter() time.Duration {
	if m.recheck > 0 {
		return m.recheck
	}
	return modelRecheck
}

// Option configures the SDK at construction. Options are applied before
// the first status report goes out.
type Option func(*SDK)

// WithRunningRevision sets the revision reported in every keep-alive,
// replacing the one taken from build info. Build info carries vcs.revision
// only when the binary was built inside a VCS checkout, so projects
// deployed from tarballs or images, or built with -buildvcs=false, must
// supply their revision here. Use the same identifier scheme the deploy
// pipeline publishes via SetDesiredRevision — the operator's dashboard
// compares the two to spot drift.
func WithRunningRevision(revision string) Option {
	return func(s *SDK) { s.base.RunningRevision = revision }
}

// NewSDK builds the high-level client from an identity directory (as
// written by `keep keygen`) and immediately begins sending keep-alive
// status reports every 5 minutes (after 15 silent minutes the operator's
// dashboard shows the deployment offline). Health defaults to "healthy",
// meaning only "this process is up" — services that can genuinely
// self-assess should call SetHealth. Close stops the reports.
func NewSDK(identityDir string, opts ...Option) (*SDK, error) {
	c, err := New(identityDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &SDK{
		c: c, ctx: ctx, cancel: cancel,
		leases: map[string]*Renewed{},
		base:   DefaultStatus("healthy"),
	}
	for _, o := range opts {
		o(s)
	}
	go s.statusLoop()
	return s, nil
}

// SetHealth installs the service's own health assessment, consulted at
// every keep-alive. Return "healthy" or "unhealthy".
func (s *SDK) SetHealth(fn func() string) {
	s.healthMu.Lock()
	s.healthFn = fn
	s.healthMu.Unlock()
}

// statusLoop reports immediately, then every 5 minutes ±1 minute of jitter
// (so a fleet of clients doesn't report in lockstep). Errors are swallowed:
// the next tick retries, and a persistent failure surfaces on the
// operator's dashboard as offline.
func (s *SDK) statusLoop() {
	for {
		st := s.base
		s.healthMu.RLock()
		if s.healthFn != nil {
			st.Health = s.healthFn()
		}
		s.healthMu.RUnlock()
		st.ModelProfiles = s.usedModelProfiles()
		s.c.PutStatus(st)
		wait := 4*time.Minute + time.Duration(rand.Int63n(int64(2*time.Minute)))
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// ListSecrets returns the names of the secrets available to this
// deployment's service.
func (s *SDK) ListSecrets() ([]string, error) {
	infos, err := s.c.ListSelfSecrets()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(infos))
	for i, in := range infos {
		names[i] = in.Name
	}
	return names, nil
}

// FetchSecret returns the current value of a named secret, leasing it on
// first use and auto-renewing thereafter. Safe (and cheap) to call per
// operation: after the first call it reads from memory, and a rotated value
// appears here within the renewal window (~12 h) with no restart.
//
// The value is the exact stored payload bytes as a string — by convention
// the provider's credential verbatim, usually plain text.
func (s *SDK) FetchSecret(name string) (string, error) {
	s.mu.Lock()
	r := s.leases[name]
	s.mu.Unlock()
	if r == nil {
		nr, err := s.c.LeaseRenewed(s.ctx, name, nil)
		if err != nil {
			return "", err
		}
		s.mu.Lock()
		if cur := s.leases[name]; cur != nil {
			s.mu.Unlock()
			nr.Stop() // lost a benign race; use the winner
			r = cur
		} else {
			s.leases[name] = nr
			s.mu.Unlock()
			r = nr
		}
	}
	v, _, _ := r.Value()
	return string(v), nil
}

// Model returns what a model profile means right now: the provider and
// model to call and the parameters that go with that model. Services
// hardcode profile names ("main-xhigh", "tts") instead of model names, so
// the operator can move the whole fleet to a new model from one place.
//
// Call it per operation, like FetchSecret: after the first call it reads
// from memory, and a change made by the operator appears here within about
// five minutes, with no restart. The first call fetches from keep and fails
// if keep cannot be reached. Later calls never fail for that reason — the
// last answer keeps being served.
//
// A name keep does not define is an error, never a guess at a default:
// fail the operation and tell the operator.
func (s *SDK) Model(name string) (ModelProfile, error) {
	m := &s.models
	m.mu.Lock()
	p, ok := m.profiles[name]
	loaded, age := m.profiles != nil, time.Since(m.fetchedAt)
	m.mu.Unlock()

	if !ok && (!loaded || age > m.recheckAfter()) {
		// first use, or a name the operator may have added since
		if err := s.fetchModels(); err != nil && !loaded {
			return ModelProfile{}, fmt.Errorf("keep: model profiles: %w", err)
		}
		m.mu.Lock()
		p, ok = m.profiles[name]
		m.mu.Unlock()
	}
	if !ok {
		return ModelProfile{}, fmt.Errorf("keep: no model profile %q is defined for this service", name)
	}

	m.mu.Lock()
	if m.used == nil {
		m.used = map[string]int64{}
	}
	m.used[name] = p.Version
	start := !m.looping
	m.looping = true
	m.mu.Unlock()
	if start {
		go s.modelLoop()
	}
	return p, nil
}

func (s *SDK) fetchModels() error {
	m := &s.models
	m.fetch.Lock()
	defer m.fetch.Unlock()
	profiles, err := s.c.ModelProfiles()
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.profiles, m.fetchedAt = profiles, time.Now()
	m.mu.Unlock()
	return nil
}

// modelLoop keeps the cached profiles current, with jitter so a fleet does
// not ask in lockstep. A failed fetch changes nothing: the last good set
// stays in use until keep answers again.
func (s *SDK) modelLoop() {
	every := s.models.refreshEvery()
	for {
		wait := every - every/5 + time.Duration(rand.Int63n(int64(2*every/5)+1))
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(wait):
		}
		s.fetchModels()
	}
}

// usedModelProfiles reports, for the status keep-alive, each profile this
// process has asked for and the version of it currently cached — what the
// next call to Model would hand out.
func (s *SDK) usedModelProfiles() map[string]int64 {
	m := &s.models
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.used) == 0 {
		return nil
	}
	out := make(map[string]int64, len(m.used))
	for name, version := range m.used {
		if p, ok := m.profiles[name]; ok {
			version = p.Version
		}
		out[name] = version
	}
	return out
}

// Backup snapshots and uploads a SQLite database (stateless; run it
// periodically — uploads are idempotent).
func (s *SDK) Backup(dbName, sqlitePath string) (*BackupResult, error) {
	return s.c.BackupDatabase(dbName, sqlitePath)
}

// Raw exposes the underlying low-level API client.
func (s *SDK) Raw() *Client { return s.c }

// Close stops keep-alives and all background renewals.
func (s *SDK) Close() { s.cancel() }
