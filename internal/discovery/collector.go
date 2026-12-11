// Package discovery collects a read-only inventory of an OpenBao cluster and
// derives migration findings from it.
//
// The package is organised as follows:
//
//   - endpoints.go is the catalogue of every API path that may be requested.
//   - collector.go (this file) holds the run state, the two helper functions
//     through which all requests are made, and coverage tracking.
//   - cluster.go, namespaces.go, mounts.go, policies.go, identity.go,
//     leases.go, auth.go and secrets_*.go are the collectors, one per area.
//   - redact.go scrubs every response before it is stored.
//   - findings.go turns the collected data into migration findings.
//   - model.go defines the report schema.
//
// Collectors never abort the run when a path is forbidden, missing or
// unsupported. The failure is recorded in the coverage section of the report
// and collection continues.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"openbao-discovery/internal/bao"
)

// API is the subset of the read-only client the collectors use. It is an
// interface so that tests can substitute a fake, and so that it is obvious
// at a glance that collectors can only Get and List.
type API interface {
	Get(ctx context.Context, namespace, path string) (*bao.Response, error)
	GetWithQuery(ctx context.Context, namespace, path string, query url.Values) (*bao.Response, error)
	List(ctx context.Context, namespace, path string) (*bao.ListResponse, error)
	Stats() bao.Stats
}

// Areas that can be disabled with the -skip flag.
var SkippableAreas = []string{"kv", "leases", "identity", "policies", "auth", "secrets", "host-info"}

// FatalError marks a problem that makes the whole run pointless, such as an
// unreachable server or an invalid token. The command exits non-zero only
// for these.
type FatalError struct{ Err error }

func (e *FatalError) Error() string { return e.Err.Error() }
func (e *FatalError) Unwrap() error { return e.Err }

// run is the state of one discovery run.
type run struct {
	api      API
	started  time.Time // collection time, the reference for "is this in the past?"
	opts     Options
	rep      *Report
	skip     map[string]bool
	coverage map[string]*CoverageEntry
	order    []string // coverage keys in first-use order
	progress func(string)

	// breaker is true while per-namespace collectors run. In that phase two
	// consecutive "service unavailable" answers mark the namespace as
	// unavailable, and no further requests are sent to it.
	breaker     bool
	unavailable map[string]string // namespace path -> reason

	// versions are the version strings the cluster reported: the health
	// check, the seal status and every node of sys/ha-status. gate is the
	// oldest of them, or unknown when any of them cannot be understood;
	// all version-dependent behaviour follows gate (see decideVersion).
	versions []string
	gate     serverVersion

	// logFailed is the first error from writing the request log.
	logFailed error
	// ctx is the context of the run, kept to explain why a run stopped.
	ctx         context.Context
	consecutive map[string]int // namespace path -> consecutive HTTP 503 answers
}

// errNamespaceUnavailable is returned instead of sending a request to a
// namespace that has been found to be locked, sealed or being deleted.
var errNamespaceUnavailable = errors.New("namespace is unavailable")

// errRunStopped is returned instead of sending a request after the run was
// interrupted or reached -max-duration.
var errRunStopped = errors.New("the run stopped before this request was sent")

// namespaceCollectors are the collectors that run once per namespace. When
// a namespace cannot be collected, or an area is skipped, each of them gets
// a NOT COLLECTED coverage entry, so that no table or finding can mistake
// "not looked at" for "nothing there".
var namespaceCollectors = []string{
	"mounts.secrets", "mounts.auth", "policies.acl", "policies.password",
	"identity.entities", "identity.groups", "identity.oidc", "identity.mfa",
	"leases", "external_keys",
}

// skippedCollectors maps an area of the -skip flag to the per-namespace
// collectors it turns off. The areas "auth", "secrets" and "kv" turn off
// per-mount collectors and are handled where the mounts are known.
var skippedCollectors = map[string][]string{
	"policies": {"policies.acl", "policies.password"},
	"identity": {"identity.entities", "identity.groups", "identity.oidc", "identity.mfa"},
	"leases":   {"leases"},
}

// markNotCollected gives every listed collector of a namespace that has no
// coverage entry yet a NOT COLLECTED entry with the given reason.
func (r *run) markNotCollected(ns string, collectors []string, reason string) {
	for _, c := range collectors {
		s := r.scope(c, ns, "")
		if _, exists := r.coverage[s.key()]; !exists {
			s.note(reason)
		}
	}
}

// Run performs a complete discovery and returns the report. The returned
// error is non-nil only for fatal problems; everything else is recorded in
// the report's coverage section.
func Run(ctx context.Context, api API, opts Options, tool ToolInfo, address string, progress func(string)) (*Report, error) {
	if progress == nil {
		progress = func(string) {}
	}
	start := time.Now()
	r := &run{
		api:         api,
		started:     start,
		opts:        opts,
		skip:        map[string]bool{},
		coverage:    map[string]*CoverageEntry{},
		progress:    progress,
		unavailable: map[string]string{},
		consecutive: map[string]int{},
		rep: &Report{
			SchemaVersion: SchemaVersion,
			Tool:          tool,
			CollectedAt:   start.UTC().Format(time.RFC3339),
			Target:        Target{Address: bao.DisplayAddress(address), StartNamespace: displayNS(opts.StartNamespace)},
			Options:       opts,
		},
	}
	for _, s := range opts.Skip {
		r.skip[s] = true
	}

	r.ctx = ctx
	// The pre-flight checks are the only place a failure is fatal.
	if err := r.preflight(ctx); err != nil {
		return nil, err
	}

	progress("Collecting cluster-wide information")
	r.collectCluster(ctx)
	r.rep.Cluster.VersionNote = VersionNote(r.rep.Cluster.Version)
	if r.rep.Cluster.VersionNote != "" {
		progress("[WARN] " + r.rep.Cluster.VersionNote)
	}

	progress("Discovering namespaces")
	r.rep.Namespaces = r.discoverNamespaces(ctx)
	for _, ns := range r.rep.Namespaces {
		if ctx.Err() != nil {
			// The run was interrupted or timed out. The namespaces that
			// were not reached stay in the report, each marked as not
			// collected, instead of appearing as empty namespaces.
			ns.NotReached = true
			ns.SecretMounts, ns.AuthMounts = []*Mount{}, []*Mount{}
			ns.Policies, ns.PasswordPolicies = []Policy{}, []Policy{}
			r.scope("namespace", ns.Path, "").note("the run stopped before this namespace was reached; no request was sent to it")
			continue
		}
		progress(fmt.Sprintf("Collecting namespace %q", displayNS(ns.Path)))
		r.collectNamespace(ctx, ns)
	}

	if r.logFailed != nil {
		// Every request must be logged. When the log cannot be written
		// (a full disk, for example) the run does not continue and no
		// report is written from requests that are not on record.
		return nil, &FatalError{fmt.Errorf("the request log could not be written, so the run was stopped and no report was produced: %w", r.logFailed)}
	}
	if ctx.Err() != nil {
		// A timeout or interrupt still yields a (partial) report, clearly
		// marked as such.
		r.rep.Coverage.Aborted = "the run stopped early: " + r.stopReason()
	}
	if opts.RedactNames {
		r.hashQuotaPaths()
	}
	r.finishCoverage()
	// Scrub the collected data before anything is derived from it: findings
	// quote names and values from the data, and they must quote the scrubbed
	// form. See scrub.go for why the text composed below is treated
	// differently from the data.
	ScrubReport(r.rep)
	r.rep.Findings = Analyze(r.rep)
	r.rep.Summary = Summarize(r.rep)
	// Last line of defence: scrub every string of the finished report.
	ScrubReport(r.rep)
	r.rep.DurationSeconds = time.Since(start).Round(time.Millisecond).Seconds()
	return r.rep, nil
}

// collectNamespace runs every per-namespace collector.
//
// A namespace that is locked, sealed or being deleted answers every request
// with an error. Probing each path of such a namespace would only produce
// noise and cost time, so collection stops as soon as the namespace is known
// to be unavailable, and one coverage entry explains why.
func (r *run) collectNamespace(ctx context.Context, ns *Namespace) {
	if reason := unavailableFromInfo(ns); reason != "" {
		r.unavailable[ns.Path] = reason
	}
	if r.unavailable[ns.Path] != "" {
		// Give the report an empty but well-formed namespace.
		ns.SecretMounts, ns.AuthMounts = []*Mount{}, []*Mount{}
		ns.Policies, ns.PasswordPolicies = []Policy{}, []Policy{}
	}
	r.breaker = true
	defer func() { r.breaker = false }()

	steps := []func(){
		func() { r.collectMounts(ctx, ns) },
		func() {
			if !r.skip["policies"] {
				r.collectPolicies(ctx, ns)
			}
		},
		func() {
			if !r.skip["identity"] {
				r.collectIdentity(ctx, ns)
			}
		},
		func() {
			if !r.skip["leases"] {
				r.collectLeases(ctx, ns)
			}
		},
		func() { r.collectExternalKeys(ctx, ns) },
		func() {
			for _, m := range ns.AuthMounts {
				if r.unavailable[ns.Path] != "" {
					return
				}
				if r.skip["auth"] {
					r.scope("auth."+baseType(m.Type), ns.Path, m.Path).note("skipped with -skip auth")
					continue
				}
				r.collectAuthMount(ctx, ns, m)
			}
		},
		func() {
			for _, m := range ns.SecretMounts {
				if r.unavailable[ns.Path] != "" {
					return
				}
				if internalMountTypes[m.Type] {
					continue
				}
				if r.skip["secrets"] {
					r.scope("secrets."+m.Type, ns.Path, m.Path).note("skipped with -skip secrets")
					continue
				}
				r.collectSecretsMount(ctx, ns, m)
			}
		},
	}
	// A skipped area is not collected, and the report has to say so in
	// every place where its numbers would otherwise appear as zero.
	for _, area := range sortedKeys(skippedCollectors) {
		if r.skip[area] {
			r.markNotCollected(ns.Path, skippedCollectors[area], "skipped with -skip "+area)
		}
	}
	for _, step := range steps {
		if reason := r.unavailable[ns.Path]; reason != "" {
			// One coverage entry stands for the whole namespace; the
			// findings treat every collector of an unavailable namespace
			// as not collected (see indexCoverage).
			ns.Unavailable = reason
			r.scope("namespace", ns.Path, "").note(reason)
			return
		}
		step()
	}
	if reason := r.unavailable[ns.Path]; reason != "" {
		ns.Unavailable = reason
		r.scope("namespace", ns.Path, "").note("the namespace became unavailable during collection, so its data is incomplete: " + reason)
	}
}

// unavailableFromInfo inspects what the parent namespace reported about a
// namespace. A locked or tainted namespace is not queried at all.
func unavailableFromInfo(ns *Namespace) string {
	switch {
	case boolean(ns.Info, "locked"):
		return "the namespace is API-locked (reported by its parent namespace); no request was sent to it"
	case boolean(ns.Info, "tainted"):
		return "the namespace is tainted, which means it is being deleted (reported by its parent namespace); no request was sent to it"
	}
	return ""
}

// observe feeds the outcome of a request to the namespace circuit breaker.
func (s *scope) observe(err error) {
	if !s.r.breaker {
		return
	}
	if bao.StatusOf(err) != 503 {
		s.r.consecutive[s.ns] = 0
		return
	}
	s.r.consecutive[s.ns]++
	if s.r.consecutive[s.ns] >= 2 && s.r.unavailable[s.ns] == "" {
		s.r.unavailable[s.ns] = "the server answered two consecutive requests with: " + s.r.reasonFor(err)
	}
}

// blocked reports whether the scope's namespace is known to be unavailable.
func (s *scope) blocked() bool {
	return s.r.unavailable[s.ns] != ""
}

// shown returns the path of a request as it is written to the request log
// and to coverage reasons: the real path, or with -redact-names the path
// with its name segments hashed.
func (s *scope) shown(ep *Endpoint, args []string) string {
	if !s.r.opts.RedactNames {
		return ep.Path(args...)
	}
	return ep.RedactedPath(args...)
}

// logContext attaches the display path to the context when names are
// hashed, so that the request log never contains the real names.
func (s *scope) logContext(ctx context.Context, shown string) context.Context {
	if !s.r.opts.RedactNames {
		return ctx
	}
	return bao.WithLogPath(ctx, shown)
}

// scope identifies which collector is asking, in which namespace and for
// which mount. All requests go through a scope so that every outcome lands
// in the right coverage entry.
type scope struct {
	r         *run
	collector string
	ns        string
	mount     string
}

func (r *run) scope(collector, ns, mount string) *scope {
	return &scope{r: r, collector: collector, ns: ns, mount: mount}
}

// key identifies the coverage entry of the scope.
func (s *scope) key() string {
	return s.collector + "\x00" + s.ns + "\x00" + s.mount
}

// limit records that a cap cut this collector short although no request
// failed. The collector is then reported as PARTIAL and its counts as lower
// bounds.
func (s *scope) limit(reason string) {
	e := s.entry()
	for _, existing := range e.Limits {
		if existing == reason {
			return
		}
	}
	if len(e.Limits) < 8 {
		e.Limits = append(e.Limits, reason)
	}
}

// detailLimit is limit for -max-detail-reads: the objects were all listed
// and counted, only not all read, so the counts stay exact.
func (s *scope) detailLimit(reason string) {
	before := len(s.entry().Limits)
	s.limit(reason)
	if e := s.entry(); len(e.Limits) > before {
		e.detailLimits++
	}
}

// entry returns the coverage entry of the scope, creating it on first use.
func (s *scope) entry() *CoverageEntry {
	key := s.key()
	e, ok := s.r.coverage[key]
	if !ok {
		e = &CoverageEntry{Collector: s.collector, Namespace: displayNS(s.ns), Mount: s.mount}
		s.r.coverage[key] = e
		s.r.order = append(s.r.order, key)
	}
	return e
}

// get reads one endpoint. It returns nil when the path is unset or the
// request failed; a failure is recorded in the coverage entry, an unset path
// is not (it simply means there is nothing configured).
func (s *scope) get(ctx context.Context, ep *Endpoint, args ...string) map[string]any {
	data, _ := s.getE(ctx, ep, args...)
	return data
}

// getE is get for the few callers that need to inspect the error.
func (s *scope) getE(ctx context.Context, ep *Endpoint, args ...string) (map[string]any, error) {
	data, err := s.tryGet(ctx, ep, args...)
	if err != nil && !bao.IsAbsent(err) {
		// This includes requests that were not sent or not answered because
		// the run stopped: what they would have returned is missing from
		// the report, and the coverage entry has to say so.
		s.fail(s.shown(ep, args), err)
	}
	return data, err
}

// tryGet reads one endpoint without recording a failure as a coverage gap.
// It is used where an error response is an expected answer.
func (s *scope) tryGet(ctx context.Context, ep *Endpoint, args ...string) (map[string]any, error) {
	if s.blocked() {
		return nil, errNamespaceUnavailable
	}
	e := s.entry()
	if ctx.Err() != nil || s.r.logFailed != nil {
		return nil, errRunStopped
	}
	if err := s.refuse(ep, args); err != nil {
		return nil, err
	}
	path := ep.Path(args...)
	ctx = s.logContext(ctx, s.shown(ep, args))
	var resp *bao.Response
	var err error
	if ep.Query != "" {
		q, _ := url.ParseQuery(ep.Query)
		resp, err = s.r.api.GetWithQuery(ctx, s.ns, path, q)
	} else {
		resp, err = s.r.api.Get(ctx, s.ns, path)
	}
	e.Requests++
	s.observe(err)
	s.r.watchLog(err)
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// list performs one LIST. It returns nil when the request failed (recorded
// in coverage) and an empty result when there is nothing to list.
func (s *scope) list(ctx context.Context, ep *Endpoint, args ...string) *bao.ListResponse {
	return s.listShown(ctx, ep, "", args...)
}

// listShown is list with an explicit display path for the request log, for
// the one caller (the lease walk) whose path cannot be hashed by placeholder.
// An empty shown means "derive it from the endpoint".
func (s *scope) listShown(ctx context.Context, ep *Endpoint, shown string, args ...string) *bao.ListResponse {
	if shown == "" || !s.r.opts.RedactNames {
		shown = s.shown(ep, args)
	}
	lr, err := s.tryListShown(ctx, ep, shown, args...)
	if err != nil {
		s.fail(shown, err)
		return nil
	}
	return lr
}

// tryList is list for optional endpoints: a failure is returned to the
// caller instead of being recorded as a coverage gap, so that the caller can
// fall back to another endpoint.
func (s *scope) tryList(ctx context.Context, ep *Endpoint, args ...string) (*bao.ListResponse, error) {
	return s.tryListShown(ctx, ep, s.shown(ep, args), args...)
}

// optionalList lists an endpoint that does not exist on every server
// version. "Not found" and "not supported" answers are expected and are not
// coverage gaps; every other failure (permission denied, a redirect, a
// server error) is recorded like for any other request.
func (s *scope) optionalList(ctx context.Context, ep *Endpoint, args ...string) *bao.ListResponse {
	lr, err := s.tryList(ctx, ep, args...)
	if err == nil {
		return lr
	}
	if status := bao.StatusOf(err); status != 400 && status != 404 && status != 405 {
		s.fail(s.shown(ep, args), err)
	}
	return nil
}

func (s *scope) tryListShown(ctx context.Context, ep *Endpoint, shown string, args ...string) (*bao.ListResponse, error) {
	if s.blocked() {
		return nil, errNamespaceUnavailable
	}
	e := s.entry()
	if ctx.Err() != nil || s.r.logFailed != nil {
		return nil, errRunStopped
	}
	if err := s.refuse(ep, args); err != nil {
		return nil, err
	}
	lr, err := s.r.api.List(s.logContext(ctx, shown), s.ns, ep.Path(args...))
	e.Requests++
	s.observe(err)
	s.r.watchLog(err)
	if err == nil && lr != nil && lr.Truncated {
		// Every LIST of the tool passes through here, so no truncated list
		// can go unreported, whatever the caller does with the result.
		s.limit(fmt.Sprintf("the list at %s holds more than -max-list (%d) entries; everything counted from it is a lower bound", shown, s.r.opts.MaxList))
	}
	return lr, err
}

// errUnsafeName is returned instead of sending a request whose path would
// be built from a name that fails Endpoint.Check.
var errUnsafeName = errors.New("the request was not sent because a name is unsafe in a path")

// refuse applies Endpoint.Check. A refused request is not sent; the
// coverage entry gets a note (a few at most), with the display path so that
// -redact-names holds.
func (s *scope) refuse(ep *Endpoint, args []string) error {
	err := ep.Check(args...)
	if err == nil {
		return nil
	}
	e := s.entry()
	if len(e.Notes) < 5 {
		e.Notes = append(e.Notes, fmt.Sprintf("one item was not read because its name cannot be used safely in a request path (%v); no request was sent for %s", err, s.shown(ep, args)))
	}
	return errUnsafeName
}

// watchLog remembers the first failure to write the request log. Every
// request must be logged; once that is no longer possible, no further
// request is sent and the run ends with a fatal error.
func (r *run) watchLog(err error) {
	if r.logFailed == nil && errors.Is(err, bao.ErrRequestLog) {
		r.logFailed = err
	}
}

// fail records a failed request in the coverage entry. The path must be the
// display path (see shown), never a raw path, so that -redact-names holds
// for coverage reasons too.
func (s *scope) fail(path string, err error) {
	if errors.Is(err, errUnsafeName) {
		return // recorded as a note by refuse
	}
	if errors.Is(err, errNamespaceUnavailable) {
		// No request was sent, and the namespace has its own coverage
		// entry that gives the reason once. A collector that had already
		// sent requests is marked as cut short; one that had not started
		// gets no entry of its own.
		e, started := s.r.coverage[s.key()]
		if started && e.gaps == 0 {
			e.gaps++
			e.Reasons = append(e.Reasons, "the namespace became unavailable before this collector finished (see the \"namespace\" entry)")
		}
		return
	}
	e := s.entry()
	if errors.Is(err, errRunStopped) {
		// No request was sent, so none is counted; the entry records the
		// gap.
		e.gaps++
		reason := "the run stopped (" + s.r.stopReason() + ") before this collector finished"
		for _, existing := range e.Reasons {
			if existing == reason {
				return
			}
		}
		e.Reasons = append(e.Reasons, reason)
		return
	}
	e.Failed++
	reason := s.r.reasonFor(err)
	if bao.StatusOf(err) == 403 && s.mount != "" {
		// The static policy has no rules for mounts, so this is the usual
		// cause; tell the operator how to close the gap.
		reason += "; the token's policy does not cover this mount: generate a policy from the real mount tables with \"bao-discovery -generate-policy\""
	}
	for _, existing := range e.Reasons {
		if strings.HasPrefix(existing, reason+" (") {
			return
		}
	}
	// Keep the list short: the first path per distinct reason is enough to
	// diagnose a missing permission.
	if len(e.Reasons) < 8 {
		e.Reasons = append(e.Reasons, fmt.Sprintf("%s (first seen at %s)", reason, path))
	}
}

// note records that something was not collected although no request was
// sent for it (for example "skipped with -skip"). The entry shows up as a
// gap; its request counters are not touched, so that the Requests column of
// the coverage table adds up to the requests in requests.log.
func (s *scope) note(reason string) {
	e := s.entry()
	e.gaps++
	e.Reasons = append(e.Reasons, reason)
}

// stopReason says in plain words why the run stopped early.
func (r *run) stopReason() string {
	switch {
	case r.ctx == nil || r.ctx.Err() == nil:
		return "interrupt or -max-duration"
	case errors.Is(r.ctx.Err(), context.DeadlineExceeded) && r.opts.MaxDuration != "":
		return "-max-duration (" + r.opts.MaxDuration + ") was reached"
	case errors.Is(r.ctx.Err(), context.DeadlineExceeded):
		return "the time limit was reached"
	}
	return "interrupted by the user"
}

// reasonFor converts an error into a short, stable explanation. Text that
// comes from the server is scrubbed with RedactString, and with
// -redact-names it is left out altogether, because server messages often
// quote the path that was requested.
func (r *run) reasonFor(err error) string {
	var ae *bao.APIError
	if errors.As(err, &ae) {
		msg := strings.Join(strings.Fields(strings.Join(ae.Errors, "; ")), " ")
		msg = RedactString(strings.TrimPrefix(msg, "1 error occurred: * "))
		rootOnly := strings.Contains(msg, "root namespace")
		locked := strings.Contains(msg, "locked")
		if r.opts.RedactNames && msg != "" {
			msg = "server message withheld because -redact-names is set"
		}
		switch {
		case ae.RedirectHost != "":
			return fmt.Sprintf("the server answered with a redirect to host %s, which was not followed; "+
				"point the tool at an address that answers directly, such as the active node or a load balancer (HTTP %d)", ae.RedirectHost, ae.Status)
		case ae.Status == 403:
			return "permission denied (HTTP 403)"
		case ae.Status == 404 || ae.Status == 405:
			if msg == "" {
				msg = "not found"
			}
			return fmt.Sprintf("not supported by this server or mount: %s (HTTP %d)", msg, ae.Status)
		case rootOnly:
			return fmt.Sprintf("only available in the root namespace (HTTP %d)", ae.Status)
		case locked && ae.Status == 503:
			return "the namespace is API-locked (HTTP 503)"
		case msg == "":
			return fmt.Sprintf("the server answered HTTP %d without a message", ae.Status)
		default:
			return fmt.Sprintf("%s (HTTP %d)", msg, ae.Status)
		}
	}
	if r.ctx != nil && r.ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
		return "the run stopped (" + r.stopReason() + ") while this request was in progress"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "the request timed out (-timeout)"
	}
	if errors.Is(err, context.Canceled) {
		return "the request was cancelled"
	}
	if r.opts.RedactNames {
		return "request failed without an HTTP response (details withheld because -redact-names is set; see requests.log)"
	}
	return "request failed: " + RedactString(strings.Join(strings.Fields(err.Error()), " "))
}

// finishCoverage turns the coverage map into the ordered report section.
func (r *run) finishCoverage() {
	cov := &r.rep.Coverage
	for _, key := range r.order {
		e := r.coverage[key]
		// A gap is something that was not collected without a request
		// having been sent for it. It counts like a failed request for the
		// status, but not in the request counters.
		bad, total := e.Failed+e.gaps, e.Requests+e.gaps
		switch {
		case bad == 0 && len(e.Limits) == 0:
			e.Status = StatusOK
		case bad > 0 && bad >= total:
			e.Status = StatusNotCollected
		default:
			e.Status = StatusPartial
		}
		cov.Collectors = append(cov.Collectors, *e)
		if e.Status != StatusOK {
			where := "namespace " + e.Namespace
			if e.Mount != "" {
				where += ", mount " + e.Mount
			}
			label := "not collected"
			if e.Status == StatusPartial {
				label = "incomplete"
			}
			cov.NotCollected = append(cov.NotCollected,
				fmt.Sprintf("%s [%s] (%s): %s: %s", e.Collector, e.Status, where, label, strings.Join(append(append([]string{}, e.Reasons...), e.Limits...), "; ")))
		}
	}
	if cov.NotCollected == nil {
		cov.NotCollected = []string{}
	}
	cov.Requests = r.api.Stats()
}

// name returns a name as it should appear in the report: unchanged, or
// hashed when -redact-names is set.
func (r *run) name(n string) string {
	if r.opts.RedactNames {
		return HashName(n)
	}
	return n
}

// itemSpec controls how collection() turns a server object into an Item.
type itemSpec struct {
	// keep lists the attributes that are retained even with -redact-names,
	// because they are non-identifying settings the findings depend on.
	keep []string
	// drop lists attributes that are always removed, typically bulky public
	// material such as certificates.
	drop []string
	// derive may add computed attributes; it receives the raw response.
	derive func(raw map[string]any, attrs map[string]any)
}

// collection lists a set of objects and, when read is non-nil, reads each
// one (up to -max-detail-reads). It returns nil when the list failed.
func (s *scope) collection(ctx context.Context, list *Endpoint, read *Endpoint, spec itemSpec) *Collection {
	lr := s.list(ctx, list, s.mountArgs()...)
	if lr == nil {
		return nil
	}
	col := &Collection{Count: len(lr.Keys), Truncated: lr.Truncated}
	for i, key := range lr.Keys {
		item := Item{Name: s.r.name(key)}
		var raw map[string]any
		switch {
		case read != nil && i < s.r.opts.MaxDetailReads:
			raw = s.get(ctx, read, s.mountArgs(key)...)
		case read != nil:
			if !col.DetailsTruncated {
				s.detailLimit(fmt.Sprintf("the collection at %s holds more than -max-detail-reads (%d) items; the remaining items were counted but not read", s.shown(list, s.mountArgs()), s.r.opts.MaxDetailReads))
			}
			col.DetailsTruncated = true
		default:
			// Some LIST endpoints return per-key details directly.
			raw, _ = lr.KeyInfo[key].(map[string]any)
		}
		item.Attributes = s.r.attributes(raw, spec)
		col.Items = append(col.Items, item)
	}
	return col
}

// mountArgs builds the placeholder arguments for an endpoint: the mount path
// first when the scope belongs to a mount, followed by extra.
func (s *scope) mountArgs(extra ...string) []string {
	if s.mount == "" {
		return extra
	}
	return append([]string{s.mount}, extra...)
}

// countOnly lists a set of objects and keeps only how many there are.
func (s *scope) countOnly(ctx context.Context, list *Endpoint) *Collection {
	lr := s.list(ctx, list, s.mountArgs()...)
	if lr == nil {
		return nil
	}
	return &Collection{Count: len(lr.Keys), Truncated: lr.Truncated}
}

// attributes sanitises a raw object according to spec.
func (r *run) attributes(raw map[string]any, spec itemSpec) map[string]any {
	if raw == nil {
		return nil
	}
	clean := SanitizeMap(raw)
	for _, d := range spec.drop {
		delete(clean, d)
	}
	if spec.derive != nil {
		spec.derive(raw, clean)
	}
	if !r.opts.RedactNames {
		return clean
	}
	// With -redact-names, free-form attributes may contain names (allowed
	// domains, bound service accounts, user names), so only the explicitly
	// listed settings survive, and names inside those are hashed.
	kept := map[string]any{}
	for _, k := range spec.keep {
		if v, ok := clean[k]; ok {
			kept[k] = v
		}
	}
	hashConfigNames(kept)
	if len(kept) == 0 {
		return nil
	}
	return kept
}

// displayNS renders a namespace path for humans: the root namespace has an
// empty path in the API and is shown as "root".
func displayNS(ns string) string {
	ns = strings.Trim(ns, "/")
	if ns == "" {
		return "root"
	}
	return ns
}

// Helpers for reading loosely typed JSON values.

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func boolean(m map[string]any, key string) bool {
	b, _ := m[key].(bool)
	return b
}

func integer(m map[string]any, key string) int {
	switch t := m[key].(type) {
	case float64:
		return int(t)
	case int:
		return t
	}
	return 0
}

func object(m map[string]any, key string) map[string]any {
	o, _ := m[key].(map[string]any)
	return o
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// config sanitises a configuration object for storage in the report. With
// -redact-names it additionally hashes the names that known reference
// fields hold (see hashConfigNames).
func (r *run) config(m map[string]any) map[string]any {
	clean := SanitizeMap(m)
	if r.opts.RedactNames && clean != nil {
		hashConfigNames(clean)
	}
	return clean
}

// hashQuotaPaths hashes the part of each rate-limit quota path that lies
// below the mount. It runs after the namespaces were collected, because
// only the mount tables say where the mount path ends: in
// "team/kv/data/app" the namespace "team" and the mount "kv" stay readable
// (as they do everywhere else in the report) and "data/app" is hashed
// segment by segment. When no mount matches, everything below the namespace
// is hashed.
func (r *run) hashQuotaPaths() {
	for _, quota := range r.rep.Cluster.RateLimitQuotas {
		path, ok := quota["path"].(string)
		if !ok || path == "" {
			continue
		}
		quota["path"] = r.hashBelowMount(path)
	}
}

// hashBelowMount implements the rule described at hashQuotaPaths.
func (r *run) hashBelowMount(path string) string {
	trailing := strings.HasSuffix(path, "/")
	path = strings.Trim(path, "/")
	var home *Namespace
	for _, ns := range r.rep.Namespaces {
		if ns.Path == "" || path == ns.Path || strings.HasPrefix(path, ns.Path+"/") {
			if home == nil || len(ns.Path) > len(home.Path) {
				home = ns
			}
		}
	}
	prefix, rest := "", path
	if home != nil && home.Path != "" {
		prefix = home.Path + "/"
		rest = strings.TrimPrefix(strings.TrimPrefix(path, home.Path), "/")
	}
	mount := ""
	if home != nil {
		for _, list := range [][]*Mount{home.SecretMounts, home.AuthMounts} {
			for _, m := range list {
				if (rest == m.Path || strings.HasPrefix(rest, m.Path+"/")) && len(m.Path) > len(mount) {
					mount = m.Path
				}
			}
		}
	}
	if mount != "" {
		prefix += mount + "/"
		rest = strings.TrimPrefix(strings.TrimPrefix(rest, mount), "/")
	}
	out := strings.TrimSuffix(prefix, "/")
	if rest != "" {
		out = prefix + HashPath(rest)
	}
	if trailing {
		out += "/"
	}
	return out
}
