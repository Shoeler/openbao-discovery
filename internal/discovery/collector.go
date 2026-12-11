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
	consecutive map[string]int    // namespace path -> consecutive HTTP 503 answers
}

// errNamespaceUnavailable is returned instead of sending a request to a
// namespace that has been found to be locked, sealed or being deleted.
var errNamespaceUnavailable = errors.New("namespace is unavailable")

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

	// The pre-flight checks are the only place a failure is fatal.
	if err := r.preflight(ctx); err != nil {
		return nil, err
	}

	progress("Collecting cluster-wide information")
	r.collectCluster(ctx)

	progress("Discovering namespaces")
	r.rep.Namespaces = r.discoverNamespaces(ctx)
	for _, ns := range r.rep.Namespaces {
		if ctx.Err() != nil {
			break
		}
		progress(fmt.Sprintf("Collecting namespace %q", displayNS(ns.Path)))
		r.collectNamespace(ctx, ns)
	}

	if err := ctx.Err(); err != nil {
		// A timeout or interrupt still yields a (partial) report, clearly
		// marked as such.
		r.rep.Coverage.Aborted = "the run stopped early: " + err.Error()
	}
	r.finishCoverage()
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
			if !r.skip["auth"] {
				for _, m := range ns.AuthMounts {
					if r.unavailable[ns.Path] != "" {
						return
					}
					r.collectAuthMount(ctx, ns, m)
				}
			}
		},
		func() {
			if !r.skip["secrets"] {
				for _, m := range ns.SecretMounts {
					if r.unavailable[ns.Path] != "" {
						return
					}
					r.collectSecretsMount(ctx, ns, m)
				}
			}
		},
	}
	for _, step := range steps {
		if reason := r.unavailable[ns.Path]; reason != "" {
			ns.Unavailable = reason
			r.scope("namespace", ns.Path, "").note(
				"the namespace is unavailable, so none of its collectors ran to completion: " + reason)
			return
		}
		step()
	}
	if reason := r.unavailable[ns.Path]; reason != "" {
		ns.Unavailable = reason
		r.scope("namespace", ns.Path, "").note(
			"the namespace became unavailable during collection, so its data is incomplete: " + reason)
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

// entry returns the coverage entry of the scope, creating it on first use.
func (s *scope) entry() *CoverageEntry {
	key := s.collector + "\x00" + s.ns + "\x00" + s.mount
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
	if err != nil && !bao.IsAbsent(err) && ctx.Err() == nil {
		s.fail(s.shown(ep, args), err)
	}
	return data, err
}

// tryGet reads one endpoint without recording a failure as a coverage gap.
// It is used where an error response is an expected answer.
func (s *scope) tryGet(ctx context.Context, ep *Endpoint, args ...string) (map[string]any, error) {
	e := s.entry()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.blocked() {
		return nil, errNamespaceUnavailable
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
	if ctx.Err() != nil {
		return nil
	}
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
	if status := bao.StatusOf(err); status != 400 && status != 404 && status != 405 && ctx.Err() == nil {
		s.fail(s.shown(ep, args), err)
	}
	return nil
}

func (s *scope) tryListShown(ctx context.Context, ep *Endpoint, shown string, args ...string) (*bao.ListResponse, error) {
	e := s.entry()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.blocked() {
		return nil, errNamespaceUnavailable
	}
	lr, err := s.r.api.List(s.logContext(ctx, shown), s.ns, ep.Path(args...))
	e.Requests++
	s.observe(err)
	return lr, err
}

// fail records a failed request in the coverage entry. The path must be the
// display path (see shown), never a raw path, so that -redact-names holds
// for coverage reasons too.
func (s *scope) fail(path string, err error) {
	e := s.entry()
	if errors.Is(err, errNamespaceUnavailable) {
		// No request was sent. Count it as a gap; the reason is given once,
		// in the "namespace" coverage entry.
		e.Requests++
		e.Failed++
		const reason = "the namespace is unavailable (see the \"namespace\" entry)"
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

// note adds a non-request remark (for example "skipped by -skip") to the
// coverage entry and marks it as failed so that it shows up as a gap.
func (s *scope) note(reason string) {
	e := s.entry()
	e.Failed++
	e.Requests++
	e.Reasons = append(e.Reasons, reason)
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
	if errors.Is(err, context.DeadlineExceeded) {
		return "request or run timed out"
	}
	if errors.Is(err, context.Canceled) {
		return "run was interrupted"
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
		switch {
		case e.Failed == 0:
			e.Status = StatusOK
		case e.Failed >= e.Requests:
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
			cov.NotCollected = append(cov.NotCollected,
				fmt.Sprintf("%s [%s] (%s): not collected: %s", e.Collector, e.Status, where, strings.Join(e.Reasons, "; ")))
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
	// listed settings survive.
	kept := map[string]any{}
	for _, k := range spec.keep {
		if v, ok := clean[k]; ok {
			kept[k] = v
		}
	}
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
