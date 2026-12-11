package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"openbao-discovery/internal/bao"
)

// coverageOf returns the coverage entry of a collector, or nil.
func coverageOf(rep *Report, collector, namespace, mount string) *CoverageEntry {
	for i := range rep.Coverage.Collectors {
		e := &rep.Coverage.Collectors[i]
		if e.Collector == collector && e.Namespace == namespace && e.Mount == mount {
			return e
		}
	}
	return nil
}

func findingText(f *Finding) string {
	if f == nil {
		return ""
	}
	return f.Title + "\n" + strings.Join(f.Evidence, "\n")
}

// TestEveryNamespaceCollectorHasACoverageEntry is the guarantee that tables
// and findings rely on: after a run there is an entry for every
// per-namespace collector in every namespace, whatever happened.
func TestEveryNamespaceCollectorHasACoverageEntry(t *testing.T) {
	variants := map[string]Options{"default": defaultOptions(), "everything skipped": defaultOptions()}
	skipped := variants["everything skipped"]
	skipped.Skip = SkippableAreas
	variants["everything skipped"] = skipped
	for name, opts := range variants {
		rep, _ := runFake(t, baseRoutes(), opts)
		for _, ns := range rep.Namespaces {
			for _, c := range namespaceCollectors {
				if coverageOf(rep, c, displayNS(ns.Path), "") == nil {
					t.Errorf("%s: namespace %s has no coverage entry for %s", name, displayNS(ns.Path), c)
				}
			}
		}
	}
}

// TestSkippedAreasAreReportedAsNotCollected covers -skip: a skipped area
// must show up as NOT COLLECTED in coverage and in the inventory status, and
// no finding may state a zero for it.
func TestSkippedAreasAreReportedAsNotCollected(t *testing.T) {
	opts := defaultOptions()
	opts.Skip = []string{"policies", "identity", "leases", "auth", "secrets"}
	rep, _ := runFake(t, baseRoutes(), opts)

	for _, c := range []string{"policies.acl", "policies.password", "identity.entities", "identity.groups", "identity.oidc", "identity.mfa", "leases"} {
		e := coverageOf(rep, c, "root", "")
		if e == nil || e.Status != StatusNotCollected || !strings.Contains(strings.Join(e.Reasons, " "), "-skip") {
			t.Errorf("%s: want NOT COLLECTED because of -skip, got %+v", c, e)
		}
	}
	mounts := 0
	for _, e := range rep.Coverage.Collectors {
		if e.Mount != "" {
			mounts++
			if e.Status != StatusNotCollected {
				t.Errorf("mount collector %s on %s ran although its area was skipped: %s", e.Collector, e.Mount, e.Status)
			}
		}
	}
	if mounts == 0 {
		t.Error("skipped mounts have no coverage entries")
	}
	for _, key := range []string{"acl_policies", "password_policies", "entities", "groups", "leases_counted"} {
		if got := rep.Summary.InventoryStatus[key]; got != StatusNotCollected {
			t.Errorf("inventory status of %s = %q, want NOT COLLECTED", key, got)
		}
	}
	if got := rep.Summary.InventoryStatus["secret_mounts"]; got != StatusOK {
		t.Errorf("the mount tables were read, so secret_mounts must be OK, got %q", got)
	}
	for _, id := range []string{"POL-001", "ID-001", "DYN-001"} {
		if f := findFinding(rep, id); f != nil {
			t.Errorf("%s must not be raised from data that was not collected: %s", id, f.Title)
		}
	}
	if kv := findFinding(rep, "KV-001"); kv == nil || !strings.Contains(kv.Title, "not collected") || strings.Contains(kv.Title, "hold 0 secrets") {
		t.Errorf("KV-001 must say that the contents were not collected: %s", findingText(kv))
	}
	if auth := findFinding(rep, "AUTH-003"); auth != nil && (strings.Contains(findingText(auth), " 0 roles") || !strings.Contains(findingText(auth), "roles: not collected")) {
		t.Errorf("AUTH-003 states a role count that was not collected: %s", findingText(auth))
	}
	if dyn := findFinding(rep, "DYN-002"); dyn != nil && !strings.Contains(findingText(dyn), "not collected") {
		t.Errorf("DYN-002 states counts that were not collected: %s", findingText(dyn))
	}
}

// TestForbiddenTablesAreNotZero covers HTTP 403 on mount tables and cluster
// endpoints: the inventory must not present the resulting zeros as counts.
func TestForbiddenTablesAreNotZero(t *testing.T) {
	routes := baseRoutes()
	for _, r := range []string{"|GET sys/mounts", "|GET sys/auth", "team-a|GET sys/mounts", "team-a|GET sys/auth", "|GET sys/audit", "|LIST sys/quotas/rate-limit"} {
		routes[r] = "403"
	}
	rep, _ := runFake(t, routes, defaultOptions())
	for _, key := range []string{"secret_mounts", "auth_mounts", "audit_devices", "rate_limit_quotas"} {
		if got := rep.Summary.InventoryStatus[key]; got != StatusNotCollected {
			t.Errorf("inventory status of %s = %q, want NOT COLLECTED", key, got)
		}
	}
	ns := findFinding(rep, "NS-001")
	if ns == nil || strings.Contains(findingText(ns), "0 secrets mounts") || !strings.Contains(findingText(ns), "secrets mounts: not collected") {
		t.Errorf("NS-001 must not state mount counts that were not collected: %s", findingText(ns))
	}
}

// stoppingAPI cancels the run after a number of requests.
type stoppingAPI struct {
	API
	left   int
	cancel context.CancelFunc
}

func (s *stoppingAPI) tick() {
	s.left--
	if s.left == 0 {
		s.cancel()
	}
}

func (s *stoppingAPI) Get(ctx context.Context, ns, path string) (*bao.Response, error) {
	defer s.tick() // stop after this request, which is still sent
	return s.API.Get(ctx, ns, path)
}

func (s *stoppingAPI) GetWithQuery(ctx context.Context, ns, path string, q url.Values) (*bao.Response, error) {
	defer s.tick()
	return s.API.GetWithQuery(ctx, ns, path, q)
}

func (s *stoppingAPI) List(ctx context.Context, ns, path string) (*bao.ListResponse, error) {
	defer s.tick()
	return s.API.List(ctx, ns, path)
}

// TestInterruptedRunMarksEverythingItDidNotReach covers a run that is
// stopped part-way: nothing that was not collected may be shown as OK or as
// an empty namespace.
func TestInterruptedRunMarksEverythingItDidNotReach(t *testing.T) {
	// Count the requests of a full run, then stop at several points.
	full, fake := runFake(t, baseRoutes(), defaultOptions())
	total := len(fake.requests)
	if total < 40 || len(full.Namespaces) != 2 {
		t.Fatalf("unexpected baseline: %d requests, %d namespaces", total, len(full.Namespaces))
	}
	for _, stopAfter := range []int{22, 30, total / 2, total - 5} {
		srv := httptest.NewServer(&fakeBao{t: t, routes: baseRoutes()})
		client, err := bao.New(bao.Config{Address: srv.URL, Token: "test-token", Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		rep, err := Run(ctx, &stoppingAPI{API: client, left: stopAfter, cancel: cancel}, defaultOptions(), ToolInfo{}, srv.URL, nil)
		srv.Close()
		cancel()
		if err != nil {
			t.Fatalf("stop after %d: %v", stopAfter, err)
		}
		if rep.Coverage.Aborted == "" {
			t.Fatalf("stop after %d: the report is not marked as incomplete", stopAfter)
		}
		notOK := 0
		for _, e := range rep.Coverage.Collectors {
			if e.Status != StatusOK {
				notOK++
			}
		}
		if notOK == 0 {
			t.Errorf("stop after %d: every collector is OK in an interrupted run", stopAfter)
		}
		requests := 0
		for _, e := range rep.Coverage.Collectors {
			requests += e.Requests
		}
		if requests != rep.Coverage.Requests.Total {
			t.Errorf("stop after %d: the coverage entries claim %d requests, %d were sent", stopAfter, requests, rep.Coverage.Requests.Total)
		}
		for _, ns := range rep.Namespaces {
			if !ns.NotReached {
				for _, c := range namespaceCollectors {
					if coverageOf(rep, c, displayNS(ns.Path), "") == nil {
						t.Errorf("stop after %d: namespace %s has no entry for %s", stopAfter, displayNS(ns.Path), c)
					}
				}
				continue
			}
			// A namespace that was not reached has exactly one coverage
			// entry, and the findings treat each of its collectors as not
			// collected.
			entries := 0
			for _, e := range rep.Coverage.Collectors {
				if e.Namespace == displayNS(ns.Path) && e.Collector != "namespaces" && !strings.HasPrefix(e.Collector, "cluster.") {
					entries++
				}
			}
			if e := coverageOf(rep, "namespace", displayNS(ns.Path), ""); e == nil || e.Status != StatusNotCollected || e.Requests != 0 || entries != 1 {
				t.Errorf("stop after %d: unreached namespace %q needs one NOT COLLECTED entry without requests, got %d entries: %+v", stopAfter, ns.Path, entries, e)
			}
			for _, c := range namespaceCollectors {
				if st := rep.index().collector(ns, c); st != StatusNotCollected {
					t.Errorf("stop after %d: %s of unreached namespace %q counts as %q", stopAfter, c, ns.Path, st)
				}
			}
		}
		// The collector that was running when the run stopped, and every
		// later one, must not be OK. The last collectors of the last
		// namespace are certainly among them.
		last := rep.Namespaces[len(rep.Namespaces)-1]
		if st := rep.index().collector(last, "leases"); st == StatusOK && stopAfter < total/2+1 {
			t.Errorf("stop after %d: leases of the last namespace are OK", stopAfter)
		}
		if rep.Summary.InventoryStatus["leases_counted"] == StatusOK && stopAfter <= total/2 {
			t.Errorf("stop after %d: the lease count is presented as complete", stopAfter)
		}
	}
}

// TestLeaseWalkIsDepthFirst covers a wide level in the lease tree: with a
// breadth-first walk the budget below would be used up listing user folders
// and not one lease would be counted.
func TestLeaseWalkIsDepthFirst(t *testing.T) {
	routes := baseRoutes()
	var users []string
	for i := 0; i < 40; i++ {
		user := fmt.Sprintf("user%02d/", i)
		users = append(users, `"`+user+`"`)
		routes["|LIST sys/leases/lookup/auth/userpass/login/"+user] = `{"data":{"keys":["h1","h2"]}}`
	}
	routes["|LIST sys/leases/lookup/"] = `{"data":{"keys":["auth/"]}}`
	routes["|LIST sys/leases/lookup/auth/userpass/login/"] = `{"data":{"keys":[` + strings.Join(users, ",") + `]}}`

	opts := defaultOptions()
	opts.MaxLeaseRequests = 10
	rep, _ := runFake(t, routes, opts)
	l := rep.Namespaces[0].Leases
	if !l.Truncated || l.Requests != 10 || l.Total != 12 {
		t.Errorf("want 6 user folders counted (12 leases) within 10 requests, got %+v", l)
	}
	if e := coverageOf(rep, "leases", "root", ""); e.Status != StatusPartial || len(e.Limits) == 0 || !strings.Contains(e.Limits[0], "-max-lease-requests") {
		t.Errorf("a truncated lease walk must be PARTIAL with the limit named: %+v", e)
	}
	dyn := findFinding(rep, "DYN-001")
	if dyn == nil || !strings.HasPrefix(dyn.Title, "At least 12 active leases") {
		t.Errorf("DYN-001 must state a lower bound: %s", findingText(dyn))
	}
	if rep.Summary.InventoryStatus["leases_counted"] != StatusPartial {
		t.Errorf("leases_counted must be PARTIAL, got %q", rep.Summary.InventoryStatus["leases_counted"])
	}

	// A walk that is cut short before it reached a single lease still
	// raises the finding and is still PARTIAL.
	opts.MaxLeaseRequests = 2
	rep, _ = runFake(t, routes, opts)
	if l := rep.Namespaces[0].Leases; l.Total != 0 || !l.Truncated {
		t.Fatalf("unexpected walk: %+v", l)
	}
	if e := coverageOf(rep, "leases", "root", ""); e.Status != StatusPartial {
		t.Errorf("a truncated walk with a count of 0 must be PARTIAL, got %s", e.Status)
	}
	if dyn := findFinding(rep, "DYN-001"); dyn == nil || !strings.HasPrefix(dyn.Title, "The lease count is unknown (walk stopped after 2 requests)") || strings.Contains(dyn.Title, "At least 0") {
		t.Errorf("DYN-001 must be raised for a truncated walk that counted nothing: %s", findingText(dyn))
	}
}

// TestCapsAreNeverSilent covers -max-list and -max-detail-reads: every list
// that is cut short marks its collector PARTIAL and names the limit.
func TestCapsAreNeverSilent(t *testing.T) {
	routes := baseRoutes()
	routes["|LIST sys/quotas/rate-limit"] = `{"data":{"keys":["q1","q2","q3"]}}`
	for _, q := range []string{"q1", "q2", "q3"} {
		routes["|GET sys/quotas/rate-limit/"+q] = `{"data":{"name":"` + q + `","rate":5,"interval":1,"path":""}}`
	}
	opts := defaultOptions()
	opts.MaxDetailReads = 2
	rep, _ := runFake(t, routes, opts)
	c := rep.Cluster
	if c.RateLimitQuotaCount != 3 || len(c.RateLimitQuotas) != 2 {
		t.Errorf("quotas beyond -max-detail-reads must be counted: count=%d read=%d", c.RateLimitQuotaCount, len(c.RateLimitQuotas))
	}
	if e := coverageOf(rep, "cluster.rate_limit_quotas", "root", ""); e.Status != StatusPartial || !strings.Contains(strings.Join(e.Limits, " "), "-max-detail-reads") {
		t.Errorf("quota collector must be PARTIAL with the limit named: %+v", e)
	}
	if g := findFinding(rep, "GOV-002"); g == nil || !strings.HasPrefix(g.Title, "3 rate-limit quotas") {
		// -max-detail-reads leaves the count exact: all quotas were listed.
		t.Errorf("GOV-002: %s", findingText(g))
	}
	if e := coverageOf(rep, "policies.acl", "root", ""); e.Status != StatusPartial || len(e.Limits) == 0 {
		t.Errorf("3 policies with -max-detail-reads 2 must make policies.acl PARTIAL: %+v", e)
	}
	if p := findFinding(rep, "POL-001"); p == nil || !strings.HasPrefix(p.Title, "At least ") {
		t.Errorf("POL-001 must state a lower bound: %s", findingText(p))
	}

	// -max-list: the list itself is cut short.
	opts = defaultOptions()
	opts.MaxList = 2
	rep, _ = runFake(t, baseRoutes(), opts)
	e := coverageOf(rep, "policies.acl", "root", "")
	if e.Status != StatusPartial || !strings.Contains(strings.Join(e.Limits, " "), "-max-list (2)") {
		t.Errorf("a truncated policy list must make policies.acl PARTIAL: %+v", e)
	}
	if rep.Summary.InventoryStatus["acl_policies"] != StatusPartial {
		t.Errorf("acl_policies must be PARTIAL, got %q", rep.Summary.InventoryStatus["acl_policies"])
	}
	truncatedLists := 0
	for _, entry := range rep.Coverage.Collectors {
		if len(entry.Limits) > 0 {
			truncatedLists++
			if entry.Status == StatusOK {
				t.Errorf("%s has a limit but status OK", entry.Collector)
			}
		}
	}
	if truncatedLists < 2 {
		t.Errorf("expected several collectors with limits at -max-list 2, got %d", truncatedLists)
	}
}

// TestNamespaceCapIsDeterministic covers the cap on visited namespaces: the
// keys are sorted before the cap applies, and the cap is reported.
func TestNamespaceCapIsDeterministic(t *testing.T) {
	for _, order := range []string{`"zeta/","alpha/","mid/"`, `"mid/","zeta/","alpha/"`} {
		routes := baseRoutes()
		routes["|LIST sys/namespaces"] = `{"data":{"keys":[` + order + `]}}`
		opts := defaultOptions()
		opts.MaxList = 3
		rep, _ := runFake(t, routes, opts)
		var visited []string
		for _, ns := range rep.Namespaces {
			visited = append(visited, displayNS(ns.Path))
		}
		if strings.Join(visited, ",") != "root,alpha,mid" {
			t.Errorf("server order %s: visited %v, want root, alpha, mid", order, visited)
		}
		e := coverageOf(rep, "namespaces", "root", "")
		if e.Status != StatusPartial || !strings.Contains(strings.Join(e.Limits, " "), "more namespaces exist than -max-list") {
			t.Errorf("the namespace cap must be reported: %+v", e)
		}
		if ns := findFinding(rep, "NS-001"); ns == nil || !strings.HasPrefix(ns.Title, "At least 2 namespaces") {
			t.Errorf("NS-001 must state a lower bound: %s", findingText(ns))
		}
	}
}

func TestKVDeletionTimeInTheFutureIsNotDeleted(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	meta := func(versions string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(`{"current_version":3,"versions":`+versions+`}`), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	st := &KVStats{TopLevel: map[string]int{}}
	// delete_version_after: every live version has a future deletion time.
	st.addMetadata(meta(`{"1":{"deletion_time":"2026-06-02T12:00:00Z","destroyed":false},
		"2":{"deletion_time":"2026-06-02T12:00:00.123456789Z","destroyed":false},
		"3":{"deletion_time":"2026-07-01T00:00:00Z","destroyed":false}}`), now)
	if st.DeletedVersions != 0 || st.SecretsCurrentlyDeleted != 0 || st.ScheduledDeletionVersions != 3 {
		t.Errorf("future deletion times were counted as deleted: %+v", st)
	}
	// A real soft delete, a destroyed version, an expired one, and garbage.
	st = &KVStats{TopLevel: map[string]int{}}
	st.addMetadata(meta(`{"1":{"deletion_time":"2026-05-01T00:00:00Z","destroyed":false},
		"2":{"deletion_time":"","destroyed":true},
		"3":{"deletion_time":"2026-06-01T11:59:59Z","destroyed":false},
		"4":{"deletion_time":"not a time","destroyed":false},
		"5":{"deletion_time":"","destroyed":false}}`), now)
	if st.DeletedVersions != 2 || st.DestroyedVersions != 1 || st.ScheduledDeletionVersions != 0 || st.UnparsedDeletionTimes != 1 || st.SecretsCurrentlyDeleted != 1 {
		t.Errorf("unexpected counts: %+v", st)
	}
}

func TestTransitVersionCount(t *testing.T) {
	cases := []struct {
		raw  string
		want any
	}{
		{`{"keys":{"1":{},"2":{},"3":{}},"latest_version":3}`, 3},
		{`{"latest_version":4,"min_available_version":0}`, 4}, // HMAC key: no "keys" field
		{`{"latest_version":5,"min_available_version":3}`, 3}, // trimmed
		{`{"keys":{},"latest_version":2}`, 2},
		// min_decryption_version raised to 2: "keys" hides version 1, which
		// the key still holds (observed on OpenBao 2.7.3).
		{`{"keys":{"2":{},"3":{},"4":{}},"latest_version":4,"min_available_version":0,"min_decryption_version":2}`, 4},
		{`{"keys":{"1":{},"2":{}}}`, 2}, // no latest_version: fall back to the map
		{`{"type":"hmac"}`, "unknown"},
		{`{"latest_version":1,"min_available_version":7}`, "unknown"}, // inconsistent
	}
	for _, c := range cases {
		var raw map[string]any
		if err := json.Unmarshal([]byte(c.raw), &raw); err != nil {
			t.Fatal(err)
		}
		if got := transitVersionCount(raw); got != c.want {
			t.Errorf("transitVersionCount(%s) = %v, want %v", c.raw, got, c.want)
		}
	}
}

// TestPolicyAndMountCountsAgree covers the inconsistent counts: built-in
// policies and the token's own policies are not "to recreate", and internal
// mounts are left out everywhere.
func TestPolicyAndMountCountsAgree(t *testing.T) {
	rep := &Report{
		Options: Options{},
		Target:  Target{Token: TokenInfo{Policies: []string{"bao-discovery"}}},
		Namespaces: []*Namespace{
			{Path: "", Policies: []Policy{{Name: "default"}, {Name: "root"}, {Name: "bao-discovery"}, {Name: "app"}, {Name: "ops"}},
				SecretMounts: []*Mount{{Path: "sys", Type: "system"}, {Path: "identity", Type: "identity"}, {Path: "cubbyhole", Type: "cubbyhole"}, {Path: "kv", Type: "kv"}},
				AuthMounts:   []*Mount{{Path: "auth/token", Type: "token"}}},
			{Path: "team", Policies: []Policy{{Name: "default"}, {Name: "bao-discovery"}, {Name: "team-app"}},
				SecretMounts: []*Mount{{Path: "sys", Type: "ns_system"}, {Path: "identity", Type: "ns_identity"}, {Path: "cubbyhole", Type: "ns_cubbyhole"}, {Path: "a", Type: "kv"}, {Path: "b", Type: "transit"}},
				AuthMounts:   []*Mount{{Path: "auth/token", Type: "ns_token"}}},
		},
	}
	for _, ns := range rep.Namespaces {
		for i := range ns.Policies {
			ns.Policies[i].Analysis = &PolicyAnalysis{}
		}
	}
	rep.Findings = Analyze(rep)
	sum := Summarize(rep)
	// Root: app, ops. Team: team-app and the customer's own policy that
	// merely shares the name of the token's policy in another namespace.
	if sum.Inventory["acl_policies"] != 4 {
		t.Errorf("acl_policies = %d, want 4", sum.Inventory["acl_policies"])
	}
	pol := findFinding(rep, "POL-001")
	if pol == nil || !strings.HasPrefix(pol.Title, "4 ACL policies") {
		t.Fatalf("POL-001: %s", findingText(pol))
	}
	if !strings.Contains(findingText(pol), "3 built-in policies") || !strings.Contains(findingText(pol), "1 policy of the token used for this run (bao-discovery)") {
		t.Errorf("POL-001 must say what it left out: %s", findingText(pol))
	}
	ns := findFinding(rep, "NS-001")
	if ns == nil || !strings.Contains(findingText(ns), "team (secrets mounts: 2, auth mounts: 1, ACL policies: 2)") {
		t.Errorf("NS-001 must leave out internal mounts and built-in policies: %s", findingText(ns))
	}
	if sum.Inventory["secret_mounts"] != 3 {
		t.Errorf("secret_mounts = %d, want 3", sum.Inventory["secret_mounts"])
	}
}

func TestUnavailableNamespaceIsNotListedWithZeros(t *testing.T) {
	routes := baseRoutes()
	routes["|LIST sys/namespaces"] = `{"data":{"keys":["team-a/","frozen/"],"key_info":{"frozen/":{"locked":true}}}}`
	rep, _ := runFake(t, routes, defaultOptions())
	ns := findFinding(rep, "NS-001")
	if ns == nil || !strings.Contains(findingText(ns), "frozen (not collected)") || strings.Contains(findingText(ns), "frozen (0") {
		t.Errorf("a locked namespace must be listed as not collected: %s", findingText(ns))
	}
	// One coverage entry stands for the whole namespace, no request is
	// counted for it, and every collector of it counts as not collected.
	var entries []CoverageEntry
	for _, e := range rep.Coverage.Collectors {
		if e.Namespace == "frozen" {
			entries = append(entries, e)
		}
	}
	if len(entries) != 1 || entries[0].Collector != "namespace" || entries[0].Status != StatusNotCollected || entries[0].Requests != 0 || entries[0].Failed != 0 {
		t.Errorf("the locked namespace needs exactly one NOT COLLECTED entry without requests: %+v", entries)
	}
	if text := strings.Join(entries[0].Reasons, " "); strings.Contains(text, "none of its collectors") || !strings.Contains(text, "API-locked") {
		t.Errorf("the reason must be the plain cause: %q", text)
	}
	var frozen *Namespace
	for _, n := range rep.Namespaces {
		if n.Path == "frozen" {
			frozen = n
		}
	}
	for _, c := range namespaceCollectors {
		if st := rep.index().collector(frozen, c); st != StatusNotCollected {
			t.Errorf("%s of the locked namespace counts as %q", c, st)
		}
	}
	sum := 0
	for _, e := range rep.Coverage.Collectors {
		sum += e.Requests
	}
	if sum != rep.Coverage.Requests.Total {
		t.Errorf("the Requests column adds up to %d, but %d requests were sent", sum, rep.Coverage.Requests.Total)
	}
	cov := findFinding(rep, "COV-001")
	lines := 0
	for _, e := range cov.Evidence {
		if strings.Contains(e, "frozen") {
			lines++
		}
	}
	if lines != 1 {
		t.Errorf("COV-001 must have one line for the locked namespace, has %d: %s", lines, findingText(cov))
	}
	// A4: a missing namespace makes every total over namespaces a lower
	// bound, in the summary and in the titles alike.
	for _, key := range []string{"secret_mounts", "auth_mounts", "acl_policies", "kv_secrets", "entities", "leases_counted", "transit_keys"} {
		if st := rep.Summary.InventoryStatus[key]; st != StatusPartial {
			t.Errorf("inventory status of %s with a locked namespace = %q, want PARTIAL", key, st)
		}
	}
	for _, id := range []string{"KV-001", "POL-001", "ID-001", "TRANSIT-001", "AUTH-001", "AUTH-002", "TOTP-001"} {
		if fd := findFinding(rep, id); fd == nil || !strings.HasPrefix(fd.Title, "At least ") {
			t.Errorf("%s must state a lower bound when a namespace is missing: %s", id, findingText(fd))
		}
	}
	if st := rep.Summary.InventoryStatus["audit_devices"]; st != StatusOK {
		t.Errorf("cluster-wide items are not affected by a missing namespace: audit_devices = %q", st)
	}
	// Without the locked namespace neither the summary nor a title hedges.
	clean, _ := runFake(t, baseRoutes(), defaultOptions())
	for _, id := range []string{"AUTH-001", "AUTH-002", "TOTP-001", "TRANSIT-001"} {
		if fd := findFinding(clean, id); fd == nil || strings.HasPrefix(fd.Title, "At least ") {
			t.Errorf("%s hedges although everything was collected: %s", id, findingText(fd))
		}
	}
}

func TestRedactNamesHashesNamesInConfiguration(t *testing.T) {
	cfg := map[string]any{
		"default_role":             "payroll-app",
		"allowed_roles":            []any{"payroll-app", "*"},
		"default_directory_policy": "role:payroll-app",
		"scopes_supported":         []any{"openid", "payroll-scope"},
		"oidc_discovery_url":       "https://bao.example.com:8200/v1/identity/oidc/provider/payroll-provider",
		"eab_policy":               "not-required",
		"nested":                   map[string]any{"role": "payroll-app"},
	}
	hashConfigNames(cfg)
	out := fmt.Sprint(cfg)
	if strings.Contains(out, "payroll") {
		t.Errorf("names survived: %s", out)
	}
	want := HashName("payroll-app")
	if cfg["default_role"] != want || cfg["allowed_roles"].([]any)[0] != want || cfg["default_directory_policy"] != "role:"+want ||
		cfg["nested"].(map[string]any)["role"] != want {
		t.Errorf("a name must get the same hash wherever it appears: %s", out)
	}
	for _, kept := range []string{"*", "openid", "not-required", "https://bao.example.com:8200/v1/identity/oidc/provider/" + HashName("payroll-provider")} {
		if !strings.Contains(out, kept) {
			t.Errorf("%q must stay readable: %s", kept, out)
		}
	}

	r := &run{opts: Options{RedactNames: true}, rep: &Report{Namespaces: []*Namespace{
		{Path: "", SecretMounts: []*Mount{{Path: "kv"}}, AuthMounts: []*Mount{{Path: "auth/approle"}}},
		{Path: "team", SecretMounts: []*Mount{{Path: "apps/kv"}}},
	}}}
	cases := map[string]string{
		"kv/data/payroll/db":        "kv/" + HashPath("data/payroll/db"),
		"auth/approle/login":        "auth/approle/" + HashName("login"),
		"team/apps/kv/data/payroll": "team/apps/kv/" + HashPath("data/payroll"),
		"team/":                     "team/",
		"kv":                        "kv",
		"unknown/thing":             HashPath("unknown/thing"),
		"team/unknown":              "team/" + HashName("unknown"),
	}
	for in, want := range cases {
		if got := r.hashBelowMount(in); got != want {
			t.Errorf("hashBelowMount(%q) = %q, want %q", in, got, want)
		}
	}
	// End to end: quota role and path tail, and config references.
	routes := baseRoutes()
	routes["|GET sys/quotas/rate-limit/global"] = `{"data":{"name":"global","rate":100,"interval":1,"path":"secret/data/payroll","role":"payroll-app"}}`
	opts := defaultOptions()
	opts.RedactNames = true
	rep, _ := runFake(t, routes, opts)
	raw, _ := json.Marshal(rep.Cluster.RateLimitQuotas)
	if strings.Contains(string(raw), "payroll") {
		t.Errorf("quota names survived -redact-names: %s", raw)
	}
}

func TestOverRedactionOfPlanningData(t *testing.T) {
	headers := auditedHeaders(map[string]any{
		"x-lab-client-secret": map[string]any{"hmac": true},
		"x-request-id":        map[string]any{"hmac": false},
	})
	if fmt.Sprint(headers["x-lab-client-secret"]) != "map[hmac:true]" || fmt.Sprint(headers["x-request-id"]) != "map[hmac:false]" {
		t.Errorf("the hmac flag of audited headers must survive: %v", headers)
	}
	r := &run{}
	attrs := r.attributes(map[string]any{"key": "signing-key-1", "client_secret": "LEAK", "client_type": "confidential"}, itemSpec{
		derive: func(raw, a map[string]any) { a["key"] = r.name(str(raw, "key")) },
	})
	if attrs["key"] != "signing-key-1" || attrs["client_secret"] != Redacted {
		t.Errorf("the signing key name must survive and the client secret must not: %v", attrs)
	}
}

func TestScrubRemovesControlCharacters(t *testing.T) {
	rep := &Report{
		Namespaces: []*Namespace{{Path: "", SecretMounts: []*Mount{{
			Path: "kv", Description: "evil \x1b[2J\x1b[31mdescription\x07",
			Options: map[string]any{"opt\x1b[0m": "value\x1b]0;title\x07"},
		}}}},
		Coverage: Coverage{NotCollected: []string{"gap \x1b[5m"}},
	}
	ScrubReport(rep)
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), `\u001b`) || strings.Contains(string(raw), `\u0007`) {
		t.Errorf("control characters survived the scrub: %s", raw)
	}
	if !strings.Contains(string(raw), "description") || !strings.Contains(string(raw), `"opt[0m"`) {
		t.Errorf("the visible text must survive: %s", raw)
	}
}
