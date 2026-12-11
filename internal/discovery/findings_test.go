package discovery

import (
	"context"
	"errors"
	"strings"
	"testing"

	"openbao-discovery/internal/bao"
)

// TestFindingsFromFakeCluster checks that the rules fire with the expected
// ID and severity for the fake cluster described in baseRoutes.
func TestFindingsFromFakeCluster(t *testing.T) {
	rep, _ := runFake(t, baseRoutes(), defaultOptions())
	want := map[string]string{
		"PLAT-001":    SeverityInfo,
		"PLAT-002":    SeverityWarn, // postgresql storage
		"PLAT-003":    SeverityWarn, // static seal
		"NS-001":      SeverityInfo, // one child namespace
		"PLUG-001":    SeverityWarn, // external plugin in catalogue and mounted
		"PLUG-002":    SeverityWarn, // mount type unknown to the Vault list
		"PLUG-003":    SeverityWarn, // valkey database plugin
		"KV-001":      SeverityInfo,
		"KV-002":      SeverityWarn,    // version history, deleted and destroyed versions
		"KV-003":      SeverityInfo,    // cas_required, custom metadata
		"KV-004":      SeverityInfo,    // KV v1 mount
		"KV-005":      SeverityWarn,    // one folder could not be listed
		"TRANSIT-001": SeverityBlocker, // non-exportable key
		"TRANSIT-002": SeverityWarn,    // exportable key
		"TRANSIT-003": SeverityWarn,    // derived and convergent key
		"TRANSIT-004": SeverityWarn,    // key type that Vault may not have
		"PKI-003":     SeverityWarn,    // stored certificates and CRL URLs
		"PKI-004":     SeverityWarn,    // ACME enabled
		"PKI-005":     SeverityWarn,    // CEL roles
		"DYN-001":     SeverityWarn,    // leases
		"DYN-002":     SeverityWarn,    // database connections
		"DYN-003":     SeverityWarn,    // static roles
		"DYN-004":     SeverityWarn,    // inline credentials in a connection URL
		"SSH-001":     SeverityWarn,    // SSH CA
		"SSH-002":     SeverityWarn,    // two SSH issuers
		"TOTP-001":    SeverityWarn,    // TOTP keys (seed may exist outside OpenBao)
		"AUTH-001":    SeverityWarn,    // AppRole
		"AUTH-002":    SeverityWarn,    // userpass
		"AUTH-003":    SeverityWarn,    // OIDC with client secret
		"AUTH-004":    SeverityWarn,    // CEL roles on the OIDC mount
		"AUTH-005":    SeverityInfo,
		"ID-001":      SeverityWarn,
		"ID-002":      SeverityWarn, // OIDC provider clients
		"ID-003":      SeverityWarn, // MFA
		"POL-001":     SeverityInfo,
		"POL-002":     SeverityWarn, // scan capability and pagination_limit
		"POL-003":     SeverityWarn, // accessor in a policy template
		"POL-004":     SeverityWarn, // entity ID in a policy template
		"GOV-001":     SeverityInfo, // one audit device
		"GOV-002":     SeverityInfo, // one quota
		"CLIENT-001":  SeverityInfo,
		"COV-001":     SeverityWarn,
	}
	for id, sev := range want {
		f := findFinding(rep, id)
		if f == nil {
			t.Errorf("finding %s missing", id)
			continue
		}
		if f.Severity != sev {
			t.Errorf("finding %s has severity %s, want %s", id, f.Severity, sev)
		}
		if f.Title == "" || f.Detail == "" || f.Recommendation == "" || f.Category == "" || f.Evidence == nil {
			t.Errorf("finding %s is incomplete: %+v", id, f)
		}
	}
	// Findings are sorted: all blockers first, then warnings, then info.
	rank := map[string]int{SeverityBlocker: 0, SeverityWarn: 1, SeverityInfo: 2}
	for i := 1; i < len(rep.Findings); i++ {
		if rank[rep.Findings[i-1].Severity] > rank[rep.Findings[i].Severity] {
			t.Errorf("findings not sorted by severity at index %d", i)
		}
	}
	// The summary counts findings; it must agree with the list and must not
	// contain anything resembling a score.
	total := 0
	for _, n := range rep.Summary.FindingsBySeverity {
		total += n
	}
	if total != len(rep.Findings) {
		t.Errorf("summary counts %d findings, list has %d", total, len(rep.Findings))
	}
	if ev := strings.Join(findFinding(rep, "TRANSIT-001").Evidence, "\n"); !strings.Contains(ev, `key "lockedkey"`) || strings.Contains(ev, `key "open"`) {
		t.Errorf("TRANSIT-001 evidence wrong: %s", ev)
	}
}

// TestFindingsOnMinimalCluster makes sure rules stay quiet when there is
// nothing to report, so that a small cluster does not produce noise.
func TestFindingsOnMinimalCluster(t *testing.T) {
	rep := &Report{
		Cluster:    Cluster{Version: "2.3.1", StorageType: "raft", SealType: "awskms", RaftPeers: 3, ServiceTokenCount: -1},
		Namespaces: []*Namespace{{Path: "", Leases: Leases{ByPrefix: map[string]int{}}}},
		Coverage:   Coverage{Collectors: []CoverageEntry{{Collector: "cluster.audit_devices", Namespace: "root", Status: StatusOK}}},
	}
	rep.Findings = Analyze(rep)
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.ID] = f.Severity
	}
	want := map[string]string{
		"PLAT-001": SeverityInfo, "PLAT-002": SeverityInfo, "PLAT-003": SeverityInfo, "PLAT-004": SeverityInfo,
		"AUTH-005": SeverityInfo, "CLIENT-001": SeverityInfo,
		"GOV-001": SeverityWarn, // no audit device although the audit list was readable
	}
	if len(got) != len(want) {
		t.Errorf("unexpected findings on a minimal cluster: %v", got)
	}
	for id, sev := range want {
		if got[id] != sev {
			t.Errorf("finding %s = %q, want %q", id, got[id], sev)
		}
	}
}

func TestPKIIssuerSeverity(t *testing.T) {
	issuer := func(root, hasKey bool) Item {
		return Item{Name: "i", Attributes: map[string]any{"is_root": root, "has_key_in_mount": hasKey, "subject": "CN=x"}}
	}
	rep := &Report{Namespaces: []*Namespace{{SecretMounts: []*Mount{{Path: "pki", Type: "pki", Detail: &Detail{Collections: map[string]*Collection{
		"issuers": {Count: 3, Items: []Item{issuer(true, true), issuer(false, true), issuer(true, false)}},
	}}}}}}}
	f := &findings{}
	rulesPKI(rep, f)
	got := map[string]string{}
	for _, x := range f.list {
		got[x.ID] = x.Severity + ":" + x.Title
	}
	if !strings.HasPrefix(got["PKI-001"], SeverityBlocker+":1 root") {
		t.Errorf("PKI-001 = %q", got["PKI-001"])
	}
	if !strings.HasPrefix(got["PKI-002"], SeverityWarn+":1 intermediate") {
		t.Errorf("PKI-002 = %q", got["PKI-002"])
	}
}

func TestAnalyzePolicy(t *testing.T) {
	body := `
# path "commented/out" { capabilities = ["sudo"] }
path "secret/data/{{identity.entity.id}}/*" {
  capabilities = ["create", "read", "update"]
  allowed_parameters = { "*" = [] }
}
path "secret/+/config" { capabilities = ["deny"] }
path "team-a/sys/mounts" { capabilities = ["read"] }
path "sys/namespaces/*" {
  capabilities = ["list", "scan"]
  pagination_limit = 10
  expiration = "2030-01-01T00:00:00Z"
}`
	a := AnalyzePolicy(body, []string{"team-a"})
	if a.PathCount != 4 || a.GrantsSudo || !a.UsesDeny || !a.UsesTemplating || !a.ReferencesEntityID ||
		!a.UsesWildcardSegments || !a.UsesParameterRules || a.NamespacePathRefs != 2 || a.ReferencesAccessors {
		t.Errorf("analysis wrong: %+v", a)
	}
	if strings.Join(a.OpenBaoOnlySyntax, "|") != `"scan" capability|pagination_limit|path-level expiration` {
		t.Errorf("OpenBao-only syntax = %v", a.OpenBaoOnlySyntax)
	}

	j := AnalyzePolicy(`{"path": {"sys/*": {"capabilities": ["sudo", "read"]}, "kv/*": {"capabilities": ["read"]}}}`, nil)
	if j.PathCount != 2 || !j.GrantsSudo || len(j.OpenBaoOnlySyntax) != 0 {
		t.Errorf("JSON policy analysis wrong: %+v", j)
	}
}

// TestFindingsWording guards the conservative wording the review asked for.
func TestFindingsWording(t *testing.T) {
	rep, _ := runFake(t, baseRoutes(), defaultOptions())
	text := func(id string) string {
		f := findFinding(rep, id)
		if f == nil {
			t.Fatalf("finding %s missing", id)
		}
		return f.Title + " " + f.Detail + " " + f.Recommendation + " " + strings.Join(f.Evidence, " ")
	}
	for id, wants := range map[string][]string{
		"TRANSIT-001": {"backup and restore", "allow_plaintext_backup", "neither setting can be turned off again", "verify OpenBao-to-Vault backup compatibility"},
		"TRANSIT-002": {"backup and restore", "allow_plaintext_backup", "verify OpenBao-to-Vault backup compatibility"},
		"TOTP-001":    {"only if the seed is held outside OpenBao"},
		"DYN-003":     {"by default sets a new password"},
		"DYN-004":     {"value withheld", "supplied again"},
	} {
		for _, want := range wants {
			if !strings.Contains(text(id), want) {
				t.Errorf("%s should mention %q: %s", id, want, text(id))
			}
		}
	}
	if strings.Contains(text("DYN-004"), "LEAK") {
		t.Errorf("DYN-004 leaks the withheld value")
	}
}

func TestCountTitleAndTriState(t *testing.T) {
	if got := countTitle(3, 5, 5, false, "transit keys are not exportable", "transit keys", "are not exportable"); got != "3 transit keys are not exportable" {
		t.Errorf("full inspection: %q", got)
	}
	if got := countTitle(3, 5, 7, false, "transit keys are not exportable", "transit keys", "are not exportable"); got != "3 of 5 inspected transit keys are not exportable (2 more could not be inspected)" {
		t.Errorf("partial inspection: %q", got)
	}
	if triState(nil, "x") != "unknown" || triState(map[string]any{"x": false}, "x") != "false" || triState(map[string]any{"x": true}, "x") != "true" ||
		triState(map[string]any{}, "x") != "unknown" {
		t.Errorf("triState must distinguish false from unknown")
	}
}

// TestFindingsSayUnknownWhenDetailIsMissing runs with auth configuration and
// transit key reads denied: AUTH-003 must say "unknown", never "false", and
// the transit title must say how many keys were inspected.
func TestFindingsSayUnknownWhenDetailIsMissing(t *testing.T) {
	routes := baseRoutes()
	for key := range routes {
		if strings.HasPrefix(key, "|GET auth/") && strings.HasSuffix(key, "/config") {
			routes[key] = "403"
		}
	}
	denied := 0
	for key := range routes {
		if strings.HasPrefix(key, "|GET transit/keys/") && denied == 0 {
			routes[key] = "403"
			denied++
		}
	}
	if denied != 1 {
		t.Fatal("test setup: no transit key route found")
	}
	rep, _ := runFake(t, routes, defaultOptions())
	if f := findFinding(rep, "AUTH-003"); f != nil {
		all := strings.Join(f.Evidence, " ")
		if strings.Contains(all, "set=false") || strings.Contains(all, "configured=false") {
			t.Errorf("AUTH-003 reports false for settings that could not be read: %s", all)
		}
		if !strings.Contains(all, "unknown") {
			t.Errorf("AUTH-003 should say unknown: %s", all)
		}
	} else {
		t.Errorf("AUTH-003 missing")
	}
	titles := ""
	for _, id := range []string{"TRANSIT-001", "TRANSIT-002"} {
		if f := findFinding(rep, id); f != nil {
			titles += f.Title + "\n"
		}
	}
	if !strings.Contains(titles, "inspected transit keys") || !strings.Contains(titles, "1 more could not be inspected") {
		t.Errorf("transit titles must say how many keys were inspected: %s", titles)
	}
}

// TestUnavailableNamespaceIsNotProbed is the regression test for the slow
// run against a locked namespace: a locked or tainted namespace receives no
// request at all, and a namespace that answers 503 is abandoned after two
// requests instead of being probed path by path.
func TestUnavailableNamespaceIsNotProbed(t *testing.T) {
	routes := baseRoutes()
	routes["|LIST sys/namespaces"] = `{"data":{"keys":["team-a/","frozen/","dying/","sealed/"],"key_info":{
		"team-a/":{"locked":false,"tainted":false},"frozen/":{"locked":true,"tainted":false,"custom_metadata":{"why":"LEAK-legal-hold"}},
		"dying/":{"locked":false,"tainted":true},"sealed/":{"locked":false,"tainted":false}}}}`
	fake := &fakeBao{t: t, routes: routes, unavailable: map[string]bool{"sealed": true}}
	rep := runFakeServer(t, fake, defaultOptions())

	perNamespace := map[string]int{}
	for _, req := range fake.namespaces {
		perNamespace[req]++
	}
	if perNamespace["frozen"] != 0 || perNamespace["dying"] != 0 {
		t.Errorf("locked and tainted namespaces must not receive requests: %v", perNamespace)
	}
	// One request, attempted three times by the client.
	if perNamespace["sealed"] == 0 || perNamespace["sealed"] > 3 {
		t.Errorf("an unavailable namespace must be abandoned after its first request, got %d HTTP requests", perNamespace["sealed"])
	}
	if perNamespace["team-a"] < 5 {
		t.Errorf("the healthy namespace must still be collected: %v", perNamespace)
	}
	found := map[string]string{}
	for _, e := range rep.Coverage.Collectors {
		if e.Collector == "namespace" {
			found[e.Namespace] = e.Status + ": " + strings.Join(e.Reasons, " ")
		}
	}
	for ns, want := range map[string]string{"frozen": "API-locked", "dying": "being deleted", "sealed": "first request to this namespace"} {
		if !strings.HasPrefix(found[ns], StatusNotCollected) || !strings.Contains(found[ns], want) {
			t.Errorf("namespace %s: want one NOT COLLECTED entry mentioning %q, got %q", ns, want, found[ns])
		}
	}
	for _, ns := range rep.Namespaces {
		if (ns.Path == "frozen" || ns.Path == "dying" || ns.Path == "sealed") && ns.Unavailable == "" {
			t.Errorf("namespace %s must be marked unavailable in the report", ns.Path)
		}
	}
	f := findFinding(rep, "NS-002")
	if f == nil || strings.Contains(f.Recommendation, "Unlock them") || !strings.Contains(f.Detail, "being deleted") {
		t.Errorf("NS-002 must not advise unlocking tainted namespaces: %+v", f)
	}
}

// TestCircuitBreakerStopsRequests checks the fallback for a namespace that
// turns out to be unavailable only while it is being collected: after two
// consecutive HTTP 503 answers no further request is sent. The run has no
// API client here, so any attempt to send a request would panic.
func TestCircuitBreakerStopsRequests(t *testing.T) {
	r := &run{breaker: true, unavailable: map[string]string{}, consecutive: map[string]int{}, coverage: map[string]*CoverageEntry{}}
	s := r.scope("policies.acl", "team-x", "")
	unavailable := &bao.APIError{Status: 503, Errors: []string{"Vault is sealed"}}
	s.observe(unavailable)
	s.observe(nil) // a success in between resets the count
	s.observe(unavailable)
	if s.blocked() {
		t.Fatal("two non-consecutive failures must not stop the namespace")
	}
	s.observe(unavailable)
	if !s.blocked() {
		t.Fatal("two consecutive HTTP 503 answers must mark the namespace as unavailable")
	}
	if _, err := s.tryGet(context.Background(), epMounts); !errors.Is(err, errNamespaceUnavailable) {
		t.Errorf("tryGet must not send a request to an unavailable namespace, got %v", err)
	}
	if lr := s.list(context.Background(), epPolicyList); lr != nil {
		t.Errorf("list must not send a request to an unavailable namespace")
	}
	if r.scope("x", "other", "").blocked() {
		t.Errorf("other namespaces must not be affected")
	}
	// Outside the per-namespace phase a 503 never trips the breaker.
	r2 := &run{unavailable: map[string]string{}, consecutive: map[string]int{}, coverage: map[string]*CoverageEntry{}}
	s2 := r2.scope("cluster", "", "")
	s2.observe(unavailable)
	s2.observe(unavailable)
	if s2.blocked() {
		t.Errorf("cluster-wide collectors must not be stopped by the breaker")
	}
}
