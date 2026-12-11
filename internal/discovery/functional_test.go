package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openbao-discovery/internal/bao"
	"openbao-discovery/policies"
)

// runFakeError runs a discovery that is expected to end with an error.
func runFakeError(t *testing.T, routes map[string]string, opts Options) (error, *fakeBao) {
	t.Helper()
	fake := &fakeBao{t: t, routes: routes}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	client, err := bao.New(bao.Config{Address: srv.URL, Token: "test-token", MaxList: opts.MaxList, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), client, opts, ToolInfo{Name: "test", Version: "0"}, srv.URL, nil)
	return err, fake
}

// TestPluralAgreement covers the one helper every count in a finding or in
// the report goes through, with the counts 0, 1 and 2.
func TestPluralAgreement(t *testing.T) {
	for n, want := range map[int]string{0: "0 policies", 1: "1 policy", 2: "2 policies"} {
		if got := Plural(n, "policy", "policies"); got != want {
			t.Errorf("Plural(%d) = %q, want %q", n, got, want)
		}
	}
	for n, want := range map[int]string{0: "grant", 1: "grants", 2: "grant"} {
		if got := Pick(n, "grants", "grant"); got != want {
			t.Errorf("Pick(%d) = %q, want %q", n, got, want)
		}
	}
}

// TestNamespaceFlagOnServerWithoutNamespaces: before OpenBao 2.3 the
// namespace header is ignored, so the run must stop instead of producing a
// report labelled with a namespace that does not exist.
func TestNamespaceFlagOnServerWithoutNamespaces(t *testing.T) {
	opts := defaultOptions()
	opts.StartNamespace = "team-a"
	err, fake := runFakeError(t, oldVersionRoutes("2.2.2"), opts)
	var fatal *FatalError
	if !errors.As(err, &fatal) || !strings.Contains(err.Error(), "has no namespaces") || !strings.Contains(err.Error(), "BAO_NAMESPACE") {
		t.Fatalf("want a fatal error that explains the missing namespace support, got %v", err)
	}
	for _, req := range fake.requests {
		if !strings.HasSuffix(req, "sys/health") {
			t.Errorf("no request may follow the health check: %s", req)
		}
	}
	// The same flag is accepted from 2.3 on.
	routes := baseRoutes()
	for key, body := range baseRoutes() {
		if rest, ok := strings.CutPrefix(key, "team-a|"); ok {
			routes["team-a|"+rest] = body
		}
	}
	routes["team-a|GET auth/token/lookup-self"] = routes["|GET auth/token/lookup-self"]
	if err, _ := runFakeError(t, routes, opts); err != nil {
		t.Errorf("-namespace on 2.7 must be accepted: %v", err)
	}
}

// TestVersionGateUsesTheOldestReportedVersion: during a rolling upgrade a
// new standby can answer the health check while an old node serves the
// requests. Version-dependent paths follow the oldest version reported by
// the health check, the seal status and every node of sys/ha-status, and an
// unreadable version anywhere selects the conservative behaviour.
func TestVersionGateUsesTheOldestReportedVersion(t *testing.T) {
	cases := map[string]func(map[string]string){
		"old node in ha-status": func(r map[string]string) {
			r["|GET sys/ha-status"] = `{"data":{"nodes":[{"hostname":"a","version":"2.7.3"},{"hostname":"b","version":"2.2.2"}]}}`
		},
		"old seal-status version": func(r map[string]string) {
			r["|GET sys/seal-status"] = `{"type":"static","sealed":false,"storage_type":"postgresql","version":"2.2.2"}`
		},
		"unreadable node version": func(r map[string]string) {
			r["|GET sys/ha-status"] = `{"data":{"nodes":[{"hostname":"a","version":"2.7.3"},{"hostname":"b","version":"2.7.3 (custom build)"}]}}`
		},
	}
	for name, mutate := range cases {
		routes := oldVersionRoutes("2.7.3")
		mutate(routes)
		rep, fake := runFake(t, routes, defaultOptions())
		for _, req := range fake.requests {
			if strings.Contains(req, "detailed-metadata") || strings.Contains(req, "external-keys") {
				t.Errorf("%s: a path of a newer version was requested: %s", name, req)
			}
		}
		if kv := findMount(t, rep.Namespaces[0].SecretMounts, "kv2").Detail.KV; kv.ListMode != "metadata" || kv.SecretCount != 3 {
			t.Errorf("%s: KV counts must come from the metadata listing: %+v", name, kv)
		}
		if len(rep.Cluster.VersionsReported) != 2 {
			t.Errorf("%s: versions_reported = %v", name, rep.Cluster.VersionsReported)
		}
		if e := coverageOf(rep, "cluster.ha_status", "root", ""); e == nil || !strings.Contains(strings.Join(e.Notes, " "), "more than one version") {
			t.Errorf("%s: the version disagreement is not noted: %+v", name, e)
		}
	}
	// A single agreed version leaves no note and uses the newer paths.
	rep, fake := runFake(t, baseRoutes(), defaultOptions())
	if len(rep.Cluster.VersionsReported) != 0 {
		t.Errorf("versions_reported must be absent when all sources agree: %v", rep.Cluster.VersionsReported)
	}
	asked := false
	for _, req := range fake.requests {
		asked = asked || strings.Contains(req, "sys/external-keys/configs")
	}
	if !asked {
		t.Errorf("external keys must be listed on 2.7")
	}
	// Before 2.7 the external-keys path is not probed and is no gap.
	rep, fake = runFake(t, oldVersionRoutes("2.6.6"), defaultOptions())
	for _, req := range fake.requests {
		if strings.Contains(req, "external-keys") {
			t.Errorf("external keys were probed on 2.6: %s", req)
		}
	}
	if e := coverageOf(rep, "external_keys", "root", ""); e == nil || e.Status != StatusOK || e.Requests != 0 || !strings.Contains(strings.Join(e.Notes, " "), "not applicable") {
		t.Errorf("external keys on 2.6: %+v", e)
	}
}

func TestVersionStringsWithOtherCharactersAreUnknown(t *testing.T) {
	for _, text := range []string{"2.7.3 (custom)", "2.7.3;x", "2.7.3\n2.0", "2.7/3", "2.7.3_1", "٢.٧.٣"} {
		if v := parseServerVersion(text); v.known {
			t.Errorf("parseServerVersion(%q) must be unknown, got %+v", text, v)
		}
	}
	for _, text := range []string{"2.7.3", "v2.7.3", "2.7.3-beta1", "2.7.3+ent", "2.10.0"} {
		if v := parseServerVersion(text); !v.known || v.major != 2 {
			t.Errorf("parseServerVersion(%q) must be known, got %+v", text, v)
		}
	}
}

// TestServerSuppliedNamesCannotLeaveTheCatalogue is the regression test for
// request paths built from names a LIST returned. A name with a "/" in a
// single-segment position, or a "." or ".." segment anywhere, would turn a
// catalogued read into a request for another path (for example a role
// "app1/secret-id"). Such a request is not sent and a note records it.
func TestServerSuppliedNamesCannotLeaveTheCatalogue(t *testing.T) {
	routes := baseRoutes()
	routes["|LIST auth/approle/role"] = `{"data":{"keys":["app1","app1/secret-id","../../../kv2/data/solo",".."]}}`
	routes["|LIST transit/keys"] = `{"data":{"keys":["open","export/encryption-key/open"]}}`
	routes["|LIST db/config"] = `{"data":{"keys":["pg","../creds/readonly"]}}`
	routes["|LIST kv1/"] = `{"data":{"keys":["a","../"]}}`
	rep, fake := runFake(t, routes, defaultOptions())
	for _, req := range fake.requests {
		for _, bad := range []string{"secret-id", "/data/", "/creds/", "/export/", "/../", "/./"} {
			if strings.Contains(req+"/", bad) && !strings.Contains(req, "sys/leases/lookup/") {
				t.Errorf("a request left the catalogue: %s", req)
			}
		}
	}
	for collector, mount := range map[string]string{"auth.approle": "auth/approle", "secrets.transit": "transit", "secrets.database": "db", "secrets.kv-v1": "kv1"} {
		e := coverageOf(rep, collector, "root", mount)
		if e == nil || !strings.Contains(strings.Join(e.Notes, " "), "cannot be used safely in a request path") {
			t.Errorf("%s: the refused name is not noted: %+v", collector, e)
		}
	}
	// The safe items next to the refused ones are still read.
	if m := findMount(t, rep.Namespaces[0].AuthMounts, "auth/approle"); m.Detail == nil || m.Detail.Collections["roles"].Count != 4 {
		t.Errorf("the role count must still be the listed count: %+v", m.Detail)
	}

	ep := &Endpoint{Op: bao.OpGet, Template: "{mount}/role/{name}"}
	for _, args := range [][]string{{"auth/approle", "a/b"}, {"auth/approle", ".."}, {"auth/approle", "."}, {"auth/approle", ""}, {"auth/../sys", "a"}} {
		if ep.Check(args...) == nil {
			t.Errorf("Check(%q) must fail", args)
		}
	}
	if err := ep.Check("auth/team/approle", "role.with.dots"); err != nil {
		t.Errorf("an ordinary name was refused: %v", err)
	}
	kv := &Endpoint{Op: bao.OpList, Template: "{mount}/metadata/{path}"}
	if kv.Check("kv2", "app/deep/") != nil || kv.Check("kv2", "app/../other") == nil {
		t.Errorf("KV paths may contain slashes but no .. segment")
	}
}

// failingWriter accepts a number of writes and then fails, like a disk that
// fills up.
type failingWriter struct{ left int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.left <= 0 {
		return 0, errors.New("no space left on device")
	}
	w.left--
	return len(p), nil
}

// TestRequestLogFailureStopsTheRun: every request must be logged, so the
// first failed write to the request log ends the run. No further request is
// sent and the error is fatal.
func TestRequestLogFailureStopsTheRun(t *testing.T) {
	fake := &fakeBao{t: t, routes: baseRoutes()}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	client, err := bao.New(bao.Config{Address: srv.URL, Token: "test-token", MaxList: 1000, Timeout: 5 * time.Second, RequestLog: &failingWriter{left: 10}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), client, defaultOptions(), ToolInfo{}, srv.URL, nil)
	var fatal *FatalError
	if !errors.As(err, &fatal) || !strings.Contains(err.Error(), "request log could not be written") || !strings.Contains(err.Error(), "no space left") {
		t.Fatalf("want a fatal error about the request log, got %v", err)
	}
	// Ten lines were written; the eleventh request was sent before its log
	// line failed, and nothing was sent after it.
	if n := len(fake.requests); n != 11 {
		t.Errorf("requests sent = %d, want 11 (none after the failed log write)", n)
	}
}

// TestStopReasonsArePlainWords: the report and the console say why a run
// stopped in the operator's terms, not with the Go error text.
func TestStopReasonsArePlainWords(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx  func() (context.Context, context.CancelFunc)
		opts func(*Options)
		want string
	}{
		"deadline": {func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}, func(o *Options) { o.MaxDuration = "2s" }, "-max-duration (2s) was reached"},
		"interrupt": {func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, func(*Options) {}, "interrupted by the user"},
	} {
		ctx, cancel := tc.ctx()
		opts := defaultOptions()
		tc.opts(&opts)
		r := &run{opts: opts, ctx: ctx}
		if got := r.stopReason(); got != tc.want {
			t.Errorf("%s: stopReason = %q, want %q", name, got, tc.want)
		}
		cancel()
	}
}

// TestPreflightMessagesArePlain covers the first authenticated request: a
// token that may not look itself up, and a start namespace that is locked.
func TestPreflightMessagesArePlain(t *testing.T) {
	routes := baseRoutes()
	routes["|GET auth/token/lookup-self"] = "403"
	err, _ := runFakeError(t, routes, defaultOptions())
	if err == nil || strings.Contains(err.Error(), "error occurred") || strings.Contains(err.Error(), "\n") ||
		!strings.Contains(err.Error(), "permission denied (HTTP 403)") || !strings.Contains(err.Error(), "auth/token/lookup-self") {
		t.Errorf("token without lookup-self: %v", err)
	}

	fake := &fakeBao{t: t, routes: baseRoutes(), unavailable: map[string]bool{"frozen": true}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	client, _ := bao.New(bao.Config{Address: srv.URL, Token: "test-token", Timeout: 5 * time.Second})
	opts := defaultOptions()
	opts.StartNamespace = "frozen"
	_, err = Run(context.Background(), client, opts, ToolInfo{}, srv.URL, nil)
	if err == nil || !strings.HasPrefix(err.Error(), `the start namespace "frozen" cannot be used: Vault is sealed (HTTP 503)`) || strings.Contains(err.Error(), "typing errors") {
		t.Errorf("unavailable start namespace must lead with the server's reason: %v", err)
	}
}

// inventoryStatus returns the status of one inventory item of the summary.
func inventoryStatus(rep *Report, key string) string { return rep.Summary.InventoryStatus[key] }

// TestSkippedOrForbiddenKVIsNotALowerBound covers -skip kv, -skip secrets
// and a token that may read the mount tables but nothing inside the mounts
// (the static policy alone).
func TestSkippedOrForbiddenKVIsNotALowerBound(t *testing.T) {
	check := func(name string, rep *Report, keys ...string) {
		t.Helper()
		for _, key := range keys {
			if rep.Summary.Inventory[key] != 0 || inventoryStatus(rep, key) != StatusNotCollected {
				t.Errorf("%s: %s = %d %q, want 0 with NOT COLLECTED", name, key, rep.Summary.Inventory[key], inventoryStatus(rep, key))
			}
		}
		if st := inventoryStatus(rep, "secret_mounts"); st != StatusOK && st != StatusPartial {
			t.Errorf("%s: the mount count was collected: %q", name, st)
		}
		for _, f := range rep.Findings {
			if strings.Contains(f.Title, "At least 0 ") || strings.Contains(strings.ToLower(findingText(&f)), "at least 0 ") {
				t.Errorf("%s: %s speaks of a lower bound of zero: %s", name, f.ID, findingText(&f))
			}
		}
	}
	opts := defaultOptions()
	opts.Skip = []string{"kv"}
	rep, _ := runFake(t, baseRoutes(), opts)
	check("-skip kv", rep, "kv_secrets", "kv_versions")
	if f := findFinding(rep, "KV-001"); f == nil || !strings.Contains(f.Title, "skipped with -skip kv") || strings.Contains(f.Title, "At least") {
		t.Errorf("-skip kv: KV-001 = %+v", f)
	}
	if f := findFinding(rep, "KV-005"); f != nil && (strings.Contains(findingText(f), "cut short") || strings.Contains(f.Recommendation, "-max-")) {
		t.Errorf("-skip kv: KV-005 must not speak of a walk that was cut short: %s / %s", findingText(f), f.Recommendation)
	}
	if n := inventoryStatus(rep, "transit_keys"); n != StatusOK {
		t.Errorf("-skip kv: transit keys were collected: %q", n)
	}

	opts.Skip = []string{"secrets"}
	rep, _ = runFake(t, baseRoutes(), opts)
	check("-skip secrets", rep, "kv_secrets", "kv_versions", "transit_keys", "pki_issuers", "database_connections")

	// A token with the static policy only: the tables are readable, the
	// contents of the mounts are not.
	rep, _ = runFakeWithPolicy(t, baseRoutes(), defaultOptions(), ParsePolicyRules(policies.Discovery))
	check("static policy only", rep, "kv_secrets", "kv_versions", "transit_keys", "pki_issuers", "database_connections")
}

// TestListCapMakesTitlesLowerBounds: with -max-list the tool sees only part
// of a list, so a title must not state the part as the total.
func TestListCapMakesTitlesLowerBounds(t *testing.T) {
	opts := defaultOptions()
	opts.MaxList = 1
	rep, _ := runFake(t, baseRoutes(), opts)
	for _, id := range []string{"TRANSIT-001", "TOTP-001", "AUTH-002"} {
		f := findFinding(rep, id)
		if f == nil {
			continue
		}
		if !strings.HasPrefix(f.Title, "At least ") {
			t.Errorf("%s: the title must be a lower bound with -max-list 1: %q", id, f.Title)
		}
	}
	if f := findFinding(rep, "TOTP-001"); f == nil || f.Title != "At least 1 TOTP key cannot be read back from OpenBao" {
		t.Errorf("TOTP-001 = %+v", f)
	}
	// Without a cap and without a gap the titles are exact.
	routes := baseRoutes()
	delete(routes, "|LIST sys/namespaces")
	routes["|LIST sys/namespaces"] = `{"data":{"keys":[]}}`
	rep, _ = runFake(t, routes, defaultOptions())
	if f := findFinding(rep, "TOTP-001"); f == nil || f.Title != "2 TOTP keys cannot be read back from OpenBao" {
		t.Errorf("TOTP-001 without a cap = %+v", f)
	}
}

// TestNamespaceCapMakesTotalsLowerBounds: namespaces beyond the cap get no
// coverage entries of their own, so the cap itself must turn the totals of
// the summary and of the titles into lower bounds.
func TestNamespaceCapMakesTotalsLowerBounds(t *testing.T) {
	routes := baseRoutes()
	routes["|LIST sys/namespaces"] = `{"data":{"keys":["team-a/","team-b/","team-c/"]}}`
	routes["|LIST totp/keys"] = `{"data":{"keys":["k1"]}}`
	opts := defaultOptions()
	opts.MaxList = 2
	rep, _ := runFake(t, routes, opts)
	if st := inventoryStatus(rep, "totp_keys"); st != StatusPartial {
		t.Errorf("totp_keys status with a namespace cap = %q, want PARTIAL", st)
	}
	if f := findFinding(rep, "TOTP-001"); f == nil || !strings.HasPrefix(f.Title, "At least 1 TOTP key ") {
		t.Errorf("TOTP-001 with a namespace cap = %+v", f)
	}
}

// TestNoLeaseFindingWhenNothingWasWalked: a lease walk that could not start
// says nothing about leases, so DYN-001 is not raised from it.
func TestNoLeaseFindingWhenNothingWasWalked(t *testing.T) {
	routes := baseRoutes()
	for key := range routes {
		if strings.Contains(key, "sys/leases/lookup/") {
			delete(routes, key)
		}
	}
	routes["|LIST sys/leases/lookup/"] = "403"
	routes["team-a|LIST sys/leases/lookup/"] = "403"
	rep, _ := runFake(t, routes, defaultOptions())
	if f := findFinding(rep, "DYN-001"); f != nil {
		t.Errorf("DYN-001 must not be raised when no lease was counted and the walk was refused: %s", findingText(f))
	}
	if st := inventoryStatus(rep, "leases_counted"); st != StatusNotCollected {
		t.Errorf("leases_counted status = %q", st)
	}
}

// TestPolicyFindingCountsOneSetOfPolicies: with -max-detail-reads 1 the
// headline and the evidence of POL-001 must speak about the same policies.
func TestPolicyFindingCountsOneSetOfPolicies(t *testing.T) {
	opts := defaultOptions()
	opts.MaxDetailReads = 1
	rep, _ := runFake(t, baseRoutes(), opts)
	f := findFinding(rep, "POL-001")
	if f == nil {
		t.Fatal("POL-001 missing")
	}
	text := findingText(f)
	if !strings.Contains(text, "not read") && !strings.Contains(text, "were read") {
		t.Errorf("POL-001 must say how many policies were not read: %s", text)
	}
	// The count of policies is exact although only one body was read.
	if strings.HasPrefix(f.Title, "At least") && inventoryStatus(rep, "acl_policies") == StatusOK {
		t.Errorf("POL-001 hedges a count that is exact: %s", f.Title)
	}
}

// TestUncollectedNamespaceHasNoZerosInJSON: report.json carries no figures
// for a namespace that was not read.
func TestUncollectedNamespaceHasNoZerosInJSON(t *testing.T) {
	fake := &fakeBao{t: t, routes: baseRoutes(), unavailable: map[string]bool{"team-a": true}}
	rep := runFakeServer(t, fake, defaultOptions())
	raw, err := json.Marshal(rep.Namespaces)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("namespaces = %d", len(list))
	}
	if _, ok := list[0]["identity"]; !ok {
		t.Errorf("a collected namespace keeps its fields: %v", list[0])
	}
	frozen := list[1]
	for _, key := range []string{"identity", "leases", "secret_mounts", "auth_mounts", "acl_policies", "password_policies", "external_key_config_count"} {
		if _, present := frozen[key]; present {
			t.Errorf("field %q must be absent for a namespace that was not collected", key)
		}
	}
	if frozen["not_collected"] != true || frozen["unavailable"] == "" || frozen["path"] != "team-a" {
		t.Errorf("uncollected namespace = %v", frozen)
	}
}
