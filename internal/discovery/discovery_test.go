package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"openbao-discovery/internal/bao"
)

// fakeBao is a minimal in-memory stand-in for an OpenBao server. Routes are
// keyed by "<namespace>|<OP> <path>" where OP is GET or LIST and the root
// namespace is the empty string. A value of "403" produces a permission
// error; a missing route produces the empty 404 OpenBao uses for "nothing
// here".
type fakeBao struct {
	t      *testing.T
	routes map[string]string

	// policy, when set, is enforced like an ACL policy written in the root
	// namespace: a request without a matching read or list rule gets 403.
	policy []PolicyRule

	// unavailable lists namespaces that answer every request with HTTP 503.
	unavailable map[string]bool

	mu         sync.Mutex
	requests   []string // "<METHOD> <OP> <path>"
	namespaces []string // the X-Vault-Namespace header of every request
}

// allowed evaluates the fake's policy for one request. It follows the
// behaviour observed on OpenBao 2.7.3: a LIST of "x" is evaluated as "x/",
// and a wildcard rule that matches "x/" (such as "x/+") takes precedence
// over the exact rule "x".
func (f *fakeBao) allowed(namespace, op, path string) bool {
	full := strings.Trim(namespace+"/"+path, "/")
	capability := "read"
	if op == "LIST" {
		capability = "list"
		full = strings.TrimSuffix(full, "/") + "/"
	}
	var best *PolicyRule
	for i := range f.policy {
		rule := &f.policy[i]
		if !strings.ContainsAny(rule.Path, "+*") {
			continue
		}
		if PolicyPathMatches(rule.Path, full) && (best == nil || moreSpecific(rule.Path, best.Path)) {
			best = rule
		}
	}
	for i := range f.policy {
		if rule := &f.policy[i]; rule.Path == full || (best == nil && rule.Path == strings.TrimSuffix(full, "/")) {
			best = rule
		}
	}
	if best == nil {
		return false
	}
	for _, c := range best.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

// moreSpecific orders two wildcard patterns the way the server does: a
// later first wildcard wins, then no trailing glob, then fewer "+"
// segments, then the longer pattern.
func moreSpecific(a, b string) bool {
	first := func(p string) int { return strings.IndexAny(p, "+*") }
	switch {
	case first(a) != first(b):
		return first(a) > first(b)
	case strings.HasSuffix(a, "*") != strings.HasSuffix(b, "*"):
		return !strings.HasSuffix(a, "*")
	case strings.Count(a, "+") != strings.Count(b, "+"):
		return strings.Count(a, "+") < strings.Count(b, "+")
	default:
		return len(a) > len(b)
	}
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op := "GET"
	if r.URL.Query().Get("list") == "true" {
		op = "LIST"
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+op+" "+path)
	f.namespaces = append(f.namespaces, r.Header.Get("X-Vault-Namespace"))
	f.mu.Unlock()
	if f.unavailable[r.Header.Get("X-Vault-Namespace")] {
		w.WriteHeader(503)
		fmt.Fprint(w, `{"errors":["Vault is sealed"]}`)
		return
	}
	if r.Header.Get("X-Vault-Token") != "test-token" {
		w.WriteHeader(403)
		fmt.Fprint(w, `{"errors":["permission denied"]}`)
		return
	}
	body, ok := f.routes[r.Header.Get("X-Vault-Namespace")+"|"+op+" "+path]
	if f.policy != nil && path != "sys/health" && path != "sys/seal-status" && path != "sys/leader" &&
		!f.allowed(r.Header.Get("X-Vault-Namespace"), op, path) {
		body, ok = "403", true
	}
	switch {
	case !ok:
		w.WriteHeader(404)
		fmt.Fprint(w, `{"errors":[]}`)
	case body == "403":
		w.WriteHeader(403)
		fmt.Fprint(w, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`)
	case body == "warn404":
		// OpenBao 2.0 and 2.1 answer a KV path they do not have like this.
		w.WriteHeader(404)
		fmt.Fprint(w, `{"data":null,"warnings":["Invalid path for a versioned K/V secrets engine. See the KV docs for the correct path."]}`)
	case body == "unsupported":
		w.WriteHeader(404)
		fmt.Fprint(w, `{"errors":["1 error occurred:\n\t* unsupported path\n\n"]}`)
	default:
		fmt.Fprint(w, body)
	}
}

// baseRoutes describes a small but varied cluster: two namespaces, KV v1 and
// v2, transit, PKI, database, SSH, TOTP, several auth methods, policies and
// identity. Values that must never reach the report contain "LEAK".
func baseRoutes() map[string]string {
	return map[string]string{
		"|GET sys/health":                       `{"initialized":true,"sealed":false,"version":"2.7.3","cluster_name":"c1","cluster_id":"id1"}`,
		"|GET auth/token/lookup-self":           `{"data":{"id":"LEAK-token-id","accessor":"LEAK-accessor","policies":["bao-discovery"],"ttl":3600,"type":"service"}}`,
		"|GET sys/seal-status":                  `{"type":"static","sealed":false,"storage_type":"postgresql","build_date":"2026-01-01T00:00:00Z"}`,
		"|GET sys/leader":                       `{"ha_enabled":true}`,
		"|GET sys/ha-status":                    `{"data":{"nodes":[{"hostname":"a"},{"hostname":"b"}]}}`,
		"|GET sys/storage/raft/configuration":   `unsupported`,
		"|GET sys/storage/raft/autopilot/state": `unsupported`,
		"|GET sys/config/state/sanitized":       `{"data":{"storage":{"type":"postgresql"},"seals":[{"type":"static"}],"telemetry":{"circonus_api_token":"LEAK-circonus"},"unsafe_allow_api_audit_creation":false}}`,
		"|GET sys/host-info":                    `403`,
		"|GET sys/audit":                        `{"data":{"file/":{"type":"file","options":{"file_path":"/var/log/audit.log","hmac_accessor":"true"}}}}`,
		"|GET sys/plugins/catalog":              `{"data":{"detailed":[{"name":"kv","type":"secret","builtin":true,"version":"v2.7.3+builtin.bao"},{"name":"custom-engine","type":"secret","builtin":false,"version":"v1.0.0"}]}}`,
		"|LIST sys/quotas/rate-limit":           `{"data":{"keys":["global"]}}`,
		"|GET sys/quotas/rate-limit/global":     `{"data":{"name":"global","rate":100,"interval":1,"path":""}}`,
		"|LIST sys/namespaces":                  `{"data":{"keys":["team-a/"],"key_info":{"team-a/":{"id":"abc","locked":false,"tainted":false}}}}`,

		"|GET sys/mounts": `{"data":{
			"sys/":{"type":"system","accessor":"system_1"},
			"kv1/":{"type":"kv","accessor":"kv_1","options":{"version":"1"},"running_plugin_version":"v2.7.3+builtin.bao"},
			"kv2/":{"type":"kv","accessor":"kv_2","options":{"version":"2"},"running_plugin_version":"v2.7.3+builtin.bao"},
			"transit/":{"type":"transit","accessor":"transit_1","running_plugin_version":"v2.7.3+builtin.bao"},
			"pki/":{"type":"pki","accessor":"pki_1","running_plugin_version":"v2.7.3+builtin.bao"},
			"db/":{"type":"database","accessor":"db_1","running_plugin_version":"v2.7.3+builtin.bao"},
			"ssh/":{"type":"ssh","accessor":"ssh_1","running_plugin_version":"v2.7.3+builtin.bao"},
			"totp/":{"type":"totp","accessor":"totp_1","running_plugin_version":"v2.7.3+builtin.bao"},
			"custom/":{"type":"custom-engine","accessor":"custom_1","running_plugin_version":"v1.0.0","running_sha256":"abcd"}}}`,
		"|GET sys/auth": `{"data":{
			"token/":{"type":"token","accessor":"auth_token_1"},
			"approle/":{"type":"approle","accessor":"auth_approle_1"},
			"userpass/":{"type":"userpass","accessor":"auth_userpass_1"},
			"oidc/":{"type":"oidc","accessor":"auth_oidc_1"}}}`,

		// KV version 1: list only.
		"|LIST kv1/":   `{"data":{"keys":["a","b/"]}}`,
		"|LIST kv1/b/": `{"data":{"keys":["c"]}}`,
		// KV version 2 through detailed-metadata.
		"|GET kv2/config": `{"data":{"max_versions":5,"cas_required":true,"delete_version_after":"0s"}}`,
		"|LIST kv2/detailed-metadata/": `{"data":{"keys":["app/","solo"],"key_info":{"app/":{},"solo":{
			"current_version":3,"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":{"owner":"LEAK-owner"},
			"versions":{"1":{"deletion_time":"","destroyed":true},"2":{"deletion_time":"2026-01-01T00:00:00Z","destroyed":false},"3":{"deletion_time":"","destroyed":false}}}}}}`,
		"|LIST kv2/detailed-metadata/app/":      `{"data":{"keys":["db","deep/"],"key_info":{"db":{"current_version":1,"versions":{"1":{"deletion_time":"2026-02-02T00:00:00Z","destroyed":false}}},"deep/":{}}}}`,
		"|LIST kv2/detailed-metadata/app/deep/": `403`,

		"|LIST transit/keys":          `{"data":{"keys":["lockedkey","open"]}}`,
		"|GET transit/keys/lockedkey": `{"data":{"type":"aes256-gcm96","exportable":false,"derived":true,"convergent_encryption":true,"keys":{"1":1,"2":2},"min_decryption_version":1}}`,
		"|GET transit/keys/open":      `{"data":{"type":"xchacha20-poly1305","exportable":true,"allow_plaintext_backup":true,"keys":{"1":{"public_key":"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"}}}}`,
		"|LIST pki/issuers":           `{"data":{"keys":["iss1"]}}`,
		"|GET pki/issuer/iss1":        `{"data":{"issuer_name":"root-2026","key_id":"key1","certificate":"-----BEGIN CERTIFICATE-----\nnot-a-real-cert\n-----END CERTIFICATE-----","usage":"issuing-certificates"}}`,
		"|GET pki/config/acme":        `{"data":{"enabled":true,"eab_policy":"not-required"}}`,
		"|GET pki/config/urls":        `{"data":{"crl_distribution_points":["http://bao.example.com/v1/pki/crl"]}}`,
		"|LIST pki/cel/roles":         `{"data":{"keys":["cel1"]}}`,
		"|LIST pki/certs":             `{"data":{"keys":["01","02","03"]}}`,
		"|LIST db/config":             `{"data":{"keys":["pg","vk"]}}`,
		"|GET db/config/pg":           `{"data":{"plugin_name":"postgresql-database-plugin","connection_details":{"connection_url":"postgresql://admin:LEAK-urlpass@db.example.com/app","password":"LEAK-dbpass","username":"admin"}}}`,
		"|GET db/config/vk":           `{"data":{"plugin_name":"valkey-database-plugin","connection_details":{"host":"valkey.example.com"}}}`,
		"|LIST db/static-roles":       `{"data":{"keys":["svc"]}}`,
		"|GET db/static-roles/svc":    `{"data":{"username":"svc","rotation_period":86400}}`,
		"|GET ssh/config/ca":          `{"data":{"public_key":"ssh-rsa AAAA"}}`,
		"|LIST ssh/issuers":           `{"data":{"keys":["i1","i2"]}}`,
		"|LIST totp/keys":             `{"data":{"keys":["k1","k2"]}}`,
		"|LIST auth/approle/role":     `{"data":{"keys":["app1"]}}`,
		"|GET auth/approle/role/app1": `{"data":{"bind_secret_id":true,"secret_id_ttl":3600,"token_policies":["p1"],"secret_id_bound_cidrs":null}}`,
		"|LIST auth/userpass/users":   `{"data":{"keys":["alice","bob","carol"]}}`,
		"|GET auth/oidc/config":       `{"data":{"oidc_client_id":"cid","oidc_client_secret":"LEAK-oidc-secret","oidc_discovery_url":"https://idp.example.com"}}`,
		"|LIST auth/oidc/cel/role":    `{"data":{"keys":["celrole"]}}`,
		"|LIST auth/token/roles":      `403`,

		"|LIST sys/policies/acl":        `{"data":{"keys":["default","baoish","root"]}}`,
		"|GET sys/policies/acl/default": `{"data":{"name":"default","policy":"path \"identity/entity/id/{{identity.entity.id}}\" { capabilities = [\"read\"] }"}}`,
		"|GET sys/policies/acl/baoish":  `{"data":{"name":"baoish","policy":"path \"kv2/metadata/*\" {\n  capabilities = [\"list\", \"scan\"]\n  pagination_limit = 50\n}\npath \"sys/*\" { capabilities = [\"sudo\", \"read\"] }\npath \"kv2/data/users/{{identity.entity.id}}/*\" { capabilities = [\"read\"] }\npath \"kv2/data/{{identity.entity.aliases.auth_userpass_1a2b3c4d.name}}/*\" { capabilities = [\"read\"] }"}}`,

		"|LIST identity/entity/id":       `{"data":{"keys":["e1","e2"],"key_info":{"e1":{"name":"LEAK-entity-name","aliases":[{"mount_accessor":"auth_userpass_1"}]},"e2":{"name":"n2"}}}}`,
		"|LIST identity/entity-alias/id": `{"data":{"keys":["a1"],"key_info":{"a1":{"mount_accessor":"auth_userpass_1","mount_path":"auth/userpass/","mount_type":"userpass","name":"LEAK-alias-name"}}}}`,
		"|LIST identity/group/id":        `{"data":{"keys":["g1"]}}`,
		"|GET identity/group/id/g1":      `{"data":{"name":"admins","type":"external","policies":["p1"],"alias":{"id":"x"}}}`,
		"|LIST identity/oidc/client":     `{"data":{"keys":["app"],"key_info":{"app":{"client_id":"cid","client_type":"confidential"}}}}`,
		"|LIST identity/mfa/method":      `{"data":{"keys":["m1","m2"],"key_info":{"m1":{"type":"totp","name":"mytotp","namespace_path":""},"m2":{"type":"duo","namespace_path":"other/"}}}}`,

		"|LIST sys/leases/lookup/":                           `{"data":{"keys":["db/","auth/"]}}`,
		"|LIST sys/leases/lookup/db/":                        `{"data":{"keys":["creds/"]}}`,
		"|LIST sys/leases/lookup/db/creds/":                  `{"data":{"keys":["ro/"]}}`,
		"|LIST sys/leases/lookup/db/creds/ro/":               `{"data":{"keys":["l1","l2","l3"]}}`,
		"|LIST sys/leases/lookup/auth/":                      `{"data":{"keys":["userpass/"]}}`,
		"|LIST sys/leases/lookup/auth/userpass/":             `{"data":{"keys":["login/"]}}`,
		"|LIST sys/leases/lookup/auth/userpass/login/":       `{"data":{"keys":["alice/"]}}`,
		"|LIST sys/leases/lookup/auth/userpass/login/alice/": `{"data":{"keys":["h1"]}}`,

		// The child namespace: its mount table is readable, its policies are not.
		"team-a|GET sys/mounts":        `{"data":{"nskv/":{"type":"kv","accessor":"kv_ns","options":{"version":"2"}}}}`,
		"team-a|GET sys/auth":          `{"data":{"token/":{"type":"ns_token","accessor":"auth_token_ns"}}}`,
		"team-a|LIST auth/token/roles": `{"data":{"keys":["nsrole"]}}`,
		"team-a|LIST sys/policies/acl": `403`,
		// The child mount does not allow detailed-metadata, forcing the fallback.
		"team-a|LIST nskv/detailed-metadata/": `403`,
		"team-a|LIST nskv/metadata/":          `{"data":{"keys":["x"]}}`,
		"team-a|GET nskv/metadata/x":          `{"data":{"current_version":1,"versions":{"1":{"deletion_time":"","destroyed":false}}}}`,
	}
}

func defaultOptions() Options {
	return Options{KVDetail: "summary", IncludePolicyBodies: true, MaxList: 1000, MaxDetailReads: 100, MaxKVSecrets: 1000, MaxLeaseRequests: 100}
}

// runFake runs a full discovery against a fake server.
func runFake(t *testing.T, routes map[string]string, opts Options) (*Report, *fakeBao) {
	t.Helper()
	return runFakeWithPolicy(t, routes, opts, nil)
}

// runFakeWithPolicy is runFake with an ACL policy enforced by the fake.
func runFakeWithPolicy(t *testing.T, routes map[string]string, opts Options, policy []PolicyRule) (*Report, *fakeBao) {
	t.Helper()
	fake := &fakeBao{t: t, routes: routes, policy: policy}
	return runFakeServer(t, fake, opts), fake
}

// runFakeServer runs a full discovery against a prepared fake.
func runFakeServer(t *testing.T, fake *fakeBao, opts Options) *Report {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	client, err := bao.New(bao.Config{Address: srv.URL, Token: "test-token", MaxList: opts.MaxList, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), client, opts, ToolInfo{Name: "test", Version: "0"}, srv.URL, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func findMount(t *testing.T, mounts []*Mount, path string) *Mount {
	t.Helper()
	for _, m := range mounts {
		if m.Path == path {
			return m
		}
	}
	t.Fatalf("mount %q not found", path)
	return nil
}

func findFinding(rep *Report, id string) *Finding {
	for i := range rep.Findings {
		if rep.Findings[i].ID == id {
			return &rep.Findings[i]
		}
	}
	return nil
}

// TestRunOnlySendsCataloguedGetRequests is the end-to-end guard for the two
// central promises: every request is an HTTP GET, and every requested path
// is declared in the endpoint catalogue (and therefore in the documentation).
func TestRunOnlySendsCataloguedGetRequests(t *testing.T) {
	_, fake := runFake(t, baseRoutes(), defaultOptions())

	var patterns []*regexp.Regexp
	placeholder := regexp.MustCompile(`\\\{([a-z]+)\\\}`)
	for _, e := range Catalog {
		// A placeholder that stands for one path segment must match one
		// segment only, so that a request with an extra segment (a role
		// name "app1/secret-id", for example) does not pass as catalogued.
		filled := placeholder.ReplaceAllStringFunc(regexp.QuoteMeta(e.Template), func(m string) string {
			if e.multiSegment(placeholder.FindStringSubmatch(m)[1]) {
				return ".*"
			}
			return "[^/]+"
		})
		patterns = append(patterns, regexp.MustCompile("^"+e.Op+" "+filled+"$"))
	}
	if len(fake.requests) < 80 {
		t.Fatalf("expected a substantial number of requests, got %d", len(fake.requests))
	}
	for _, req := range fake.requests {
		method, rest, _ := strings.Cut(req, " ")
		if method != http.MethodGet {
			t.Errorf("non-GET request sent: %s", req)
		}
		matched := false
		for _, p := range patterns {
			if p.MatchString(rest) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("request is not in the endpoint catalogue: %s", rest)
		}
		if strings.HasPrefix(rest, "LIST sys/leases/lookup/") {
			// Lease ID prefixes legitimately contain segments such as
			// "creds"; listing them returns lease IDs, not credentials.
			continue
		}
		for _, forbidden := range []string{"/data/", "/creds/", "/export/", "secret-id", "role-id", "/backup/", "sys/raw", "identity/oidc/client/"} {
			if strings.Contains(rest, forbidden) {
				t.Errorf("request touches a path class that must never be read (%s): %s", forbidden, rest)
			}
		}
	}
}

// TestReportContainsNoSensitiveValues checks the serialised report for the
// marker values planted in the fake server's responses.
func TestReportContainsNoSensitiveValues(t *testing.T) {
	for _, redactNames := range []bool{false, true} {
		opts := defaultOptions()
		opts.RedactNames = redactNames
		opts.KVDetail = "paths"
		rep, _ := runFake(t, baseRoutes(), opts)
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, marker := range []string{"LEAK", "test-token", "BEGIN CERTIFICATE", "BEGIN PUBLIC KEY", "ssh-rsa"} {
			if strings.Contains(text, marker) {
				i := strings.Index(text, marker)
				t.Errorf("redactNames=%t: report contains %q near: %s", redactNames, marker, text[max(0, i-80):min(len(text), i+80)])
			}
		}
		if redactNames {
			for _, name := range []string{`"app1"`, `"lockedkey"`, `"admins"`, `"solo"`, "app/db", `"svc"`} {
				if strings.Contains(text, name) {
					t.Errorf("-redact-names left the name %s in the report", name)
				}
			}
			if !strings.Contains(text, HashName("lockedkey")) {
				t.Errorf("hashed transit key name not found")
			}
		}
	}
}

func TestKVWalk(t *testing.T) {
	opts := defaultOptions()
	opts.KVDetail = "paths"
	rep, _ := runFake(t, baseRoutes(), opts)
	root := rep.Namespaces[0]

	v1 := findMount(t, root.SecretMounts, "kv1").Detail.KV
	if v1.Version != 1 || v1.SecretCount != 2 || v1.FolderCount != 1 || v1.MaxDepth != 2 {
		t.Errorf("kv1 stats wrong: %+v", v1)
	}
	if v1.TopLevel[rootPrefixLabel] != 1 || v1.TopLevel["b"] != 1 {
		t.Errorf("kv1 top-level counts wrong: %v", v1.TopLevel)
	}

	v2 := findMount(t, root.SecretMounts, "kv2").Detail.KV
	if v2.ListMode != "detailed-metadata" {
		t.Errorf("kv2 list mode = %q", v2.ListMode)
	}
	if v2.SecretCount != 2 || v2.TotalVersions != 4 || v2.MaxVersionsOnOneSecret != 3 || v2.HighestVersionNumber != 3 {
		t.Errorf("kv2 counts wrong: %+v", v2)
	}
	if v2.DestroyedVersions != 1 || v2.DeletedVersions != 2 || v2.SecretsCurrentlyDeleted != 1 || v2.SecretsWithHistory != 1 {
		t.Errorf("kv2 deletion stats wrong: %+v", v2)
	}
	if v2.SecretsWithCustomMetadata != 1 || v2.FoldersNotListed != 1 || v2.MaxDepth != 2 {
		t.Errorf("kv2 metadata/folder stats wrong: %+v", v2)
	}
	if strings.Join(v2.Paths, ",") != "solo,app/db" && strings.Join(v2.Paths, ",") != "app/db,solo" {
		t.Errorf("kv2 paths = %v", v2.Paths)
	}

	// The namespace mount is refused detailed-metadata and must fall back to
	// LIST plus per-secret metadata reads, without recording a gap.
	ns := rep.Namespaces[1]
	fb := findMount(t, ns.SecretMounts, "nskv").Detail.KV
	if fb.ListMode != "metadata" || fb.SecretCount != 1 || fb.TotalVersions != 1 {
		t.Errorf("fallback walk wrong: %+v", fb)
	}
	for _, e := range rep.Coverage.Collectors {
		if e.Mount == "nskv" && e.Status != StatusOK {
			t.Errorf("fallback should not be a coverage gap: %+v", e)
		}
	}
}

func TestKVWalkCaps(t *testing.T) {
	opts := defaultOptions()
	opts.MaxKVSecrets = 1
	rep, _ := runFake(t, baseRoutes(), opts)
	v1 := findMount(t, rep.Namespaces[0].SecretMounts, "kv1").Detail.KV
	if !v1.Truncated || v1.SecretCount != 1 || !strings.Contains(v1.TruncatedReason, "-max-kv-secrets") {
		t.Errorf("walk should stop at -max-kv-secrets: %+v", v1)
	}
	if f := findFinding(rep, "KV-005"); f == nil {
		t.Errorf("a truncated walk must raise KV-005")
	}

	opts = defaultOptions()
	opts.Skip = []string{"kv"}
	rep, fake := runFake(t, baseRoutes(), opts)
	for _, req := range fake.requests {
		if strings.Contains(req, "LIST kv1/") || strings.Contains(req, "metadata") {
			t.Errorf("-skip kv still requested %s", req)
		}
	}
	if findMount(t, rep.Namespaces[0].SecretMounts, "kv2").Detail.KV != nil {
		t.Errorf("-skip kv should leave KV stats empty")
	}
}

func TestGracefulDegradationAndCoverage(t *testing.T) {
	rep, _ := runFake(t, baseRoutes(), defaultOptions())
	status := map[string]string{}
	reasons := map[string]string{}
	for _, e := range rep.Coverage.Collectors {
		key := e.Collector + "@" + e.Namespace
		status[key] = e.Status
		reasons[key] = strings.Join(e.Reasons, "; ")
	}
	want := map[string]string{
		"cluster.host_info@root":          StatusNotCollected,
		"cluster.raft_configuration@root": StatusOK, // not applicable: the storage type is postgresql
		"cluster.raft_autopilot@root":     StatusOK,
		"auth.token@root":                 StatusNotCollected,
		"policies.acl@team-a":             StatusNotCollected,
		"secrets.kv-v2@root":              StatusPartial,
		"mounts.secrets@root":             StatusOK,
		"secrets.transit@root":            StatusOK,
	}
	for key, st := range want {
		if status[key] != st {
			t.Errorf("coverage of %s = %q, want %q (reasons: %s)", key, status[key], st, reasons[key])
		}
	}
	if !strings.Contains(reasons["cluster.host_info@root"], "permission denied (HTTP 403)") {
		t.Errorf("403 reason not recorded: %q", reasons["cluster.host_info@root"])
	}
	// Non-Raft storage: the two Raft paths are not requested, are no gap,
	// and a note says why. PLAT-002 does not print a peer count of 0.
	for _, e := range rep.Coverage.Collectors {
		if strings.HasPrefix(e.Collector, "cluster.raft_") && (e.Requests != 0 || !strings.Contains(strings.Join(e.Notes, " "), "not applicable")) {
			t.Errorf("%s on non-Raft storage: %+v", e.Collector, e)
		}
	}
	if plat := findFinding(rep, "PLAT-002"); plat == nil || !strings.Contains(findingText(plat), "Raft peers: not applicable") {
		t.Errorf("PLAT-002 must not print a Raft peer count for non-Raft storage: %s", findingText(plat))
	}
	// With Raft storage and an unsupported answer the gap is recorded.
	raftRoutes := baseRoutes()
	raftRoutes["|GET sys/seal-status"] = `{"type":"shamir","sealed":false,"storage_type":"raft"}`
	raft, _ := runFake(t, raftRoutes, defaultOptions())
	if e := coverageOf(raft, "cluster.raft_configuration", "root", ""); e == nil || e.Status != StatusNotCollected || !strings.Contains(strings.Join(e.Reasons, " "), "not supported") {
		t.Errorf("unsupported reason not recorded on Raft storage: %+v", e)
	}
	if plat := findFinding(raft, "PLAT-002"); plat == nil || !strings.Contains(findingText(plat), "Raft peers: not collected") {
		t.Errorf("PLAT-002 must say that the peers were not collected: %s", findingText(plat))
	}
	found := false
	for _, line := range rep.Coverage.NotCollected {
		found = found || strings.Contains(line, "not collected: permission denied")
	}
	if !found {
		t.Errorf("not_collected lines missing: %v", rep.Coverage.NotCollected)
	}
	if f := findFinding(rep, "COV-001"); f == nil || f.Severity != SeverityWarn {
		t.Errorf("coverage gaps must raise COV-001")
	}
	// A namespace-less server: the namespace LIST is unsupported and the run
	// carries on with the root namespace only.
	routes := baseRoutes()
	routes["|LIST sys/namespaces"] = "unsupported"
	rep, _ = runFake(t, routes, defaultOptions())
	if len(rep.Namespaces) != 1 {
		t.Errorf("unsupported namespaces should yield exactly the root namespace, got %d", len(rep.Namespaces))
	}
}

func TestFatalErrors(t *testing.T) {
	cases := map[string]func(map[string]string){
		"rejected token": func(r map[string]string) { r["|GET auth/token/lookup-self"] = "403" },
		"sealed server":  func(r map[string]string) { r["|GET sys/health"] = `{"initialized":true,"sealed":true}` },
	}
	for name, mutate := range cases {
		routes := baseRoutes()
		mutate(routes)
		srv := httptest.NewServer(&fakeBao{t: t, routes: routes})
		client, _ := bao.New(bao.Config{Address: srv.URL, Token: "test-token", Timeout: time.Second})
		_, err := Run(context.Background(), client, defaultOptions(), ToolInfo{}, srv.URL, nil)
		srv.Close()
		if _, ok := err.(*FatalError); !ok {
			t.Errorf("%s: want FatalError, got %v", name, err)
		}
	}
	// Unreachable server.
	client, _ := bao.New(bao.Config{Address: "http://127.0.0.1:1", Token: "test-token", Timeout: time.Second})
	if _, err := Run(context.Background(), client, defaultOptions(), ToolInfo{}, "http://127.0.0.1:1", nil); err == nil {
		t.Errorf("unreachable server must be fatal")
	}
}

func TestCollectedInventory(t *testing.T) {
	rep, _ := runFake(t, baseRoutes(), defaultOptions())
	c := rep.Cluster
	if c.Version != "2.7.3" || c.StorageType != "postgresql" || c.SealType != "static" || !c.HAEnabled || c.NodeCount != 2 {
		t.Errorf("cluster facts wrong: %+v", c)
	}
	if len(rep.Target.Token.Policies) != 1 || rep.Target.Token.TTLSeconds != 3600 {
		t.Errorf("token info wrong: %+v", rep.Target.Token)
	}
	if len(c.AuditDevices) != 1 || c.AuditDevices[0].Options["hmac_accessor"] != "true" {
		t.Errorf("audit devices wrong: %+v", c.AuditDevices)
	}
	if got := c.SanitizedConfig["telemetry"].(map[string]any)["circonus_api_token"]; got != Redacted {
		t.Errorf("sanitized config token field = %v", got)
	}
	root := rep.Namespaces[0]
	custom := findMount(t, root.SecretMounts, "custom")
	if !custom.External || custom.KnownInVault || custom.Detail.Collector != "generic" {
		t.Errorf("custom mount flags wrong: %+v", custom)
	}
	db := findMount(t, root.SecretMounts, "db").Detail.Collections["connections"]
	url := db.Items[0].Attributes["connection_details"].(map[string]any)["connection_url"]
	if withheld, ok := url.(map[string]any); !ok || withheld["inline_credentials"] != true || withheld["scheme"] != "postgresql" {
		t.Errorf("connection URL not redacted: %v", url)
	}
	if root.Identity.EntityCount != 2 || root.Identity.EntitiesWithoutAlias != 1 || root.Identity.ExternalGroupCount != 1 ||
		len(root.Identity.EntityAliasesByMount) != 1 || root.Identity.EntityAliasesByMount[0].Count != 1 {
		t.Errorf("identity summary wrong: %+v", root.Identity)
	}
	if root.Identity.MFA.Methods.Count != 1 {
		t.Errorf("MFA methods of other namespaces must not be counted: %+v", root.Identity.MFA.Methods)
	}
	if root.Leases.Total != 4 || root.Leases.ByPrefix["db/creds/ro"] != 3 || root.Leases.ByPrefix["auth/userpass/login"] != 1 {
		t.Errorf("lease counts wrong: %+v", root.Leases)
	}
	if u := findMount(t, root.AuthMounts, "auth/userpass").Detail.Collections["users"]; u.Count != 3 || len(u.Items) != 0 {
		t.Errorf("userpass users must be counted only: %+v", u)
	}
	nsToken := findMount(t, rep.Namespaces[1].AuthMounts, "auth/token")
	if !nsToken.KnownInVault || nsToken.Detail.Collector != "token" || nsToken.Detail.Collections["roles"].Count != 1 {
		t.Errorf("the ns_token mount of a child namespace must be handled like a token mount: %+v", nsToken)
	}
	if rep.Summary.Inventory["kv_secrets"] != 5 || rep.Summary.Inventory["namespaces"] != 2 || rep.Summary.SecretMountsByType["kv"] != 3 {
		t.Errorf("summary wrong: %+v", rep.Summary)
	}
}

func TestLeaseBudget(t *testing.T) {
	opts := defaultOptions()
	opts.MaxLeaseRequests = 3
	rep, _ := runFake(t, baseRoutes(), opts)
	l := rep.Namespaces[0].Leases
	if !l.Truncated || l.Requests != 3 {
		t.Errorf("lease walk must stop at the request budget: %+v", l)
	}
}
