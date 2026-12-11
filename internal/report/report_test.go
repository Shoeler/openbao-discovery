package report

import (
	"encoding/json"
	"strings"
	"testing"

	"openbao-discovery/internal/discovery"
)

func sampleReport() *discovery.Report {
	return &discovery.Report{
		SchemaVersion: discovery.SchemaVersion,
		Tool:          discovery.ToolInfo{Name: "bao-discovery", Version: "test"},
		CollectedAt:   "2026-01-01T00:00:00Z",
		Target:        discovery.Target{Address: "https://bao.example.com:8200", StartNamespace: "root", Token: discovery.TokenInfo{Policies: []string{"bao-discovery"}}},
		Options:       discovery.Options{KVDetail: "summary", MaxList: 10},
		Cluster:       discovery.Cluster{Version: "2.7.3", StorageType: "raft", SealType: "shamir", EntityCount: -1, ServiceTokenCount: 4},
		Namespaces: []*discovery.Namespace{{
			Path: "",
			SecretMounts: []*discovery.Mount{{Path: "we|rd", Type: "kv", Options: map[string]any{"version": "2"}, External: true,
				Detail: &discovery.Detail{Collector: "kv-v2", KV: &discovery.KVStats{Version: 2, SecretCount: 7, TotalVersions: 9, Truncated: true}}}},
			AuthMounts: []*discovery.Mount{{Path: "auth/approle", Type: "approle",
				Detail: &discovery.Detail{Collector: "approle", Collections: map[string]*discovery.Collection{"roles": {Count: 3}}}}},
		}},
		Findings: []discovery.Finding{
			{ID: "TRANSIT-001", Severity: discovery.SeverityBlocker, Category: "Transit keys", Title: "keys", Detail: "d", Evidence: []string{"e1"}, Recommendation: "r"},
			{ID: "KV-001", Severity: discovery.SeverityInfo, Category: "KV secrets", Title: "kv", Detail: "d", Evidence: []string{}, Recommendation: "r"},
		},
		Summary: discovery.Summary{
			Inventory:          map[string]int{"namespaces": 1, "kv_secrets": 7},
			FindingsBySeverity: map[string]int{"BLOCKER": 1, "WARN": 0, "INFO": 1},
			Categories:         []discovery.CategorySummary{{Category: "Transit keys", Blocker: 1}},
		},
		Coverage: discovery.Coverage{
			Collectors: []discovery.CoverageEntry{
				{Collector: "mounts.secrets", Namespace: "root", Status: discovery.StatusOK, Requests: 2},
				{Collector: "cluster.host_info", Namespace: "root", Status: discovery.StatusNotCollected, Requests: 1, Failed: 1, Reasons: []string{"permission denied (HTTP 403)"}},
			},
			NotCollected: []string{"cluster.host_info [NOT COLLECTED] (namespace root): not collected: permission denied (HTTP 403)"},
		},
	}
}

func TestMarkdownUsesTextLabelsAndNoColour(t *testing.T) {
	md := Markdown(sampleReport())
	for _, want := range []string{
		"### [BLOCKER] TRANSIT-001: keys",
		"### [INFO] KV-001: kv",
		"| cluster.host_info | root | (not mount-specific) | NOT COLLECTED | 1 | 1 |",
		"| mounts.secrets | root | (not mount-specific) | OK | 2 | 0 |",
		"not collected: permission denied (HTTP 403)",
		"| we\\|rd/ | kv (version 2) | EXTERNAL |",
		"PARTIAL",
		"| Entities (cluster counter) | NOT COLLECTED |",
		"roles: 3",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown is missing %q", want)
		}
	}
	// No ANSI escape sequences: the report must never depend on colour.
	if strings.Contains(md, "\x1b[") || strings.Contains(Console(sampleReport()), "\x1b[") {
		t.Errorf("output contains ANSI escape sequences")
	}
}

func TestConsoleSummary(t *testing.T) {
	out := Console(sampleReport())
	for _, want := range []string{"1 [BLOCKER], 0 [WARN], 1 [INFO]", "1 collector OK, 0 PARTIAL, 1 NOT COLLECTED", "[BLOCKER] TRANSIT-001: keys"} {
		if !strings.Contains(out, want) {
			t.Errorf("console summary is missing %q in:\n%s", want, out)
		}
	}
}

func TestJSONHasStableTopLevelSchema(t *testing.T) {
	raw, err := JSON(sampleReport())
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema_version", "tool", "collected_at", "duration_seconds", "target", "options", "cluster", "namespaces", "findings", "summary", "coverage"} {
		if _, ok := top[key]; !ok {
			t.Errorf("report.json is missing the top-level key %q", key)
		}
	}
	if len(top) != 11 {
		t.Errorf("report.json has %d top-level keys; update docs/REPORT_FORMAT.md and this test when the schema changes", len(top))
	}
}

// TestMarkdownSaysNotCollectedInWords is the regression test for the report
// using a dash both for "nothing configured" and for "could not be read".
func TestMarkdownSaysNotCollectedInWords(t *testing.T) {
	rep := sampleReport()
	rep.Cluster.Version, rep.Cluster.SealType = "", ""
	rep.Options.IncludePolicyBodies = true
	ns := rep.Namespaces[0]
	ns.SecretMounts = append(ns.SecretMounts,
		&discovery.Mount{Path: "db", Type: "database", Detail: &discovery.Detail{Collector: "database"}},
		&discovery.Mount{Path: "sys", Type: "system"})
	rep.Namespaces = append(rep.Namespaces, &discovery.Namespace{Path: "frozen", Unavailable: "the namespace is API-locked"})
	rep.Coverage.Collectors = append(rep.Coverage.Collectors,
		discovery.CoverageEntry{Collector: "secrets.database", Namespace: "root", Mount: "db", Status: discovery.StatusNotCollected, Requests: 3, Failed: 3},
		discovery.CoverageEntry{Collector: "policies.acl", Namespace: "root", Status: discovery.StatusNotCollected, Requests: 1, Failed: 1},
		discovery.CoverageEntry{Collector: "auth.approle", Namespace: "root", Mount: "auth/approle", Status: discovery.StatusPartial, Requests: 4, Failed: 1})
	md := Markdown(rep)
	for _, want := range []string{
		"| OpenBao version | NOT COLLECTED |",
		"| Seal type | NOT COLLECTED |",
		"| Skipped areas | none |",
		"| db/ | database | built-in |  | NOT COLLECTED (see the coverage section) |",
		"mount entry only (nothing further is collected for this mount)",
		"roles: 3 (PARTIAL: see the coverage section)",
		"| ACL policies (including the built-in root and default) | NOT COLLECTED |",
		"| Password policies | 0 |",
		"**NOT COLLECTED:** the namespace is API-locked",
		"Policy bodies are free text",
		"means the information could not be read",
		"real request paths",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown is missing %q", want)
		}
	}
	for _, line := range strings.Split(md, "\n") {
		if strings.Contains(line, "| - |") {
			t.Errorf("a bare dash is used as a table value: %s", line)
		}
	}
	rep.Options.RedactNames = true
	if md := Markdown(rep); !strings.Contains(md, "the names in its paths are hashed") {
		t.Errorf("with -redact-names the report must say that requests.log is hashed")
	}
}

// TestMarkdownEscapesServerSuppliedText covers hostile names: Markdown,
// HTML and table syntax in a server-supplied value must reach the reader as
// plain characters.
func TestMarkdownEscapesServerSuppliedText(t *testing.T) {
	rep := sampleReport()
	rep.Namespaces[0].SecretMounts[0].Path = `<b>bold<img src=x onerror=alert(1)>`
	rep.Namespaces[0].SecretMounts[0].Accessor = `[x](http://evil.example)`
	rep.Namespaces[0].AuthMounts[0].Path = `a\|b|c`
	rep.Cluster.AuditDevices = []discovery.AuditDevice{{Path: "file", Type: "file", Description: "line one\n# heading\n| a | b |"}}
	rep.Findings[0].Title = "title with <script>alert(1)</script> and ![img](http://evil.example/x.png)"
	rep.Findings[0].Evidence = []string{"mount `tick` *star* [link](http://evil.example)"}
	rep.Coverage.NotCollected = []string{"gap <iframe src=x>"}
	out := Markdown(rep)
	for _, raw := range []string{"<b>", "<img", "<script>", "<iframe", "[x](", "[link](", "\n# heading", "![img]"} {
		if strings.Contains(out, raw) {
			t.Errorf("unescaped %q in report.md", raw)
		}
	}
	for _, want := range []string{"&lt;b&gt;bold&lt;img src=x", `\[x\](http://evil.example)`, `a\\\|b\|c/`, "&lt;script&gt;"} {
		if !strings.Contains(out, want) {
			t.Errorf("report.md is missing the escaped form %q", want)
		}
	}
	// A backslash before a pipe must not turn the escape into a cell break:
	// the auth mount row still has exactly five cells.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, `a\\\|b`) {
			if cells := strings.Count(strings.ReplaceAll(strings.ReplaceAll(line, `\\`, ""), `\|`, ""), "|") - 1; cells != 5 {
				t.Errorf("the row was split into %d cells: %s", cells, line)
			}
		}
	}
}

// TestUncollectedDataIsNeverShownAsZeroOrNone covers tables and the console
// summary when a list could not be read.
func TestUncollectedDataIsNeverShownAsZeroOrNone(t *testing.T) {
	rep := sampleReport()
	rep.Namespaces[0].SecretMounts, rep.Namespaces[0].AuthMounts = nil, nil
	rep.Summary.Inventory = map[string]int{"namespaces": 1, "secret_mounts": 0, "auth_mounts": 0, "acl_policies": 5, "kv_secrets": 0, "entities": 0}
	rep.Summary.InventoryStatus = map[string]string{"namespaces": discovery.StatusOK, "secret_mounts": discovery.StatusNotCollected,
		"auth_mounts": discovery.StatusNotCollected, "acl_policies": discovery.StatusPartial, "kv_secrets": discovery.StatusNotCollected, "entities": discovery.StatusOK}
	rep.Coverage.Collectors = []discovery.CoverageEntry{
		{Collector: "mounts.secrets", Namespace: "root", Status: discovery.StatusNotCollected, Requests: 1, Failed: 1},
		{Collector: "mounts.auth", Namespace: "root", Status: discovery.StatusNotCollected, Requests: 1, Failed: 1},
		{Collector: "cluster.audit_devices", Namespace: "root", Status: discovery.StatusNotCollected, Requests: 1, Failed: 1},
		{Collector: "cluster.plugin_catalog", Namespace: "root", Status: discovery.StatusNotCollected, Requests: 1, Failed: 1},
		{Collector: "cluster.rate_limit_quotas", Namespace: "root", Status: discovery.StatusOK, Requests: 1},
		{Collector: "cluster.ha_status", Namespace: "root", Status: discovery.StatusNotCollected, Requests: 1, Failed: 1},
		{Collector: "leases", Namespace: "root", Status: discovery.StatusPartial, Requests: 3, Limits: []string{"budget"}},
	}
	out := Markdown(rep)
	section := func(title string) string {
		start := strings.Index(out, title)
		if start < 0 {
			t.Fatalf("section %q is missing", title)
		}
		rest := out[start+len(title):]
		if end := strings.Index(rest, "\n\n"); end >= 0 {
			rest = rest[:end+2+strings.Index(rest[end+2:]+"\n\n", "\n\n")]
		}
		return rest
	}
	for _, title := range []string{"### Audit devices", "### Plugin catalogue", "Secrets engines:", "Auth methods:"} {
		if s := section(title); !strings.Contains(s, "NOT COLLECTED") || strings.Contains(s, "None.") {
			t.Errorf("%s must say NOT COLLECTED, not None: %q", title, s)
		}
	}
	if s := section("### Rate-limit quotas"); !strings.Contains(s, "None.") {
		t.Errorf("a list that was read and is empty says None: %q", s)
	}
	for _, want := range []string{"| Nodes (sys/ha-status) | NOT COLLECTED |", "| secret mounts | NOT COLLECTED |", "| acl policies | at least 5 |", "| entities | 0 |", "(PARTIAL: lower bound)"} {
		if !strings.Contains(out, want) {
			t.Errorf("report.md is missing %q", want)
		}
	}
	console := Console(rep)
	for _, want := range []string{"secrets mounts: NOT COLLECTED", "ACL policies: at least 5", "KV secrets: NOT COLLECTED", "entities: 0"} {
		if !strings.Contains(console, want) {
			t.Errorf("console summary is missing %q: %s", want, console)
		}
	}
}

func TestRunTableShowsTLSAndProxy(t *testing.T) {
	rep := sampleReport()
	if out := Markdown(rep); !strings.Contains(out, "| TLS certificate verification | enabled |") || !strings.Contains(out, "| HTTP proxy | none") {
		t.Error("the Run table must show TLS verification and the proxy state")
	}
	rep.Options.TLSSkipVerify, rep.Options.TLSSkipVerifySource = true, "the environment variable BAO_SKIP_VERIFY"
	rep.Options.Proxy = "proxy.example.com:3128"
	out := Markdown(rep)
	if !strings.Contains(out, "DISABLED by the environment variable BAO_SKIP_VERIFY") || !strings.Contains(out, "| HTTP proxy | proxy.example.com:3128 |") {
		t.Errorf("disabled verification and the proxy must be shown in the Run table")
	}
}
