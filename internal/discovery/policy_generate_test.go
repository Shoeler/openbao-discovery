package discovery

import (
	"context"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"openbao-discovery/internal/bao"
	"openbao-discovery/policies"
)

func TestPolicyPathMatches(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"sys/mounts", "sys/mounts", true},
		{"sys/mounts", "sys/mounts/x", false},
		{"kv/metadata/*", "kv/metadata/", true},
		{"kv/metadata/*", "kv/metadata/a/b/c", true},
		{"kv/metadata/*", "kv/metadata", false},
		{"kv/metadata/*", "kv/data/a", false},
		{"kv/meta*", "kv/metadata/a", true},
		{"db/roles/+", "db/roles/app", true},
		{"db/roles/+", "db/roles/", true}, // "+" also matches the empty segment of a LIST
		{"db/roles/+", "db/roles/app/extra", false},
		{"db/roles/+", "db/roles", false},
		{"auth/approle/role/+", "auth/approle/role/ci/secret-id", false},
		{"auth/approle/role/+", "auth/approle/role/ci/role-id", false},
		{"+/config/+", "kv1/config/prod", true}, // the reason mount wildcards are not shipped
		{"+/metadata/*", "team/metadata/data/x", true},
		{"sys/policies/password/+", "sys/policies/password/p/generate", false},
		{"sys/policies/password/*", "sys/policies/password/p/generate", true},
		{"a/+/c", "a/b/c", true},
		{"a/+/c", "a/b/d", false},
		{"*", "anything/at/all", true},
	}
	for _, c := range cases {
		if got := PolicyPathMatches(c.pattern, c.path); got != c.want {
			t.Errorf("PolicyPathMatches(%q, %q) = %t, want %t", c.pattern, c.path, got, c.want)
		}
	}
}

// hostileLayouts returns clusters laid out to defeat a careless policy:
// mounts named after the fixed path segments of other engines, mounts with
// several path segments, and namespaces with the same kind of names.
//
// Two layouts are needed because one cluster cannot hold both a mount and a
// namespace that start with the same path: the server refuses a mount whose
// path is a prefix of another mount or of a namespace, and the other way
// round (verified on OpenBao 2.7.3: "path is already in use" and "cannot
// mount namespace over existing mount"). The first layout has the hostile
// mount names in the root namespace, the second has hostile namespace names.
func hostileLayouts() []*Layout {
	return []*Layout{hostileLayout("", "team-a", "team-a/child"),
		hostileLayout("", "team-a", "metadata", "config", "data", "roles", "keys", "creds", "metadata/config")}
}

func hostileLayout(namespacePaths ...string) *Layout {
	kv1 := func(p string) MountRef { return MountRef{Path: p, Type: "kv", KVVersion: 1} }
	kv2 := func(p string) MountRef { return MountRef{Path: p, Type: "kv", KVVersion: 2} }
	typed := func(p, typ string) MountRef { return MountRef{Path: p, Type: typ} }
	everyType := func() []MountRef {
		return []MountRef{
			kv2("metadata"), kv1("config"), kv1("roles"), kv1("keys"), kv2("data"), kv1("issuer"), kv1("key"),
			kv1("static-roles"), kv1("detailed-metadata"), kv1("creds"), kv1("cel"), kv1("certs"),
			kv2("team/metadata"), kv1("team/config"), kv2("deep/er/kv"), kv1("deep/er/legacy"),
			typed("pki", "pki"), typed("transit", "transit"), typed("database", "database"), typed("ssh", "ssh"),
			typed("totp", "totp"), typed("kubernetes", "kubernetes"), typed("rabbitmq", "rabbitmq"),
			typed("ldap", "ldap"), typed("openldap", "openldap"), typed("custom", "vendor-secrets-plugin"),
			typed("sys", "system"), typed("identity", "identity"), typed("cubbyhole", "cubbyhole"),
		}
	}
	auth := func() []MountRef {
		return []MountRef{
			typed("auth/token", "token"), typed("auth/approle", "approle"), typed("auth/role", "approle"),
			typed("auth/kubernetes", "kubernetes"), typed("auth/jwt", "jwt"), typed("auth/oidc", "oidc"),
			typed("auth/userpass", "userpass"), typed("auth/ldap", "ldap"), typed("auth/cert", "cert"),
			typed("auth/config", "userpass"), typed("auth/custom", "vendor-auth-plugin"), typed("auth/team/approle", "approle"),
		}
	}
	var namespaces []NamespaceLayout
	for _, ns := range namespacePaths {
		// Drop the mounts that would collide with a child namespace.
		var secrets []MountRef
		for _, m := range everyType() {
			collides := false
			for _, other := range namespacePaths {
				child := strings.TrimPrefix(other, strings.TrimLeft(ns+"/", "/"))
				if other != ns && strings.HasPrefix(other+"/", strings.TrimLeft(ns+"/", "/")) && strings.HasPrefix(m.Path+"/", child+"/") {
					collides = true
				}
			}
			if !collides {
				secrets = append(secrets, m)
			}
		}
		namespaces = append(namespaces, NamespaceLayout{Path: ns, Secrets: secrets, Auth: auth()})
	}
	return &Layout{Namespaces: namespaces}
}

// secretBearing returns request paths below one mount that return secret
// values or credentials and must therefore never be readable. The list is
// per mount type because a path that is configuration for one engine is a
// secret for another.
func secretBearing(m MountRef) []string {
	// Never readable, whatever the mount type is.
	suffixes := []string{
		"data/app", "data/app/db", "data/config/x", "data/metadata/x",
		"creds/readonly", "static-creds/app", "export/encryption-key/k", "export/signing-key/k/1",
		"backup/k", "code/k", "issue/web", "sign/web", "sign-verbatim", "issuer/default/sign/web",
		"role/ci/secret-id", "role/ci/role-id", "role/ci/secret-id/lookup", "role/ci/secret-id-accessor/lookup",
		"users/alice", "login", "rotate-root/pg", "config/ca/private", "raw/x", "subkeys/app",
		"accessors", "lookup", "create",
	}
	base := baseType(m.Type)
	switch {
	case m.KVVersion > 0:
		// A KV secret can be stored under any name, including the names
		// other engines use for configuration.
		suffixes = append(suffixes, "x", "x/y", "config/prod", "roles/app", "keys/k", "key/k", "issuer/i", "static-roles/s",
			"role/r", "certs/c", "cel/roles", "library/l", "static-role/s", "config/keys", "config/ca", "config/lease")
		if m.KVVersion == 1 {
			suffixes = append(suffixes, "config", "metadata/x", "metadata/a/b", "detailed-metadata/x")
		}
	case base == "totp":
		suffixes = append(suffixes, "keys/k", "x")
	case base != "pki" && base != "transit" && base != "database" && base != "ssh" && base != "kubernetes" &&
		base != "rabbitmq" && base != "ldap" && base != "openldap" && !strings.HasPrefix(m.Path, "auth/"):
		// Unknown and built-in types get nothing at all.
		suffixes = append(suffixes, "x", "config", "config/x", "roles/x", "keys/x", "metadata/x")
	}
	if strings.HasPrefix(m.Path, "auth/") {
		known := map[string]bool{"token": true, "approle": true, "kubernetes": true, "jwt": true, "oidc": true, "userpass": true, "ldap": true, "cert": true}
		if !known[base] {
			suffixes = append(suffixes, "config", "role/x", "roles/x", "x")
		}
		if base == "userpass" || base == "ldap" {
			suffixes = append(suffixes, "users/x", "groups/x")
		}
	}
	out := make([]string, len(suffixes))
	for i, s := range suffixes {
		out[i] = m.Path + "/" + s
	}
	return out
}

// TestGeneratedPolicyNeverGrantsSecretPaths is the adversarial test for the
// generated policy. For a hostile layout it checks that no rule, under any
// precedence, grants "read" on a secret-bearing path, and that nothing but
// read, list and sudo is granted anywhere.
func TestGeneratedPolicyNeverGrantsSecretPaths(t *testing.T) {
	for i, layout := range hostileLayouts() {
		t.Run(fmt.Sprintf("layout-%d", i+1), func(t *testing.T) { checkNoSecretPaths(t, layout) })
	}
}

func checkNoSecretPaths(t *testing.T, layout *Layout) {
	policy, warnings, err := GeneratePolicy(layout)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	rules := ParsePolicyRules(policy)
	if strings.Count(policy, "\npath \"") != len(rules) || len(rules) < 300 {
		t.Fatalf("the generated policy was not parsed completely: %d stanzas, %d parsed", strings.Count(policy, "\npath \""), len(rules))
	}
	for _, rule := range rules {
		for _, c := range rule.Capabilities {
			if c != "read" && c != "list" && c != "sudo" {
				t.Errorf("rule %q grants %q", rule.Path, c)
			}
		}
		if len(rule.Capabilities) == 0 {
			t.Errorf("rule %q has no capabilities", rule.Path)
		}
	}

	checked := 0
	for _, ns := range layout.Namespaces {
		prefix := ""
		if ns.Path != "" {
			prefix = ns.Path + "/"
		}
		var forbidden []string
		for _, m := range append(append([]MountRef{}, ns.Secrets...), ns.Auth...) {
			if internalMountTypes[m.Type] {
				continue
			}
			forbidden = append(forbidden, secretBearing(m)...)
		}
		// Secret-bearing paths outside mounts.
		forbidden = append(forbidden, "sys/raw", "sys/raw/core/keyring", "sys/raw/logical/x",
			"identity/oidc/client/app", "identity/oidc/client/app/x", "identity/entity/id/abc", "identity/mfa/method/totp/abc",
			"sys/policies/password/strong/generate", "sys/leases/lookup/database/creds/readonly/abc",
			"auth/token/accessors", "auth/token/lookup", "cubbyhole/x", "sys/config/state", "sys/generate-root/attempt",
			"sys/rotate/config", "sys/storage/raft/snapshot", "sys/wrapping/lookup", "sys/internal/ui/mounts/x")
		for _, path := range forbidden {
			full := prefix + path
			checked++
			if CapabilitiesGranted(rules, full)["read"] {
				t.Errorf("the generated policy grants read on %s", full)
			}
		}
		// A KV version 1 mount may be listed and nothing else.
		for _, m := range ns.Secrets {
			if m.KVVersion != 1 {
				continue
			}
			for _, rule := range rules {
				if strings.HasPrefix(rule.Path, prefix+m.Path+"/") && !reflect.DeepEqual(rule.Capabilities, []string{"list"}) {
					t.Errorf("KV version 1 mount %s%s has a rule with more than list: %+v", prefix, m.Path, rule)
				}
			}
		}
	}
	if checked < 3000 {
		t.Errorf("expected thousands of adversarial checks, ran %d", checked)
	}

	// No rule for a mount may contain a wildcard in the mount part of its
	// path: every mount rule starts with a literal namespace and mount path.
	for _, rule := range rules {
		first, _, _ := strings.Cut(rule.Path, "/")
		if first == "+" || first == "*" || strings.HasPrefix(rule.Path, "*") {
			t.Errorf("rule %q starts with a wildcard", rule.Path)
		}
	}
}

// TestStaticPolicyGrantsNothingInMounts checks that the policy file is safe
// as shipped: without generated rules, nothing inside any mount is readable
// or listable.
func TestStaticPolicyGrantsNothingInMounts(t *testing.T) {
	rules := ParsePolicyRules(policies.Discovery)
	if len(rules) < 40 {
		t.Fatalf("static policy not parsed: %d rules", len(rules))
	}
	for _, ns := range hostileLayouts()[0].Namespaces[:1] {
		for _, m := range append(append([]MountRef{}, ns.Secrets...), ns.Auth...) {
			if internalMountTypes[m.Type] {
				continue
			}
			for _, suffix := range []string{"", "/", "/x", "/config", "/config/x", "/roles", "/roles/x", "/metadata/x", "/data/x", "/keys/x", "/role/x", "/creds/x"} {
				path := m.Path + suffix
				if m.Path == "auth/token" {
					continue // auth/token/lookup-self is the one static rule there
				}
				if granted := CapabilitiesGranted(rules, path); len(granted) != 0 {
					t.Errorf("the static policy grants %v on %s", granted, path)
				}
			}
		}
	}
	for _, path := range []string{"auth/token/roles/x", "auth/token/accessors", "auth/token/lookup", "sys/policies/password/p/generate",
		"identity/oidc/client/c", "sys/raw/x", "secret/data/x", "kv/x"} {
		if CapabilitiesGranted(rules, path)["read"] {
			t.Errorf("the static policy grants read on %s", path)
		}
	}
}

// TestGeneratedPolicyCoversEveryCataloguedMountPath checks the other
// direction: every path a mount collector may request is granted.
func TestGeneratedPolicyCoversEveryCataloguedMountPath(t *testing.T) {
	sample := strings.NewReplacer("{name}", "some-name", "{id}", "0a1b", "{path}", "folder/leaf", "{section}", "urls")
	for _, ns := range []string{"", "team-a/child"} {
		for _, m := range hostileLayouts()[0].Namespaces[0].Secrets {
			checkCovered(t, ns, m, sample)
		}
		for _, m := range hostileLayouts()[0].Namespaces[0].Auth {
			checkCovered(t, ns, m, sample)
		}
	}
}

func checkCovered(t *testing.T, ns string, m MountRef, sample *strings.Replacer) {
	t.Helper()
	policy, _, err := GeneratePolicy(&Layout{Namespaces: []NamespaceLayout{{Path: ""}, {Path: ns, Secrets: []MountRef{m}}}})
	if strings.HasPrefix(m.Path, "auth/") {
		policy, _, err = GeneratePolicy(&Layout{Namespaces: []NamespaceLayout{{Path: ""}, {Path: ns, Auth: []MountRef{m}}}})
	}
	if err != nil {
		t.Fatal(err)
	}
	rules := ParsePolicyRules(policy)
	want := baseType(m.Type)
	if m.KVVersion > 0 {
		want = fmt.Sprintf("kv (version %d)", m.KVVersion)
	}
	isAuth := strings.HasPrefix(m.Path, "auth/")
	for _, ep := range Catalog {
		if (isAuth && ep.Scope != ScopeAuthMount) || (!isAuth && ep.Scope != ScopeSecretsMount) || !typeListed(ep.MountType, want) {
			continue
		}
		path := strings.Trim(ns+"/"+sample.Replace(strings.Replace(ep.Template, "{mount}", m.Path, 1)), "/")
		granted := CapabilitiesGranted(rules, path)
		if ep.Op == bao.OpList {
			for c := range CapabilitiesGranted(rules, path+"/") {
				granted[c] = true
			}
			if !granted["list"] {
				t.Errorf("LIST %s (mount type %s) is not granted", path, want)
			}
		} else if !granted["read"] {
			t.Errorf("GET %s (mount type %s) is not granted", path, want)
		}
	}
}

func TestGeneratePolicySkipsUnsafeNames(t *testing.T) {
	layout := &Layout{Namespaces: []NamespaceLayout{
		{Path: "", Secrets: []MountRef{
			{Path: "ok", Type: "kv", KVVersion: 2},
			{Path: "tmp/+/x", Type: "kv", KVVersion: 2},
			{Path: "star*", Type: "kv", KVVersion: 1},
			{Path: "+", Type: "database"},
			{Path: `quo"te`, Type: "transit"},
			{Path: "new\nline", Type: "transit"},
			{Path: "sp ace", Type: "pki"},
		}},
		{Path: "bad+ns", Secrets: []MountRef{{Path: "kv", Type: "kv", KVVersion: 2}}},
		{Path: "+", Secrets: []MountRef{{Path: "kv", Type: "kv", KVVersion: 2}}},
		{Path: "frozen", Unavailable: "the namespace is API-locked"},
	}}
	policy, warnings, err := GeneratePolicy(layout)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 9 {
		t.Errorf("want 9 warnings (6 mounts, 2 namespaces, 1 unavailable), got %d: %v", len(warnings), warnings)
	}
	for _, rule := range ParsePolicyRules(policy) {
		if strings.Contains(rule.Path, "+/") && !strings.HasPrefix(rule.Path, "sys/") && !strings.HasPrefix(rule.Path, "identity/") &&
			!strings.HasPrefix(rule.Path, "ok/") && !strings.HasPrefix(rule.Path, "frozen/") {
			t.Errorf("unexpected wildcard rule %q", rule.Path)
		}
		for _, bad := range []string{"tmp/", "star", `quo`, "new", "sp ace", "bad+ns", "+/kv"} {
			if strings.HasPrefix(rule.Path, bad) {
				t.Errorf("a rule was generated for an unsafe name: %q", rule.Path)
			}
		}
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "path \"") &&
			!strings.HasPrefix(trimmed, "capabilities = [") && trimmed != "}" {
			t.Errorf("unexpected line in the generated policy (possible injection): %q", line)
		}
	}
	if !strings.Contains(policy, `path "ok/metadata/*"`) || !strings.Contains(policy, `path "frozen/sys/mounts"`) {
		t.Errorf("expected rules are missing")
	}
}

func TestMountRulesByType(t *testing.T) {
	render := func(m MountRef) string {
		var parts []string
		for _, r := range MountRules(m) {
			parts = append(parts, r.Path+"="+strings.Join(r.Capabilities, "+"))
		}
		return strings.Join(parts, " ")
	}
	cases := map[string]MountRef{
		"kv/config=read kv/detailed-metadata/*=list kv/metadata/*=read+list": {Path: "kv", Type: "kv", KVVersion: 2},
		"old/*=list":     {Path: "old", Type: "kv", KVVersion: 1},
		"totp/keys=list": {Path: "totp", Type: "totp"},
		"transit/keys=list transit/keys/+=read+list transit/config/keys=read": {Path: "transit", Type: "transit"},
		"auth/approle/role=list auth/approle/role/+=read+list":                {Path: "auth/approle", Type: "approle"},
		"auth/token/roles=list auth/token/roles/+=read+list":                  {Path: "auth/token", Type: "ns_token"},
		"auth/up/users=list": {Path: "auth/up", Type: "userpass"},
		"db/config=list db/config/+=read+list db/roles=list db/roles/+=read+list db/static-roles=list db/static-roles/+=read+list": {Path: "db", Type: "database"},
		"": {Path: "x", Type: "some-plugin"},
	}
	for want, m := range cases {
		if got := render(m); got != want {
			t.Errorf("MountRules(%+v)\n got: %s\nwant: %s", m, got, want)
		}
	}
	// A secrets mount never receives the rules of the auth method that
	// shares its type name, and the other way round.
	if got := render(MountRef{Path: "kubernetes", Type: "kubernetes"}); strings.Contains(got, "kubernetes/role=") {
		t.Errorf("secrets mount got auth rules: %s", got)
	}
}

// TestRunWithGeneratedAndStaticPolicy runs the collection against a fake
// server that enforces a policy. With the generated policy the result must
// be the same as without enforcement; with only the static policy the run
// must still succeed and report every mount's contents as not collected,
// with a reason that tells the operator what to do.
func TestRunWithGeneratedAndStaticPolicy(t *testing.T) {
	routes := baseRoutes()
	srv := httptest.NewServer(&fakeBao{t: t, routes: routes})
	defer srv.Close()
	client, err := bao.New(bao.Config{Address: srv.URL, Token: "test-token", MaxList: 1000, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	layout, err := CollectLayout(context.Background(), client, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if client.Stats().Total != 3*len(layout.Namespaces) || len(layout.Namespaces) != 2 {
		t.Errorf("CollectLayout must send exactly three requests per namespace: %d requests for %d namespaces",
			client.Stats().Total, len(layout.Namespaces))
	}
	policy, _, err := GeneratePolicy(layout)
	if err != nil {
		t.Fatal(err)
	}

	open, _ := runFake(t, baseRoutes(), defaultOptions())
	generated, fake := runFakeWithPolicy(t, baseRoutes(), defaultOptions(), ParsePolicyRules(policy))
	if !reflect.DeepEqual(open.Coverage.NotCollected, generated.Coverage.NotCollected) {
		t.Errorf("the generated policy does not give the same coverage as an unrestricted token.\nunrestricted: %q\ngenerated:    %q",
			open.Coverage.NotCollected, generated.Coverage.NotCollected)
	}
	if len(fake.requests) < 80 {
		t.Errorf("too few requests: %d", len(fake.requests))
	}

	static, _ := runFakeWithPolicy(t, baseRoutes(), defaultOptions(), ParsePolicyRules(policies.Discovery))
	if len(static.Namespaces) != 2 || len(static.Namespaces[0].SecretMounts) < 8 || len(static.Namespaces[0].Policies) == 0 {
		t.Errorf("with the static policy the namespaces, mount tables and policies must still be collected")
	}
	hinted := 0
	for _, e := range static.Coverage.Collectors {
		if e.Mount == "" || strings.HasPrefix(e.Collector, "mounts.") {
			continue
		}
		if e.Status == StatusOK && e.Requests > 0 {
			t.Errorf("collector %s on mount %s is %s under the static policy; it must not be able to read anything", e.Collector, e.Mount, e.Status)
		}
		if strings.Contains(strings.Join(e.Reasons, " "), "-generate-policy") {
			hinted++
		}
	}
	if hinted < 8 {
		t.Errorf("mount collectors must point the operator to -generate-policy; only %d did", hinted)
	}
}
