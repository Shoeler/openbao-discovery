package policies

import (
	"regexp"
	"strings"
	"testing"
)

var stanza = regexp.MustCompile(`(?m)^path "([^"]+)" \{\n\s*capabilities = \[([^\]]*)\]\n\}`)

// TestPolicyIsReadOnly parses every active stanza of the shipped policy and
// fails if any grants more than read, list and sudo, or names a path class
// that returns secret values.
func TestPolicyIsReadOnly(t *testing.T) {
	matches := stanza.FindAllStringSubmatch(Discovery, -1)
	if len(matches) < 40 {
		t.Fatalf("expected the policy to contain many stanzas, found %d", len(matches))
	}
	if strings.Count(Discovery, "\npath \"") != len(matches) {
		t.Errorf("some path stanzas do not have the expected shape and were not checked")
	}
	allowed := map[string]bool{"read": true, "list": true, "sudo": true}
	for _, m := range matches {
		path := m[1]
		for _, c := range strings.Split(m[2], ",") {
			c = strings.Trim(strings.TrimSpace(c), `"`)
			if !allowed[c] {
				t.Errorf("path %q grants capability %q", path, c)
			}
		}
		for _, forbidden := range []string{"data", "creds", "static-creds", "export", "backup", "secret-id", "role-id", "raw", "issue", "sign", "code"} {
			for _, segment := range strings.Split(path, "/") {
				if segment == forbidden {
					t.Errorf("path %q contains the forbidden segment %q", path, forbidden)
				}
			}
		}
		if path == "*" || path == "+/*" || strings.HasPrefix(path, "identity/oidc/client/") {
			t.Errorf("path %q is too broad", path)
		}
		// The static policy must be safe as shipped: nothing outside sys/,
		// identity/ and the token self-lookup, and no wildcard in the first
		// segment, because a wildcard there would reach into mounts.
		if path != "auth/token/lookup-self" && !strings.HasPrefix(path, "sys/") && !strings.HasPrefix(path, "identity/") {
			t.Errorf("path %q is outside sys/ and identity/; rules for mounts must come from -generate-policy", path)
		}
		if strings.Contains(path, "*") && !globAllowed[path] {
			t.Errorf("path %q uses a glob that has not been reviewed; prefer \"+\" or add it to globAllowed with a reason", path)
		}
		if strings.Contains(m[2], "sudo") && !sudoNeeded[path] {
			t.Errorf("path %q grants sudo, which was not verified to be necessary", path)
		}
	}
}

// globAllowed lists the only paths of the static policy that may end in "*",
// with the reason each one is safe.
var globAllowed = map[string]bool{
	// Mount paths can have several segments. Paths below sys/mounts/ and
	// sys/auth/ return mount configuration (type, options, TTLs), never the
	// contents of a mount.
	"sys/mounts/*": true,
	"sys/auth/*":   true,
	// Lease ID prefixes have any depth. Only "list" is granted.
	"sys/leases/lookup/*": true,
}

// sudoNeeded lists the paths that answer HTTP 403 to a read or list without
// the sudo capability. Verified against OpenBao 2.7.3.
var sudoNeeded = map[string]bool{
	"sys/audit":                           true,
	"sys/config/auditing/request-headers": true,
	"sys/config/cors":                     true,
	"sys/config/ui/headers":               true,
	"sys/auth/*":                          true,
	"sys/leases/lookup":                   true,
	"sys/leases/lookup/*":                 true,
}

func TestGenerate(t *testing.T) {
	root, _, err := Generate(nil)
	if err != nil || root != Discovery {
		t.Errorf("without namespaces the policy must be returned unchanged (err=%v)", err)
	}
	out, skipped, err := Generate([]string{" team-a/ ", "team-a/child", ""})
	if err != nil || len(skipped) != 0 {
		t.Fatal(err, skipped)
	}
	for _, want := range []string{
		`path "team-a/sys/mounts" {`,
		`path "team-a/child/identity/group/id/+" {`,
		`path "team-a/sys/policies/password/+" {`,
		`path "sys/audit" {`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("generated policy is missing %s", want)
		}
	}
	// Cluster-wide paths exist only in the root namespace and must not be
	// repeated for a namespace; the token self-lookup is needed only once.
	for _, unwanted := range []string{`path "team-a/sys/audit"`, `path "team-a/sys/host-info"`, `path "team-a/auth/token/lookup-self"`, `path "+/`, `/+/config`} {
		if strings.Contains(out, unwanted) {
			t.Errorf("generated policy must not contain %s", unwanted)
		}
	}
	perNamespace := strings.Count(out, `path "team-a/child/`)
	if perNamespace < 20 || strings.Count(out, `path "team-a/`) != 2*perNamespace {
		t.Errorf("unexpected number of generated stanzas: %d", perNamespace)
	}
	// An unsafe name is skipped and reported; it never aborts the
	// generation, and the remaining namespaces are still covered.
	out, skipped, err = Generate([]string{`bad"name`, "plus/+/x", "star*", "ok", "..", "a/./b", "sp ace", "dollar${x}"})
	if err != nil || len(skipped) != 7 || !strings.Contains(out, `path "ok/sys/mounts" {`) {
		t.Errorf("unsafe namespaces must be skipped, not fatal: skipped=%q err=%v", skipped, err)
	}
	for _, bad := range []string{`bad"name`, `path "plus/`, `star*`, `path "../`, "sp ace", "dollar"} {
		if strings.Contains(out, bad) {
			t.Errorf("unsafe namespace text %q reached the policy", bad)
		}
	}
	// Names that start with ".", "_" or "-" are accepted by OpenBao and are
	// harmless inside a quoted path, so they are covered.
	out, skipped, err = Generate([]string{"_ops", "-edge", ".hidden", "team/_sub"})
	if err != nil || len(skipped) != 0 {
		t.Fatalf("leading punctuation must be accepted: skipped=%q err=%v", skipped, err)
	}
	for _, want := range []string{`path "_ops/sys/mounts" {`, `path "-edge/sys/auth" {`, `path ".hidden/sys/mounts" {`, `path "team/_sub/sys/mounts" {`} {
		if !strings.Contains(out, want) {
			t.Errorf("generated policy is missing %s", want)
		}
	}
}

func TestSafePath(t *testing.T) {
	for _, ok := range []string{"a", "team-a/child", "_ops", "-edge", ".hidden", "a.b/c_d/e-f", "auth/kubernetes"} {
		if !SafePath(ok) {
			t.Errorf("SafePath(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "/", "a/", "/a", "a//b", "+", "a/+/b", "a*", `a"b`, "a b", "a\tb", "a\\b", "${x}", "%{x}", ".", "..", "a/../b", "a\nb", "caf\u00e9"} {
		if SafePath(bad) {
			t.Errorf("SafePath(%q) = true", bad)
		}
	}
}
