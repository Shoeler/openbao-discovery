package seed

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openbao-discovery/internal/discovery"
)

// TestGenerateDiscoveryPolicy checks that the lab's discovery policy comes
// from the real mount tables: exact rules per mount, list-only for KV
// version 1, and no wildcard for a mount name.
func TestGenerateDiscoveryPolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("policy generation must only read, got %s %s", r.Method, r.URL.Path)
		}
		namespace := r.Header.Get("X-Vault-Namespace")
		switch {
		case r.URL.Path == "/v1/sys/namespaces" && namespace == "":
			fmt.Fprint(w, `{"data":{"keys":["tenant-acme/","tenant-frozen/"],"key_info":{"tenant-acme/":{"locked":false},"tenant-frozen/":{"locked":true}}}}`)
		case r.URL.Path == "/v1/sys/mounts" && namespace == "":
			fmt.Fprint(w, `{"data":{"secret/":{"type":"kv","options":{"version":"2"}},"kv-legacy/":{"type":"kv","options":{"version":"1"}},"transit/":{"type":"transit"}}}`)
		case r.URL.Path == "/v1/sys/mounts" && namespace == "tenant-acme":
			fmt.Fprint(w, `{"data":{"legacy/":{"type":"kv","options":{"version":"1"}}}}`)
		case r.URL.Path == "/v1/sys/auth":
			fmt.Fprint(w, `{"data":{"approle/":{"type":"approle"}}}`)
		case namespace == "tenant-frozen":
			t.Errorf("a locked namespace must not be queried: %s", r.URL.Path)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"errors":[]}`)
		}
	}))
	defer srv.Close()

	policy, remarks, err := GenerateDiscoveryPolicy(srv.URL, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`path "secret/metadata/*"`,
		"path \"kv-legacy/*\" {\n  capabilities = [\"list\"]\n}",
		"path \"tenant-acme/legacy/*\" {\n  capabilities = [\"list\"]\n}",
		`path "transit/keys/+"`,
		`path "tenant-acme/auth/approle/role/+"`,
		`path "tenant-frozen/sys/mounts"`,
		`path "sys/audit"`,
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("generated policy is missing %s", want)
		}
	}
	for _, unwanted := range []string{`path "+/`, `/+/config`, `/data/`, `secret-id`} {
		if strings.Contains(policy, unwanted) {
			t.Errorf("generated policy must not contain %s", unwanted)
		}
	}
	for _, rule := range discovery.ParsePolicyRules(policy) {
		for _, capability := range rule.Capabilities {
			if capability != "read" && capability != "list" && capability != "sudo" {
				t.Errorf("rule %q grants %q", rule.Path, capability)
			}
		}
	}
	if len(remarks) != 1 || !strings.Contains(remarks[0], "tenant-frozen") {
		t.Errorf("the locked namespace must be reported as not covered: %v", remarks)
	}
}
