package discovery

import (
	"os"
	"strings"
	"testing"
)

const (
	docPath     = "../../docs/WHAT_IS_COLLECTED.md"
	docBegin    = "<!-- BEGIN GENERATED ENDPOINT TABLE (do not edit by hand; see internal/discovery/docs_test.go) -->"
	docEnd      = "<!-- END GENERATED ENDPOINT TABLE -->"
	updateDocs  = "UPDATE_DOCS"
	updateUsage = "run `UPDATE_DOCS=1 go test ./internal/discovery/ -run TestDocumentationMatchesCatalog` to regenerate it"
)

// TestDocumentationMatchesCatalog keeps docs/WHAT_IS_COLLECTED.md in sync
// with the endpoint catalogue in endpoints.go. The table between the two
// marker comments must be exactly what CatalogMarkdown produces. Setting the
// environment variable UPDATE_DOCS=1 rewrites the table instead of failing.
func TestDocumentationMatchesCatalog(t *testing.T) {
	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("reading documentation: %v", err)
	}
	doc := string(raw)
	begin := strings.Index(doc, docBegin)
	end := strings.Index(doc, docEnd)
	if begin < 0 || end < begin {
		t.Fatalf("%s is missing the generated-table markers", docPath)
	}
	want := docBegin + "\n\n" + CatalogMarkdown()
	got := doc[begin:end]
	if got != want {
		if os.Getenv(updateDocs) == "" {
			t.Fatalf("the endpoint table in %s is out of date; %s", docPath, updateUsage)
		}
		if err := os.WriteFile(docPath, []byte(doc[:begin]+want+doc[end:]), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("rewrote the endpoint table in %s", docPath)
	}
	for _, never := range NeverRead {
		if !strings.Contains(doc, never) {
			t.Errorf("%s does not mention the never-read item: %s", docPath, never)
		}
	}
}

// TestCatalogIsWellFormed guards the catalogue itself.
func TestCatalogIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Catalog {
		if e.Op != "GET" && e.Op != "LIST" {
			t.Errorf("%s: operation %q is not GET or LIST", e.Template, e.Op)
		}
		if e.Purpose == "" {
			t.Errorf("%s: missing purpose", e.Template)
		}
		if (e.Scope == ScopeAuthMount || e.Scope == ScopeSecretsMount) != (e.MountType != "") {
			t.Errorf("%s: mount type and scope disagree", e.Template)
		}
		key := e.Op + " " + e.Template + " " + string(e.Scope) + " " + e.MountType
		if seen[key] {
			t.Errorf("duplicate catalogue entry: %s", key)
		}
		seen[key] = true
		for _, forbidden := range []string{"/data", "creds", "export", "secret-id", "role-id", "backup", "sys/raw", "snapshot"} {
			if strings.Contains(e.Template, forbidden) {
				t.Errorf("catalogue entry %s contains the forbidden path element %q", e.Template, forbidden)
			}
		}
	}
	if got := epKV2Metadata.Path("kv", "a/b c"); got != "kv/metadata/a/b c" {
		t.Errorf("Path = %q", got)
	}
	if got := epMounts.Path(); got != "sys/mounts" {
		t.Errorf("Path = %q", got)
	}
}
