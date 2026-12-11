package discovery

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestIsSensitiveName(t *testing.T) {
	sensitive := []string{
		"password", "bindpass", "client_secret", "oidc_client_secret", "token", "private_key", "hmac_key",
		"service_account_jwt", "token_reviewer_jwt", "credentials", "connection_password", "api_key",
		"secret_key", "access_key", "integration_key", "Password", "root_token", "passphrase",
	}
	for _, n := range sensitive {
		if !IsSensitiveName(n) {
			t.Errorf("%q should be sensitive", n)
		}
	}
	harmlessNames := []string{
		"token_ttl", "token_max_ttl", "token_policies", "token_type", "token_period", "token_num_uses",
		"token_bound_cidrs", "secret_id_ttl", "secret_id_num_uses", "password_policy", "credential_type",
		"token_reviewer_jwt_set", "jwt_validation_pubkeys", "jwt_supported_algs", "hmac_accessor",
		"public_key", "key_type", "key_bits", "plugin_name", "connection_url", "username", "max_versions",
		"root_credentials_rotate_statements", "audit_non_hmac_request_keys",
	}
	for _, n := range harmlessNames {
		if IsSensitiveName(n) {
			t.Errorf("%q should not be sensitive", n)
		}
	}
}

func TestSanitize(t *testing.T) {
	in := map[string]any{
		"password":           "hunter2",
		"bindpass":           "",   // unset values are kept
		"bind_secret_id":     true, // booleans are kept
		"token":              nil,  // nulls are kept
		"credentials":        map[string]any{"user": "u", "pass": "p"},
		"token_ttl":          float64(3600),
		"secret_number":      float64(1234),
		"connection_url":     "postgresql://app:s3cr3t@db:5432/x",
		"templated_url":      "postgresql://{{username}}:{{password}}@db:5432/x",
		"pem":                "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
		"certificate":        "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
		"note":               "token is hvs.CAESIAbcdefghijklmnopqrstuvwxyz0123456789 here",
		"nested":             []any{map[string]any{"client_secret": "x", "name": "ok"}},
		"allowed_parameters": "plain",
	}
	got := Sanitize(in).(map[string]any)
	want := map[string]any{
		"password":           Redacted,
		"bindpass":           "",
		"bind_secret_id":     true,
		"token":              nil,
		"credentials":        Redacted,
		"token_ttl":          float64(3600),
		"secret_number":      Redacted,
		"connection_url":     map[string]any{"inline_credentials": true, "note": "value withheld: it may contain a credential", "scheme": "postgresql", "host": "db:5432"},
		"templated_url":      "postgresql://{{username}}:{{password}}@db:5432/x",
		"pem":                "[REDACTED: private key]",
		"certificate":        "[PEM data omitted]",
		"note":               "token is " + Redacted + " here",
		"nested":             []any{map[string]any{"client_secret": Redacted, "name": "ok"}},
		"allowed_parameters": "plain",
	}
	if !reflect.DeepEqual(got, want) {
		for k := range want {
			if !reflect.DeepEqual(got[k], want[k]) {
				t.Errorf("%s: got %#v, want %#v", k, got[k], want[k])
			}
		}
	}
	if in["password"] != "hunter2" {
		t.Errorf("Sanitize must not modify its input")
	}
	if SanitizeMap(nil) != nil {
		t.Errorf("SanitizeMap(nil) must stay nil")
	}
}

func TestHashName(t *testing.T) {
	h := HashName("payments-db")
	if h != HashName("payments-db") || h == HashName("payments-db2") {
		t.Errorf("hash must be stable and name-specific")
	}
	if !strings.HasPrefix(h, "sha256-") || len(h) != len("sha256-")+12 {
		t.Errorf("unexpected hash format %q", h)
	}
	p := HashPath("team/app/db")
	if strings.Count(p, "/") != 2 || strings.Contains(p, "team") || !strings.HasPrefix(p, HashName("team")+"/") {
		t.Errorf("HashPath must hash each segment and keep the structure: %q", p)
	}
}

// leakyConnectionStrings are the shapes from the security review, plus a few
// more. The password in each is the text LEAK (possibly with extra
// characters); none of it may survive.
var leakyConnectionStrings = []string{
	"postgresql://app:LEAK@db:5432/x",
	"root:LEAK@tcp(db:3306)/",
	"server=db;user id=sa;password=LEAK;",
	"server=db;uid=sa;pwd=LEAK",
	"server=db;uid=sa;pw=LEAK",
	"host=db user=x password=LEAK",
	"postgres://host/db?user=x&password=LEAK",
	"postgres://host/db?sslmode=disable&something_odd=LEAK",
	"sa/LEAK@host:1521/SVC",
	"sa/LEAK",
	"postgres://u:LE/AK@host",
	"postgres://u:LE@AK@host",
	"postgres://u:LEAK@host/db?opt=a@b",
	"mongodb://admin:LEAK@m1:27017,m2:27017/admin?replicaSet=rs0",
	"amqp://guest:LEAK@rabbit:5672/",
	"https://LEAK@elastic:9200",
	"LEAK@host",
	"sqlserver://sa:LEAK@db:1433?database=master",
	"postgres://u:{{password}}x:LEAK@host/db",
}

func TestConnectionValueNeverKeepsInlineCredentials(t *testing.T) {
	for _, in := range leakyConnectionStrings {
		got := ConnectionValue(in)
		rendered := fmt.Sprintf("%v", got)
		if strings.Contains(rendered, "LEAK") || strings.Contains(rendered, "LE/AK") || strings.Contains(rendered, "LE@AK") ||
			strings.Contains(rendered, "AK@") || strings.Contains(rendered, ":LE") {
			t.Errorf("ConnectionValue(%q) leaked: %v", in, rendered)
		}
		if strings.Contains(in, "{{password}}") {
			continue
		}
		m, ok := got.(map[string]any)
		if !ok || m["inline_credentials"] != true {
			t.Errorf("ConnectionValue(%q) = %v, want an object with inline_credentials: true", in, got)
		}
	}
	// Through Sanitize, for every connection-like field name.
	for _, field := range []string{"connection_url", "connection_uri", "CONNECTION_URL", "dsn", "connection_string", "db_connection_url", "connection_urls"} {
		for _, in := range leakyConnectionStrings {
			out := fmt.Sprintf("%v", Sanitize(map[string]any{"wrapper": map[string]any{field: in}, "list": map[string]any{field: []any{in}}}))
			if strings.Contains(out, "LEAK") {
				t.Errorf("Sanitize leaked %q through field %q: %s", in, field, out)
			}
		}
	}
}

func TestConnectionValueKeepsSafeValues(t *testing.T) {
	for _, in := range []string{
		"postgresql://{{username}}:{{password}}@db:5432/app?sslmode=disable",
		"{{username}}:{{password}}@tcp(db:3306)/",
		"server=db;user id={{username}};password={{password}};",
		"postgres://db.example.com:5432/app?sslmode=verify-full",
		"https://vault.example.com:8200",
		"amqp://rabbit:5672",
		"db.example.com:1521",
		"host=db port=5432 dbname=app sslmode=disable",
		"server=db;user id=sa;database=master",
		"",
	} {
		if got := ConnectionValue(in); got != in {
			t.Errorf("ConnectionValue(%q) = %v, want it unchanged", in, got)
		}
	}
	// Scheme and host are reported where that is safe.
	got := ConnectionValue("root:hunter2@tcp(db:3306)/").(map[string]any)
	if got["host"] != "db:3306" || got["transport"] != "tcp" {
		t.Errorf("host not extracted: %v", got)
	}
	got = ConnectionValue("postgres://u:hunter2@db.example.com:5432/app").(map[string]any)
	if got["host"] != "db.example.com:5432" || got["scheme"] != "postgres" {
		t.Errorf("scheme and host not extracted: %v", got)
	}
}

// TestRedactStringSecondLayer covers the value-based scrubbing that applies
// to every stored string, whatever the field is called.
func TestRedactStringSecondLayer(t *testing.T) {
	leaky := append([]string{
		"CREATE USER 'x'@'%' IDENTIFIED BY 'LEAK';",
		"ALTER USER \"{{name}}\" WITH PASSWORD 'LEAK'",
		"ALTER USER x IDENTIFIED WITH mysql_native_password BY 'LEAK'",
		"SET PASSWORD = 'LEAK'",
		"ALTER LOGIN [x] WITH PASSWORD=LEAK",
		`{"db":"admin","pwd":"x","password": "LEAK"}`,
		"mounted with password=LEAK for the batch job",
		"see https://svc:LEAK@internal.example.com/x",
		"header Authorization token=LEAK",
	}, leakyConnectionStrings[:9]...)
	for _, in := range leaky {
		if in == "sa/LEAK@host:1521/SVC" || in == "postgres://host/db?sslmode=disable&something_odd=LEAK" || in == "server=db;uid=sa;pw=LEAK" {
			// Shapes that only the connection-field handling can catch.
			continue
		}
		if got := RedactString(in); strings.Contains(got, "LEAK") {
			t.Errorf("RedactString(%q) = %q", in, got)
		}
	}
	for _, in := range []string{
		"CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
		"ALTER USER '{{name}}'@'%' IDENTIFIED BY '{{password}}';",
		"postgresql://{{username}}:{{password}}@db:5432/app",
		"server=db;password={{password}};",
		"An ordinary description: payments team, see runbook at https://wiki.example.com/x",
		"user@example.com",
		"10:30 meeting notes",
	} {
		if got := RedactString(in); got != in {
			t.Errorf("RedactString(%q) changed a harmless value to %q", in, got)
		}
	}
}

func TestStatementFieldsAreScrubbed(t *testing.T) {
	in := map[string]any{
		"creation_statements":                []any{"CREATE ROLE \"{{name}}\" PASSWORD '{{password}}'", "ALTER ROLE admin PASSWORD 'LEAK'"},
		"root_credentials_rotate_statements": []any{"ALTER USER root IDENTIFIED BY 'LEAK'"},
		"rotation_statements":                "ALTER USER x IDENTIFIED BY \"LEAK\"",
	}
	out := fmt.Sprintf("%v", Sanitize(in))
	if strings.Contains(out, "LEAK") {
		t.Errorf("statement literal leaked: %s", out)
	}
	if !strings.Contains(out, "{{password}}") {
		t.Errorf("the template placeholder must be kept: %s", out)
	}
}

func TestExtendedSensitiveNames(t *testing.T) {
	for _, name := range []string{"key", "pin", "user_pin", "pass", "pwd", "authorization", "headers", "request_headers",
		"service_account_json", "seed", "psk", "signing_key", "api-key"} {
		if !IsSensitiveName(name) {
			t.Errorf("%q must be treated as sensitive", name)
		}
	}
	for _, name := range []string{"pinned_version", "keys", "key_type", "key_bits", "key_usage", "public_key", "passthrough_request_headers",
		"allowed_response_headers", "audit_non_hmac_request_keys", "compass", "seeded", "key_name", "allowed_headers"} {
		if IsSensitiveName(name) {
			t.Errorf("%q must not be treated as sensitive", name)
		}
	}
}

func TestRedactStringLeavesProseAlone(t *testing.T) {
	for _, in := range []string{
		"Password policies exist and must be recreated; the password must be supplied again.",
		"The token type is service; secret IDs are never read.",
		"identified by the accessor auth_userpass_1234abcd",
	} {
		if got := RedactString(in); got != in {
			t.Errorf("RedactString changed prose %q to %q", in, got)
		}
	}
}

// TestScrubReportCoversEveryStringField plants a secret-shaped value in
// every string of a report by reflection, so that a field added later is
// covered without anyone having to remember it.
func TestScrubReportCoversEveryStringField(t *testing.T) {
	const planted = "see postgres://svc:LEAK@db/x and password=LEAK"
	const composed = "token hvs.LEAKabcdefghijklmnopqrstuvwxyz and s.LEAKefghijklmnopqrstuvwx"
	rep := &Report{
		Cluster: Cluster{
			AuditDevices:    []AuditDevice{{Description: planted, Options: map[string]any{"file_path": planted, "nested": []any{planted, map[string]any{"deep": planted}}}}},
			SanitizedConfig: map[string]any{"x": planted},
		},
		Namespaces: []*Namespace{{
			Path:         "ns",
			Info:         map[string]any{"note": planted},
			SecretMounts: []*Mount{{Description: planted, Options: map[string]any{"o": planted}, Detail: &Detail{Notes: []string{planted}, Config: map[string]any{"c": planted}}}},
			Policies:     []Policy{{Name: "p", Body: planted}},
		}},
		// Findings, summary and coverage are text the tool composes from
		// data that is already scrubbed; they get the narrower net of
		// RedactComposed, which must still remove anything token-shaped.
		Findings: []Finding{{Title: composed, Detail: composed, Recommendation: composed, Evidence: []string{composed}}},
		Coverage: Coverage{NotCollected: []string{composed}, Collectors: []CoverageEntry{{Reasons: []string{composed}, Notes: []string{composed}, Limits: []string{composed}}}},
	}
	ScrubReport(rep)
	out, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "LEAK") {
		t.Errorf("ScrubReport left a planted secret in the report: %s", out)
	}
	if !strings.Contains(string(out), "REDACTED") {
		t.Errorf("expected redaction markers in %s", out)
	}
}

func TestAuditOptionsAllowList(t *testing.T) {
	got := auditOptions(map[string]any{"file_path": "/var/log/audit.log", "hmac_accessor": "true", "custom_webhook": "https://hooks.example.com/LEAK", "password": "LEAK"})
	if got["file_path"] != "/var/log/audit.log" || got["hmac_accessor"] != "true" {
		t.Errorf("allow-listed options must be kept: %v", got)
	}
	if got["custom_webhook"] != notStored || got["password"] != notStored {
		t.Errorf("options that are not allow-listed must not be stored: %v", got)
	}
}

func TestRedactPolicyBody(t *testing.T) {
	body := `path "secret/data/app" {
  capabilities = ["create", "update"]
  allowed_parameters = {
    "environment" = ["LEAK-prod", "LEAK-stage"]
    "anything"    = []
    "wild"        = ["*"]
  }
  denied_parameters = { "api_value" = ["LEAK-denied"] }
}`
	got := RedactPolicyBody(body)
	if strings.Contains(got, "LEAK") {
		t.Errorf("parameter values leaked: %s", got)
	}
	for _, want := range []string{`"environment"`, `"anything" = []`, `["*"]`, `capabilities = ["create", "update"]`, `"api_value"`} {
		if !strings.Contains(got, want) {
			t.Errorf("RedactPolicyBody removed %q: %s", want, got)
		}
	}
	jsonBody := `{"path":{"x/*":{"capabilities":["read"],"allowed_parameters":{"k":["LEAK"]}}}}`
	if got := RedactPolicyBody(jsonBody); strings.Contains(got, "LEAK") || !strings.Contains(got, `"capabilities":["read"]`) {
		t.Errorf("JSON policy: %s", got)
	}
}

// TestRedactPolicyBodyHostileShapes covers the shapes that defeated the
// earlier regular-expression version: braces and brackets inside strings and
// comments, nested values, the JSON form, upper case, and values that are
// not lists. In every case the planted value must be gone and the text
// after the block must still be present, or the block must be replaced as a
// whole.
func TestRedactPolicyBodyHostileShapes(t *testing.T) {
	shapes := map[string]string{
		"brace in string":       `allowed_parameters = { "p" = ["LEAK{x}"] }`,
		"closing brace string":  `allowed_parameters = { "p" = ["}", "LEAK"] }`,
		"bracket in string":     `allowed_parameters = { "p" = ["a]b", "LEAK"] }`,
		"comment with brace":    "allowed_parameters = {\n  # note }\n  \"p\" = [\"LEAK\"]\n}",
		"slash comment":         "allowed_parameters = {\n  // note ]\n  \"p\" = [\"LEAK\"]\n}",
		"block comment":         `allowed_parameters = { /* } */ "p" = ["LEAK"] }`,
		"nested value":          `allowed_parameters = { "p" = [{"a" = "LEAK"}, ["LEAK"]] }`,
		"json form":             `"allowed_parameters": {"p": ["LEAK"], "q": []}`,
		"upper case":            `ALLOWED_PARAMETERS = { "p" = ["LEAK"] }`,
		"mixed case denied":     `Denied_Parameters = { "p" = ["LEAK"] }`,
		"non-list value":        `allowed_parameters = { "p" = "LEAK" }`,
		"nested block value":    `allowed_parameters = { "p" = { "q" = ["LEAK"] } }`,
		"setting is a string":   `allowed_parameters = "LEAK"`,
		"setting is a list":     `allowed_parameters = ["LEAK", "LEAK2"]`,
		"setting is bare":       `allowed_parameters = LEAK`,
		"no separator":          `allowed_parameters { "p" = ["LEAK"] }`,
		"escaped quote":         `allowed_parameters = { "p" = ["a\"]", "LEAK"] }`,
		"unterminated block":    `allowed_parameters = { "p" = ["LEAK"]`,
		"unterminated string":   `allowed_parameters = { "p" = ["LEAK] }`,
		"comment before value":  "allowed_parameters = # why\n{ \"p\" = [\"LEAK\"] }",
		"bare parameter name":   `allowed_parameters = { p = ["LEAK"] }`,
		"value on several rows": "denied_parameters = {\n \"p\" = [\n  \"LEAK\",\n  \"LEAK\"\n ]\n}",
	}
	for name, block := range shapes {
		body := "path \"x/*\" {\n  capabilities = [\"update\"]\n  " + block + "\n}\npath \"after\" { capabilities = [\"read\"] }"
		got := RedactPolicyBody(body)
		if strings.Contains(got, "LEAK") {
			t.Errorf("%s: value leaked: %s", name, got)
		}
		if !strings.Contains(got, `capabilities = ["update"]`) {
			t.Errorf("%s: text before the block was lost: %s", name, got)
		}
		terminated := !strings.HasPrefix(name, "unterminated")
		if terminated && !strings.Contains(got, `path "after"`) {
			t.Errorf("%s: text after the block was lost: %s", name, got)
		}
	}
	// A keyword inside a comment or an ordinary string is not a setting.
	plain := "# allowed_parameters = { \"p\" = [\"kept\"] }\npath \"secret/allowed_parameters/x\" { capabilities = [\"read\"] }"
	if got := RedactPolicyBody(plain); got != plain {
		t.Errorf("text without a parameter setting was changed: %s", got)
	}
}

func TestNamespaceInfoKeepsOnlyMetadataKeys(t *testing.T) {
	got := namespaceInfo(map[string]any{"id": "abc", "locked": true, "custom_metadata": map[string]any{"owner": "LEAK@example.com", "contract": "LEAK-7781"}})
	out := fmt.Sprintf("%v", got)
	if strings.Contains(out, "LEAK") {
		t.Errorf("custom metadata values stored: %s", out)
	}
	if !reflect.DeepEqual(got["custom_metadata_keys"], []any{"contract", "owner"}) || got["locked"] != true {
		t.Errorf("unexpected namespace info: %v", got)
	}
}

func TestOrdinaryURLFieldsAreNotConnectionStrings(t *testing.T) {
	in := map[string]any{
		"allowed_uri_sans":   []any{"spiffe://lab.example.test/ns/*"},
		"oidc_discovery_url": "https://accounts.example.com/oauth/discovery/keys",
		"jwks_url":           "https://idp.example.com/.well-known/jwks.json",
		"kubernetes_host":    "https://kubernetes.default.svc:443",
	}
	if got := Sanitize(in); !reflect.DeepEqual(got, in) {
		t.Errorf("ordinary URL fields must be kept: %v", got)
	}
	// They still pass through the value-based scrubbing.
	got := Sanitize(map[string]any{"jwks_url": "https://user:LEAK@idp.example.com/jwks"}).(map[string]any)
	if strings.Contains(fmt.Sprint(got), "LEAK") {
		t.Errorf("a password in an ordinary URL must be scrubbed: %v", got)
	}
}

// TestPolicyParameterValuesKeptForPlanning pins which allowed_parameters
// values survive: those of an explicit list of token and role settings, in
// simple shapes only. Everything else keeps only the parameter name.
func TestPolicyParameterValuesKeptForPlanning(t *testing.T) {
	body := `path "auth/userpass/users/*" {
  allowed_parameters = {
    "password"       = []
    "token_policies" = ["default", "kv-self-service"]
    "token_ttl"      = ["1h", "8h"]
    "password_hint"  = ["Winter2026"]
    "data"           = ["LEAKvalue"]
    "ttl"            = ["LEAK value with spaces"]
    "policies"       = ["hvs.CAESIJabcdefghijklmnopqrstuvwxyz"]
  }
}`
	got := RedactPolicyBody(body)
	for _, want := range []string{`"password" = []`, `"token_policies" = ["default", "kv-self-service"]`, `"token_ttl" = ["1h", "8h"]`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, secret := range []string{"Winter2026", "LEAK", "CAESIJ"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q survived in:\n%s", secret, got)
		}
	}
	if again := RedactString(got); again != got {
		t.Errorf("the report-wide scrub changes the scrubbed policy body:\n%s\nbecame\n%s", got, again)
	}
}
