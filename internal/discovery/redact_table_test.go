package discovery

import (
	"strings"
	"testing"
)

// TestRedactionTable is the single place that pins both directions of value
// and name redaction: secrets that MUST be removed and planning data that
// MUST survive. The two lists pull in opposite directions, so a change that
// fixes one side has to keep the other side passing.
func TestRedactionTable(t *testing.T) {
	// Each entry is a value and the secret inside it that must not survive.
	mustRedact := []struct{ value, secret string }{
		{`Password=ab,cdef;Server=db`, "cdef"},
		{`password={p;ss}word;Server=db`, "ss}word"},
		{`CREATE USER x IDENTIFIED BY N'Sup3r'`, "Sup3r"},
		{`ALTER ROLE x PASSWORD E'Sup3r\'tail'`, "tail"},
		{`ALTER ROLE x PASSWORD $$Sup3rDollar$$`, "Sup3rDollar"},
		{`ALTER ROLE x PASSWORD $pw$Sup3rTagged$pw$`, "Sup3rTagged"},
		{`CREATE USER x IDENTIFIED BY 'it''sSecret'`, "sSecret"},
		{`CREATE USER x IDENTIFIED BY 'a\'bSecret'`, "bSecret"},
		{`password="a\"bSecret"`, "bSecret"},
		{`password: hunter2value`, "hunter2value"},
		{`client_secret: abcdefgh`, "abcdefgh"},
		{`pw=shortpw1`, "shortpw1"},
		{`postgres://user:pass word@db:5432/x`, "word"},
		{`postgres://user:pass word@db:5432/x`, "pass"},
		{`https://ghp_abcdefghijklmnopqrstuvwxyz0123@host/repo`, "ghp_abcdefghijklmnopqrstuvwxyz0123"},
		{`{"password":["listSecret"]}`, "listSecret"},
		{`{"password": {"value": "nestedSecret"}}`, "nestedSecret"},
		{`mysql -pSecretFlag -h db`, "SecretFlag"},
		{`mysql --password SecretFlag2 -h db`, "SecretFlag2"},
		{`Authorization: Bearer abcdefghijklmnop`, "abcdefghijklmnop"},
		{`curl -H "X: Bearer abcdefghijklmnop"`, "abcdefghijklmnop"},
		{`jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl end`, "eyJzdWIiOiIxMjM0In0"},
		{`key AKIAIOSFODNN7EXAMPLE in use`, "AKIAIOSFODNN7EXAMPLE"},
		{"password = nbspSecret", "nbspSecret"},
		{"IDENTIFIED BY 'nbspSql'", "nbspSql"},
		{`token hvs.CAESIJabcdefghijklmnopqrstuvwxyz`, "CAESIJabcdefghijklmnopqrstuvwxyz"},
		{`token s.abcdefghijklmnopqrstuvwx`, "abcdefghijklmnopqrstuvwx"},
		{`token s.abcdefghijklmnopqrstuvwx.AbCdE`, "abcdefghijklmnopqrstuvwx"},
		{`token s.abcdefghijklmnopqrstuvwx.`, "abcdefghijklmnopqrstuvwx"},
		{`root:rootpw@tcp(db:3306)/`, "rootpw"},
		{`postgres://user:p@ss/w@db/x`, "ss/w"},
		{`PGPASSWORD=envSecret psql`, "envSecret"},
		{`sslpassword=tlsSecret`, "tlsSecret"},
		{`SET PASSWORD FOR 'u'@'%' = 'setSecret'`, "setSecret"},
		{`SET PASSWORD = PASSWORD('fnSecret')`, "fnSecret"},
		// Keys that end in a credential keyword, in the forms configuration
		// data uses. These keep the tightened key rule honest.
		{`{"client_secret": "jsonSecret"}`, "jsonSecret"},
		{`db_password_2=numberedSecret`, "numberedSecret"},
		{`X-Vault-Token: headerSecret`, "headerSecret"},
		{`secret_id=sidSecret`, "sidSecret"},
		{`aws_secret_access_key = awsSecretValue`, "awsSecretValue"},
		{`api_key: apiSecretValue`, "apiSecretValue"},
		{`token: tokSecretValue`, "tokSecretValue"},
		{`secret: plainSecretValue`, "plainSecretValue"},
		{`passwd: 'quotedSecret'`, "quotedSecret"},
		{`password=123456`, "123456"},
		{`pin=4711`, "4711"},
		{`password: "98765"`, "98765"},
		{`password: 12ab34`, "12ab34"},
		{`mysql -policySecret1 -h db`, "olicySecret1"},
		{`mysql -ppath=Secret2`, "Secret2"},
		// Long OpenBao tokens (batch tokens), also as the whole value.
		{`b.AAAAAQ` + strings.Repeat("Ab1_-xYz", 22), "AAAAAQAb1"},
		{`token b.AAAAAQ` + strings.Repeat("Ab1_-xYz", 22) + ` used`, "AAAAAQAb1"},
		{`AKIAIOSFODNN7EXAMPLE`, "AKIAIOSFODNN7EXAMPLE"},
		// SQL password forms.
		{`CREATE USER x IDENTIFIED BY VALUES 'S:hashSecret'`, "hashSecret"},
		{`CREATE USER x IDENTIFIED BY U&'uniSecret'`, "uniSecret"},
		{`ALTER USER x IDENTIFIED BY _utf8'charsetSecret'`, "charsetSecret"},
		{`ALTER ROLE x PASSWORD /* note */ 'commentSecret'`, "commentSecret"},
		{`create user x identified by bareSecret1 account unlock`, "bareSecret1"},
		{`ALTER ROLE x WITH PASSWORD bareSecret2 VALID UNTIL 'infinity'`, "bareSecret2"},
		{`SET PASSWORD bareSecret3`, "bareSecret3"},
	}
	for _, c := range mustRedact {
		got := RedactString(c.value)
		if strings.Contains(got, c.secret) {
			t.Errorf("MUST REDACT: %q still contains %q: %q", c.value, c.secret, got)
		}
	}

	// These values must come back unchanged.
	mustSurvive := []string{
		`https://b.internal-cluster-prod-eu-west-1.example.com:8200`,
		`https://s.abcdefghijklmnopqrstuvwxyz.example.com`,
		`r.abcdefghijklmnopqrstuvwx.example.com:8200`,
		`b.abcdefghijklmnopqrstuvwx-prod.internal`,
		`https://vault.example.com:8200/v1/auth/jwt`,
		`https://openbao.example.com:8200`,
		`postgres://{{username}}:{{password}}@db:5432/app`,
		`CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';`,
		`identified by the accessor of the mount`,
		`password policy for the payments team`,
		`kubernetes`, `8760h`, `default-lease-ttl`, `team-payments/`,
		`git@github.com:org/repo.git`,
		`https://git@example.com/repo`,
		`ldaps://ldap.example.com:636`,
		`cn=admin,dc=example,dc=com`,
		`2026-01-02T03:04:05.123456Z`,
		`550e8400-e29b-41d4-a716-446655440000`,
		`uid={{username}},ou=people,dc=example,dc=com`,
		`system:serviceaccount:default:app`,
		`bypass=true;spin=fast`,
		`rate limit 10 per second on path secret/`,
		// Plurals, longer words and names that merely contain a keyword are
		// not credential keys; numbers and count phrases are not credentials.
		`namespace root, mount apps/ (KV v2): secrets: 5, folders: 6, versions: 12`,
		`namespace root, mount kv-legacy/: secrets: 7`,
		`namespace team-payments, mount transit/ key "card-tokenization": type aes256-gcm96, 2 versions, not exportable`,
		`tokens: 14 service tokens, 2 batch tokens`,
		`passwords: rotated every 30 days`,
		`token_ttl: 3600`, `token_ttl=3600`, `secret_id_ttl=10m`, `password_policy=strong-policy`,
		`key_type: rsa-2048`, `tokenization: enabled`, `secretary: alice`, `credentialing=on`,
		`mount secret-store/: 3 roles`, `mount token/: kind auth`, `mount password-vault/ (KV v2): empty`,
		`secret: 5 versions, 2 destroyed`, `token: 3`, `pin: 4 digits required`,
		// Command-line long options that start with "p" are not the -p
		// password flag, and an empty value is not a secret.
		`bao token create -policy=bao-discovery -no-default-policy -ttl=4h -orphan`,
		`bao secrets enable -path=kv2 kv`, `vault write x -period=24h`,
		`allowed_parameters = { "password" = [] }`, `password=""`,
		// Segments of paths and of colon-separated identifiers are not
		// credential keys, and "-p" is a password flag only for a client
		// that has one.
		`{"path":{"auth/approle/role/ci/secret-id":{"capabilities":["update"]}}}`,
		`https://bao-token:8200`, `bao-token:8200`,
		`system:serviceaccount:vault-secret:app`,
		`repo:org/infra-token:ref:refs/heads/main`,
		`arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db`,
		`host -prod.example.com`, `-prod.example.com`,
		`ALTER USER x PASSWORD EXPIRE`,
		`ALTER ROLE "{{name}}" WITH PASSWORD '{{password}}';`,
		`https://s.` + strings.Repeat("a", 63) + `.example.com`,
	}
	for _, v := range mustSurvive {
		if got := RedactString(v); got != v {
			t.Errorf("MUST SURVIVE: %q became %q", v, got)
		}
	}

	sensitiveNames := []string{
		"secret_id", "token_id", "client_secret_id", "aws_secret_key_id", "accesskey", "bindpw",
		"root_pw", "cookie", "session", "session_token", "signature", "otp", "keytab", "password",
		"client_secret", "private_key", "hmac_key", "api_key", "secret_key", "access_key",
		"token_reviewer_jwt", "credentials", "authorization", "headers", "pin", "seed",
		"secret_name", "token_count", "password_length", "key",
	}
	for _, n := range sensitiveNames {
		if !IsSensitiveName(n) {
			t.Errorf("MUST REDACT: field name %q is not treated as sensitive", n)
		}
	}
	harmlessNames := []string{
		"key_size", "key_bits", "key_type", "allowed_user_key_lengths", "ext_key_usage_oids",
		"tls_key_file", "credential_config", "credential_type", "token_ttl", "token_max_ttl",
		"token_policies", "token_type", "secret_id_ttl", "secret_id_num_uses", "password_policy",
		"public_key", "key_usage", "hmac_accessor", "allowed_headers", "signature_bits",
		"jwt_supported_algs", "pinned_version", "passthrough_request_headers",
		"token_default_ttl", "access_token_ttl", "id_token_ttl", "subject_key_id",
		"authority_key_id", "revocation_signature_algorithm",
	}
	for _, n := range harmlessNames {
		if IsSensitiveName(n) {
			t.Errorf("MUST SURVIVE: field name %q is treated as sensitive", n)
		}
	}
}

// TestBoundedRedactionAdditions covers the policy-body and name-hashing
// parts of the four bounded redaction items.
func TestBoundedRedactionAdditions(t *testing.T) {
	// An escaped keyword is still a parameter keyword, in the scrubber and
	// in the analysis.
	escaped := "path \"auth/userpass/users/*\" {\n  capabilities = [\"update\"]\n  \"allowed_\\u0070arameters\" = { \"password\" = [\"Winter2026escaped\"] }\n}"
	if got := RedactPolicyBody(escaped); strings.Contains(got, "Winter2026escaped") {
		t.Errorf("escaped keyword bypassed the parameter scrubber: %s", got)
	}
	if a := AnalyzePolicy(escaped, nil); !a.UsesParameterRules {
		t.Errorf("escaped keyword not counted as a parameter constraint")
	}
	// A heredoc inside a parameter block replaces the block body.
	heredoc := "path \"x\" {\n  allowed_parameters = {\n    \"password\" = [<<EOT\nHeredocSecret1\nEOT\n]\n  }\n}"
	if got := RedactPolicyBody(heredoc); strings.Contains(got, "HeredocSecret1") {
		t.Errorf("heredoc value survived: %s", got)
	}
	// Planning values restored earlier stay readable.
	plain := `path "auth/token/create" { allowed_parameters = { "policies" = ["app-read"], "ttl" = ["1h"] } }`
	if got := RedactPolicyBody(plain); !strings.Contains(got, "app-read") || !strings.Contains(got, "1h") {
		t.Errorf("planning values were removed: %s", got)
	}

	// -redact-names: issuer and key references are hashed like item names.
	cfg := map[string]any{"issuer_ref": "root-2026", "key_id": "0f6b1c2d", "allowed_issuers": []any{"int-a", "*"}}
	hashConfigNames(cfg)
	if cfg["issuer_ref"] != HashName("root-2026") || cfg["key_id"] != HashName("0f6b1c2d") {
		t.Errorf("issuer_ref or key_id not hashed: %v", cfg)
	}
	if list := cfg["allowed_issuers"].([]any); list[0] != HashName("int-a") || list[1] != "*" {
		t.Errorf("allowed_issuers: %v", list)
	}
	keep := map[string]any{"issuer_ref": "default"}
	hashConfigNames(keep)
	if keep["issuer_ref"] != "default" {
		t.Errorf("the literal default must stay readable: %v", keep)
	}
}
