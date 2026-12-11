package discovery

import (
	"fmt"
	"strings"
	"testing"
)

// credentialWordRoutes returns the base cluster with mounts, keys, roles,
// users, policies and secrets whose names contain the words the value
// redaction looks for. Such names are ordinary in real clusters ("secret/",
// a transit key "card-tokenization", a role "api-key-reader").
func credentialWordRoutes() map[string]string {
	routes := baseRoutes()
	routes["|GET sys/mounts"] = `{"data":{
		"sys/":{"type":"system","accessor":"system_1"},
		"kv1/":{"type":"kv","accessor":"kv_1","options":{"version":"1"}},
		"secret/":{"type":"kv","accessor":"kv_2","options":{"version":"2"},"description":"team secrets: payments and billing"},
		"password-vault/":{"type":"kv","accessor":"kv_3","options":{"version":"2"}},
		"api-key/":{"type":"kv","accessor":"kv_4","options":{"version":"1"}},
		"token/":{"type":"transit","accessor":"transit_1"},
		"db/":{"type":"database","accessor":"db_1"},
		"totp/":{"type":"totp","accessor":"totp_1"}}}`
	for key, value := range routes {
		if strings.Contains(key, " kv2/") || strings.Contains(key, " transit/") {
			delete(routes, key)
			key = strings.Replace(strings.Replace(key, " kv2/", " secret/", 1), " transit/", " token/", 1)
			routes[key] = value
		}
	}
	routes["|LIST password-vault/detailed-metadata/"] = `{"data":{"keys":["db-password","token"],"key_info":{
		"db-password":{"current_version":2,"versions":{"1":{"deletion_time":"","destroyed":false},"2":{"deletion_time":"","destroyed":false}}},
		"token":{"current_version":1,"versions":{"1":{"deletion_time":"","destroyed":false}}}}}}`
	routes["|LIST api-key/"] = `{"data":{"keys":["secret","password"]}}`
	routes["|LIST token/keys"] = `{"data":{"keys":["card-tokenization","api-token","secret","signing-key","password"]}}`
	for _, name := range []string{"card-tokenization", "api-token", "secret", "signing-key", "password"} {
		routes["|GET token/keys/"+name] = `{"data":{"type":"aes256-gcm96","exportable":false,"derived":true,"keys":{"1":1,"2":2},"min_decryption_version":1}}`
	}
	routes["|LIST auth/approle/role"] = `{"data":{"keys":["secret-reader","token","api-key-reader"]}}`
	for _, name := range []string{"secret-reader", "token", "api-key-reader"} {
		routes["|GET auth/approle/role/"+name] = `{"data":{"bind_secret_id":true,"secret_id_ttl":3600,"token_policies":["password"],"secret_id_bound_cidrs":null}}`
	}
	routes["|LIST auth/userpass/users"] = `{"data":{"keys":["token","secret","password"]}}`
	routes["|LIST db/static-roles"] = `{"data":{"keys":["password","secret"]}}`
	routes["|GET db/static-roles/password"] = `{"data":{"username":"token","rotation_period":86400}}`
	routes["|GET db/static-roles/secret"] = `{"data":{"username":"secret","rotation_period":86400}}`
	routes["|LIST totp/keys"] = `{"data":{"keys":["token","otp","secret"]}}`
	routes["|LIST sys/policies/acl"] = `{"data":{"keys":["default","secret","token","password","root"]}}`
	for _, name := range []string{"secret", "token", "password"} {
		routes["|GET sys/policies/acl/"+name] = `{"data":{"name":"` + name + `","policy":"path \"secret/data/*\" { capabilities = [\"read\", \"sudo\"] }"}}`
	}
	routes["|LIST sys/quotas/rate-limit"] = `{"data":{"keys":["token","secret"]}}`
	routes["|GET sys/quotas/rate-limit/token"] = `{"data":{"name":"token","rate":100,"interval":1,"path":"secret/"}}`
	routes["|GET sys/quotas/rate-limit/secret"] = `{"data":{"name":"secret","rate":100,"interval":1,"path":"auth/approle/","role":"token"}}`
	return routes
}

// composedText returns every string of the report that the tool composed
// itself, labelled for error messages.
func composedText(rep *Report) map[string]string {
	out := map[string]string{}
	for _, f := range rep.Findings {
		out[f.ID+" title"] = f.Title
		out[f.ID+" detail"] = f.Detail
		out[f.ID+" recommendation"] = f.Recommendation
		for i, e := range f.Evidence {
			out[fmt.Sprintf("%s evidence %d", f.ID, i)] = e
		}
	}
	for _, c := range rep.Coverage.Collectors {
		for i, text := range append(append(append([]string{}, c.Reasons...), c.Notes...), c.Limits...) {
			out[fmt.Sprintf("coverage %s/%s/%s %d", c.Collector, c.Namespace, c.Mount, i)] = text
		}
	}
	for i, text := range rep.Coverage.NotCollected {
		out[fmt.Sprintf("not collected %d", i)] = text
	}
	out["aborted"] = rep.Coverage.Aborted
	for _, c := range rep.Summary.Categories {
		out["summary category"] += c.Category + " "
	}
	return out
}

// TestToolComposedTextIsNotRedacted is the regression test for findings
// that lost their content: the report-wide scrub applied the credential
// patterns to sentences the tool had written itself, so "secrets: 5,
// folders: 6" became "secrets: [REDACTED]" and a transit key named
// "card-tokenization" lost its properties.
func TestToolComposedTextIsNotRedacted(t *testing.T) {
	for _, redactNames := range []bool{false, true} {
		opts := defaultOptions()
		opts.RedactNames = redactNames
		rep, _ := runFake(t, credentialWordRoutes(), opts)
		for where, text := range composedText(rep) {
			if strings.Contains(text, "REDACTED") {
				t.Errorf("redact-names=%v: %s lost content: %q", redactNames, where, text)
			}
		}
		if redactNames {
			continue
		}
		// The evidence must still carry the facts, not merely lack a marker.
		evidence := func(id string) string { return strings.Join(findFinding(rep, id).Evidence, "\n") }
		for _, want := range []string{"mount secret/", "mount password-vault/", "mount api-key/"} {
			if !strings.Contains(evidence("KV-001")+evidence("KV-004"), want) {
				t.Errorf("KV evidence does not mention %q:\n%s\n%s", want, evidence("KV-001"), evidence("KV-004"))
			}
		}
		for _, line := range findFinding(rep, "KV-001").Evidence {
			if strings.Contains(line, "mount ") && !strings.ContainsAny(line[strings.Index(line, "mount "):], "0123456789") {
				t.Errorf("KV-001 line has no counts: %q", line)
			}
		}
		for _, key := range []string{"card-tokenization", "api-token", "secret", "signing-key", "password"} {
			found := false
			for _, line := range findFinding(rep, "TRANSIT-001").Evidence {
				if strings.Contains(line, `key "`+key+`"`) {
					found = true
					if !strings.Contains(line, "aes256-gcm96") {
						t.Errorf("TRANSIT-001 line for %q lost the key properties: %q", key, line)
					}
				}
			}
			if !found {
				t.Errorf("TRANSIT-001 does not list key %q", key)
			}
		}
	}
}

// TestComposedNetCannotMatchTheToolsVocabulary proves the property the
// narrower safety net relies on: it changes none of the text the tool
// composes for the base fixture and the credential-word fixture, and none
// of a list of awkward but legitimate phrases, while it still removes
// everything shaped like a token or a private key.
func TestComposedNetCannotMatchTheToolsVocabulary(t *testing.T) {
	for _, routes := range []map[string]string{baseRoutes(), credentialWordRoutes()} {
		rep, _ := runFake(t, routes, defaultOptions())
		for where, text := range composedText(rep) {
			if got := RedactComposed(text); got != text {
				t.Errorf("%s was changed by the safety net: %q became %q", where, text, got)
			}
		}
	}
	for _, text := range []string{
		"secrets: 5, folders: 6", `key "card-tokenization": aes256-gcm96`, "password: set by the operator",
		"token: service", "Authorization: header is audited", "user:pass@host style strings are withheld",
		"IDENTIFIED BY clauses are scrubbed", "mysql -p flag", "Bearer tokens are not read",
		"https://s.example.com:8200", "b.internal-cluster-prod-eu-west-1.example.com",
	} {
		if got := RedactComposed(text); got != text {
			t.Errorf("prose %q was changed to %q", text, got)
		}
	}
	for text, secret := range map[string]string{
		"token hvs.CAESIJabcdefghijklmnopqrstuvwxyz seen":                                   "CAESIJabcdefghijklmnopqrstuvwxyz",
		"token s.abcdefghijklmnopqrstuvwx seen":                                             "abcdefghijklmnopqrstuvwx",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl":                         "eyJzdWIiOiIxMjM0In0",
		"key AKIAIOSFODNN7EXAMPLE":                                                          "AKIAIOSFODNN7EXAMPLE",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIsecretmaterial\n-----END RSA PRIVATE KEY-----": "MIIsecretmaterial",
	} {
		if got := RedactComposed(text); strings.Contains(got, secret) {
			t.Errorf("the safety net left %q in %q", secret, got)
		}
	}
}

// TestFindingsQuoteScrubbedData checks the other half of the arrangement:
// because the composed text is no longer scrubbed with the value patterns,
// the data it quotes must already be scrubbed when the findings are built.
func TestFindingsQuoteScrubbedData(t *testing.T) {
	routes := baseRoutes()
	routes["|GET sys/mounts"] = strings.Replace(routes["|GET sys/mounts"], `"kv1/":{"type":"kv"`, `"kv1/":{"description":"legacy store password=LEAKdescription","type":"kv"`, 1)
	routes["|GET sys/audit"] = `{"data":{"file/":{"type":"file","description":"audit postgres://svc:LEAKaudit@db/x","options":{"file_path":"/var/log/audit.log"}}}}`
	rep, _ := runFake(t, routes, defaultOptions())
	if rep.Namespaces[0].SecretMounts == nil {
		t.Fatal("no mounts collected")
	}
	for where, text := range composedText(rep) {
		if strings.Contains(text, "LEAK") {
			t.Errorf("%s quotes unscrubbed server data: %q", where, text)
		}
	}
}
