package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// Redaction is a second line of defence. The first line is that the tool
// never requests a path that returns secret values (see endpoints.go). The
// functions in this file additionally scrub every server response before it
// is stored in the report, in case a server or plugin returns something
// sensitive on a configuration path.

// Redacted is the placeholder written in place of a removed value.
const Redacted = "[REDACTED]"

// sensitiveFragments are substrings that mark a field name as sensitive. The
// comparison is done on the lower-cased name.
var sensitiveFragments = []string{
	"password", "passwd", "passphrase", "bindpass",
	"secret", "token", "credential", "hmac", "jwt",
	"private_key", "privatekey", "apikey", "service_account_json",
}

// sensitiveWords mark a field name as sensitive when they are the whole name
// or one of its underscore-separated words: "pin" matches "pin" and
// "user_pin" but not "pinned_version".
var sensitiveWords = set("key", "pin", "pass", "pwd", "seed", "psk", "authorization", "headers")

// safeNames are field names that contain a sensitive fragment or word but
// are known to hold harmless configuration.
var safeNames = map[string]bool{
	"hmac_accessor":                true, // audit device option, "true" or "false"
	"audit_non_hmac_request_keys":  true, // names of request fields, not values
	"audit_non_hmac_response_keys": true,
	"service_tokens":               true, // token counter
	"token_bound_cidrs":            true,
	"secret_id_bound_cidrs":        true,
	"passthrough_request_headers":  true, // names of headers, not values
	"allowed_response_headers":     true,
	"allowed_headers":              true, // CORS header names
	"public_key":                   true,
	"key_usage":                    true,
	"ext_key_usage":                true,
}

// safeSuffixes mark field names that describe a sensitive thing without
// containing it, for example "token_ttl" or "password_policy".
var safeSuffixes = []string{
	"_ttl", "_period", "_num_uses", "_policy", "_policies", "_type", "_set",
	"_statements", "_pubkeys", "_algs", "_audiences", "_length", "_count",
	"_id", "_bits", "_name",
}

var (
	// urlPassword matches "scheme://user:" followed by everything up to the
	// last "@" of the same whitespace-free run. Being greedy matters: a
	// password may itself contain "@" or "/", and everything before the
	// last "@" has to be treated as password.
	urlPassword = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@]*):(\S*)@`)
	// barePassword matches "user:password@" without a scheme, as used by Go
	// MySQL data source names such as "root:pw@tcp(db:3306)/".
	barePassword = regexp.MustCompile(`(^|[\s"'=,;(])([^\s:/@"'=,;(]+):([^\s@]+)@`)
	// keyValuePassword matches "password=value" style settings in connection
	// strings and query strings ("pwd=", "sslpassword=", "token=" and so on).
	keyValuePassword = regexp.MustCompile(`(?i)(password|passwd|pwd|pass|secret|token|apikey|api_key|access_key|sig)(\s*=\s*)("[^"]*"|'[^']*'|[^;&\s,)]+)`)
	// jsonPassword matches "password": "value" inside a string that holds
	// JSON, for example a MongoDB statement.
	jsonPassword = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|secret|token)"\s*:\s*)"([^"]*)"`)
	// sqlPassword matches the literal that follows IDENTIFIED BY or PASSWORD
	// in an SQL statement. After PASSWORD only a quoted literal is matched
	// (the unquoted "PASSWORD=x" form is covered by keyValuePassword), so
	// that ordinary prose such as "password policy" is left alone.
	sqlPassword = regexp.MustCompile(`(?i)\b(IDENTIFIED\s+(?:WITH\s+\S+\s+)?(?:BY|AS)(?:\s+PASSWORD)?\s+|PASSWORD(?:\s*=\s*|\s+))()('(?:[^']|'')*'|"[^"]*")`)
	// sqlBarePassword matches an unquoted literal after IDENTIFIED BY (valid
	// in Oracle). To leave prose such as "identified by the accessor" alone,
	// it requires either upper-case keywords or a literal that ends the
	// statement or clause.
	sqlBarePassword = regexp.MustCompile(`\b(IDENTIFIED\s+(?:WITH\s+\S+\s+)?(?:BY|AS)\s+)([^\s;,)'"]+)()|(?i:\b(identified\s+by\s+)([^\s;,)'"]+)(\s*[;,)]|\s*$))`)
	// tokenShaped matches strings that look like Vault or OpenBao tokens.
	tokenShaped = regexp.MustCompile(`\b(hvs|hvb|hvr|s|b|r)\.[A-Za-z0-9_\-]{20,}`)
	// nameWords splits a field name into its words.
	nameWords = regexp.MustCompile(`[^a-z0-9]+`)
)

// IsSensitiveName reports whether a field name looks like it holds a secret.
func IsSensitiveName(name string) bool {
	n := strings.ToLower(name)
	if safeNames[n] {
		return false
	}
	for _, s := range safeSuffixes {
		if strings.HasSuffix(n, s) {
			return false
		}
	}
	for _, word := range nameWords.Split(n, -1) {
		if sensitiveWords[word] {
			return true
		}
	}
	for _, f := range sensitiveFragments {
		if strings.Contains(n, f) {
			return true
		}
	}
	return false
}

// isTemplate reports whether a value is a "{{...}}" placeholder (optionally
// quoted), which is configuration rather than a secret.
func isTemplate(v string) bool {
	v = strings.Trim(v, `"'`)
	return strings.HasPrefix(v, "{{") && strings.HasSuffix(v, "}}")
}

// RedactString scrubs secrets that can be recognised from a value alone. It
// is applied to every string that is stored in the report. The rules are:
//
//   - a private key PEM block replaces the whole value (all other PEM data is
//     dropped as well, for brevity);
//   - the literal after IDENTIFIED BY or PASSWORD in SQL text;
//   - "password=...", "pwd=...", "token=..." and similar key-value settings;
//   - "password": "..." inside embedded JSON;
//   - the password part of "scheme://user:password@host" and of
//     "user:password@host";
//   - token-shaped strings.
//
// Template placeholders such as {{password}} are left intact. The rules are
// deliberately greedy: when in doubt they remove more than necessary.
func RedactString(s string) string {
	if strings.Contains(s, "PRIVATE KEY-----") {
		return "[REDACTED: private key]"
	}
	if strings.Contains(s, "-----BEGIN ") {
		// Certificates and public keys are not secret, but they are bulky
		// and not needed for planning, so they are left out as well.
		return "[PEM data omitted]"
	}
	keep := func(v string) bool { return isTemplate(v) || strings.Contains(v, "REDACTED") }

	s = sqlPassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := sqlPassword.FindStringSubmatch(m)
		if keep(sub[3]) {
			return m
		}
		return sub[1] + sub[2] + Redacted
	})
	s = sqlBarePassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := sqlBarePassword.FindStringSubmatch(m)
		if sub[1] == "" {
			// The case-insensitive alternative matched.
			sub = sub[3:]
		}
		if keep(sub[2]) || strings.EqualFold(sub[2], "password") {
			return m
		}
		return sub[1] + Redacted + sub[3]
	})
	s = keyValuePassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := keyValuePassword.FindStringSubmatch(m)
		if keep(sub[3]) {
			return m
		}
		return sub[1] + sub[2] + Redacted
	})
	s = jsonPassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := jsonPassword.FindStringSubmatch(m)
		if keep(sub[2]) {
			return m
		}
		return sub[1] + `"` + Redacted + `"`
	})
	s = urlPassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := urlPassword.FindStringSubmatch(m)
		// "{{password}}@host" directly after the user name is a template.
		if strings.HasPrefix(sub[2], "{{") {
			if end := strings.Index(sub[2], "}}"); end >= 0 && (len(sub[2]) == end+2 || sub[2][end+2] == '@') {
				return m
			}
		}
		return sub[1] + ":REDACTED@"
	})
	s = barePassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := barePassword.FindStringSubmatch(m)
		if keep(sub[3]) || strings.HasPrefix(sub[3], "//") {
			return m
		}
		return sub[1] + sub[2] + ":REDACTED@"
	})
	return tokenShaped.ReplaceAllString(s, Redacted)
}

// Connection strings.
//
// Database connection URLs come in many shapes (URLs, Go MySQL data source
// names, key-value strings, Oracle "user/password@host"), and a password can
// sit almost anywhere in them. Pattern-based scrubbing cannot be trusted to
// find it in every shape, so connection strings are handled the other way
// round: a value is stored only when it is known to be free of credentials.

var (
	// credentialMarker finds words that suggest a credential is embedded.
	credentialMarker = regexp.MustCompile(`(?i)pass|pwd|secret|token|key|credential|sig=|auth`)
	// connectionScheme extracts the scheme of a URL-shaped value.
	connectionScheme = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.\-]*)://`)
	// connectionHost extracts "host", "host:port" or "driver(host:port)"
	// from the text that follows the last "@".
	connectionHost = regexp.MustCompile(`^(?:([a-z]+)\()?((?:[A-Za-z0-9.\-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]+)?)\)?(?:[/?#]|$)`)
)

// isConnectionField reports whether a field name denotes a connection
// string: "connection_url", "connection_uri", "connection_string" and
// "dsn", alone or as part of a longer name. Other URL-valued fields (an OIDC
// discovery URL, a PKI URI SAN) are not connection strings; they are covered
// by RedactString like every other string.
func isConnectionField(name string) bool {
	n := strings.ToLower(name)
	for _, fragment := range []string{"connection_url", "connection_uri", "connection_string", "connectionstring"} {
		if strings.Contains(n, fragment) {
			return true
		}
	}
	for _, word := range nameWords.Split(n, -1) {
		if word == "dsn" {
			return true
		}
	}
	return false
}

// harmlessConnectionKeys are the option names that may appear in a
// connection string that is stored unchanged. Any other option name causes
// the value to be withheld, because it cannot be shown to be harmless.
var harmlessConnectionKeys = set(
	"host", "hostaddr", "port", "server", "addr", "address", "data source", "datasource",
	"database", "dbname", "db", "initial catalog", "service_name", "sid",
	"user", "username", "uid", "user id",
	"sslmode", "ssl", "tls", "encrypt", "trustservercertificate", "sslrootcert",
	"connect_timeout", "timeout", "readtimeout", "writetimeout", "connection timeout",
	"dial timeout", "application_name", "app name", "charset", "collation", "parsetime",
	"loc", "replicaset", "retrywrites", "w", "search_path", "options", "protocol",
	"binary_parameters", "target_session_attrs", "multistatements", "schema",
)

// plainConnectionURL matches "scheme://host[:port][,host...][/path]" with an
// optional query, and nothing that could be a credential part.
var plainConnectionURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*://[A-Za-z0-9.\-_\[\]:,]*(/[A-Za-z0-9.\-_/]*)?(\?(.*))?$`)

// plainHost matches a bare "host" or "host:port".
var plainHost = regexp.MustCompile(`^[A-Za-z0-9.\-_]+(:[0-9]+)?$`)

// provablyCredentialFree reports whether a connection string has one of the
// few shapes that are known not to carry a credential: a bare host, a URL
// without a user part, or a key-value string, in each case with only
// well-known harmless option names.
func provablyCredentialFree(s string) bool {
	if strings.ContainsAny(s, "@") || credentialMarker.MatchString(s) {
		return false
	}
	options := s
	switch {
	case plainHost.MatchString(s):
		return true
	case strings.Contains(s, "://"):
		m := plainConnectionURL.FindStringSubmatch(s)
		if m == nil {
			return false
		}
		options = m[3]
	case !strings.Contains(s, "="):
		return false
	}
	for _, pair := range strings.FieldsFunc(options, func(r rune) bool { return r == '&' || r == ';' }) {
		// Space-separated "key=value key=value" strings (libpq style) are
		// split further, but only where a space cannot be part of a key
		// such as "user id".
		for _, kv := range splitKeyValues(pair) {
			key, _, found := strings.Cut(kv, "=")
			if !found || !harmlessConnectionKeys[strings.ToLower(strings.TrimSpace(key))] {
				return false
			}
		}
	}
	return true
}

// splitKeyValues splits "a=1 b=2" into its pairs. A segment without "="
// belongs to the key of the following pair ("user id=sa").
func splitKeyValues(s string) []string {
	var out []string
	pending := ""
	for _, field := range strings.Fields(s) {
		if pending != "" {
			field = pending + " " + field
			pending = ""
		}
		if !strings.Contains(field, "=") {
			pending = field
			continue
		}
		out = append(out, field)
	}
	if pending != "" {
		out = append(out, pending)
	}
	return out
}

// ConnectionValue decides what to store for a connection string.
//
// The value is kept (after RedactString, as a second layer) in two cases
// only: it uses the {{password}} template, which is how OpenBao expects the
// credential to be supplied, or it provably has no credential part (see
// provablyCredentialFree).
//
// In every other case the value is withheld and replaced by an object with
// "inline_credentials": true and, where they can be extracted without any
// risk of including part of a password, the scheme and the host. The host is
// only taken from the text after the last "@", and only when the value has
// no word that hints at a key-value credential; everything before the last
// "@" may be password and is never looked at. "inline_credentials" therefore
// means "a credential could not be ruled out", which is the safe reading.
func ConnectionValue(s string) any {
	if s == "" {
		return s
	}
	if strings.Contains(s, "{{password}}") || provablyCredentialFree(s) {
		return RedactString(s)
	}
	out := map[string]any{
		"inline_credentials": true,
		"note":               "value withheld: it may contain a credential",
	}
	if m := connectionScheme.FindStringSubmatch(s); m != nil {
		out["scheme"] = m[1]
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 && !credentialMarker.MatchString(s) {
		if m := connectionHost.FindStringSubmatch(s[at+1:]); m != nil {
			out["host"] = m[2]
			if m[1] != "" {
				out["transport"] = m[1]
			}
		}
	}
	return out
}

// Sanitize returns a deep copy of v in which
//
//   - the value of every sensitive field name is replaced by the Redacted
//     placeholder (booleans, nulls and empty values are kept, because "is a
//     password set" style flags and unset options are useful and reveal
//     nothing),
//   - connection strings are reduced by ConnectionValue, and
//   - every other string has been passed through RedactString.
func Sanitize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			switch {
			case isConnectionField(k):
				out[k] = sanitizeConnection(val)
			case IsSensitiveName(k) && !harmless(val):
				out[k] = Redacted
			default:
				out[k] = Sanitize(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = Sanitize(val)
		}
		return out
	case string:
		return RedactString(t)
	default:
		return v
	}
}

// sanitizeConnection applies ConnectionValue to a string or to every string
// of a list, and falls back to Sanitize for other shapes.
func sanitizeConnection(v any) any {
	switch t := v.(type) {
	case string:
		return ConnectionValue(t)
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = sanitizeConnection(val)
		}
		return out
	default:
		return Sanitize(v)
	}
}

// SanitizeMap is Sanitize for the common case of a JSON object. A nil map
// stays nil.
func SanitizeMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	return Sanitize(m).(map[string]any)
}

// harmless reports whether a value cannot carry a secret: nil, a boolean, or
// an empty string, list or object.
func harmless(v any) bool {
	switch t := v.(type) {
	case nil, bool:
		return true
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

// HashName returns a stable, non-reversible stand-in for a name: the first
// 12 hexadecimal digits of its SHA-256 hash. The hash is unsalted on purpose,
// so that the customer, who knows the real names, can recompute the hash of a
// name and find it in the report, and so that two runs can be compared. The
// consequence is that guessable names can be confirmed by anyone who guesses
// them; the documentation states this trade-off.
func HashName(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "sha256-" + hex.EncodeToString(sum[:])[:12]
}

// HashPath hashes every segment of a slash-separated path separately, which
// hides the names while preserving the folder structure.
func HashPath(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if p != "" {
			parts[i] = HashName(p)
		}
	}
	return strings.Join(parts, "/")
}
