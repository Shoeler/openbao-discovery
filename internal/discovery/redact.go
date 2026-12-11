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
	"password", "passwd", "passphrase", "bindpass", "bindpw",
	"secret", "token", "credential", "hmac", "jwt",
	"private_key", "privatekey", "apikey", "accesskey", "service_account_json",
	"cookie", "session", "signature", "keytab",
}

// sensitiveWords mark a field name as sensitive when they are the whole name
// or one of its underscore-separated words: "pin" matches "pin" and
// "user_pin" but not "pinned_version".
var sensitiveWords = set("key", "pin", "pass", "pwd", "pw", "seed", "psk", "otp", "authorization", "headers")

// safeNames is the complete list of field names that contain a sensitive
// fragment or word but are known to hold harmless configuration. The
// exemption is by exact name only. An earlier version exempted whole
// suffixes such as "_id" or "_name", which let names like "secret_id" and
// "token_id" through; a name that is not on this list is redacted, and the
// cost of that is at worst a missing setting in the report.
var safeNames = set(
	// Token settings of auth roles and mounts.
	"token_ttl", "token_max_ttl", "token_explicit_max_ttl", "token_period", "token_num_uses",
	"token_policies", "token_type", "token_bound_cidrs", "token_no_default_policy",
	"token_strictly_bind_ip", "token_reviewer_jwt_set", "service_tokens", "identity_token_key",
	"allow_token_displayname", "token_default_ttl", "access_token_ttl", "id_token_ttl",
	// AppRole.
	"secret_id_ttl", "secret_id_num_uses", "secret_id_bound_cidrs", "bind_secret_id", "local_secret_ids",
	// Database and LDAP engines.
	"password_policy", "password_authentication", "credential_type", "credential_config",
	"root_credentials_rotate_statements",
	// JWT and OIDC.
	"jwt_validation_pubkeys", "jwt_supported_algs",
	// Keys: types, sizes, usages, names, identifiers and file paths, never
	// key material.
	"key_type", "key_bits", "key_size", "key_usage", "ext_key_usage", "ext_key_usage_oids",
	"key_name", "key_id", "key_ref", "key_id_format", "public_key", "allowed_user_key_lengths",
	"allow_user_key_ids", "tls_key_file", "current_key_id", "previous_key_id", "imported_key",
	"generate_signing_key", "signature_bits", "signature_algorithm",
	"revocation_signature_algorithm", "subject_key_id", "authority_key_id",
	// Audit and mount settings that hold names of fields or headers, or
	// plain flags.
	"hmac_accessor", "audit_non_hmac_request_keys", "audit_non_hmac_response_keys",
	"passthrough_request_headers", "allowed_response_headers", "allowed_headers",
)

var (
	// nameWords splits a field name into its words.
	nameWords = regexp.MustCompile(`[^a-z0-9]+`)

	// ws is whitespace including the non-breaking space, which Go's \s does
	// not cover.
	ws = `[\s\x{00A0}]`

	// keyedSecret finds a credential key followed by "=" or ":", in
	// connection strings, query strings, YAML, JSON and command lines:
	// password=..., "password": ..., client_secret: ..., PGPASSWORD=...,
	// pw=..., Authorization: .... Group 1 is the key, without quotes.
	//
	// The key is the whole run of name characters before the separator, and
	// it has to END in a singular credential keyword: "password",
	// "db_password", "sslpassword", "PGPASSWORD" and "client_secret" are
	// keys; "secrets", "tokens", "card-tokenization", "token_ttl" and
	// "password_policy" are not. A keyword may be followed only by "_id",
	// "_key" or "_value" and by a number ("secret_id", "db_password_2").
	// The short words in the second alternative count only as a whole word,
	// so that "bypass=" and "spin=" are left alone. Without this rule the
	// pattern removed ordinary text such as "secrets: 5" and the properties
	// of a transit key named "card-tokenization".
	keyedSecret = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.\-])((?:[A-Za-z0-9_.\-]*(?:password|passwd|passphrase|secret|token|apikey|api[_\-]key|access[_\-]?key|private[_\-]?key|credentials?|authorization|bindpw)|(?:[A-Za-z0-9_.\-]*[_.\-])?(?:pwd|pass|pw|sig|psk|pin|otp))(?:[_\-](?:id|key|value))?(?:[_\-]?[0-9]+)?)["']?` + ws + `*[=:]` + ws + `*`)
	// countPhrase matches a value that is a number, optionally followed by
	// plain words: "5", "12 secrets, 3 folders", "3600 seconds". After a
	// key and ": " such a value is a count or a setting, not a credential.
	countPhrase = regexp.MustCompile(`^[0-9]+(?:[.,][0-9]+)*(?:[ ,;()]+[A-Za-z0-9.,;()\- ]*)?$`)
	// sqlSecret finds the SQL keywords after which a password literal
	// follows. After PASSWORD without "=" only a quoted literal is treated
	// as a password (see sqlQuoted), so that prose such as "password policy"
	// is left alone.
	sqlSecret = regexp.MustCompile(`(?i)\b(IDENTIFIED` + ws + `+(?:WITH` + ws + `+\S+` + ws + `+)?(?:BY|AS)(?:` + ws + `+(?:PASSWORD|VALUES))?` + ws + `+|PASSWORD` + ws + `*\(` + ws + `*|PASSWORD` + ws + `+FOR` + ws + `+\S+` + ws + `*=` + ws + `*|PASSWORD` + ws + `+)`)
	// sqlBarePassword matches an unquoted literal after IDENTIFIED BY (valid
	// in Oracle). To leave prose such as "identified by the accessor" alone,
	// it requires either upper-case keywords or a literal that ends the
	// statement or clause.
	sqlBarePassword = regexp.MustCompile(`\b(IDENTIFIED\s+(?:WITH\s+\S+\s+)?(?:BY|AS)\s+)([^\s;,)'"$\[]+)()|(?i:\b(identified\s+by\s+)([^\s;,)'"$\[]+)(\s*[;,)]|\s*$))`)
	// urlUserinfo finds "scheme://" followed by a user part.
	urlUserinfo = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://`)
	// barePassword matches "user:password@" without a scheme, as used by Go
	// MySQL data source names such as "root:pw@tcp(db:3306)/".
	barePassword = regexp.MustCompile(`(^|[\s"'=,;(])([^\s:/@"'=,;(]+):([^\s@]+)@`)
	// bearer matches the credential of an HTTP Authorization scheme.
	bearer = regexp.MustCompile(`(?i)\b(Bearer|Basic)` + ws + `+[A-Za-z0-9._~+/=\-]{8,}`)
	// jwtShaped matches a JSON Web Token: three base64url parts, the first
	// of which starts with the encoding of '{"'.
	jwtShaped = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*`)
	// awsAccessKey matches AWS access key IDs.
	awsAccessKey = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	// passwordFlag matches the password flag of command lines such as
	// "mysql -pSecret" and "--password Secret".
	passwordFlag = regexp.MustCompile(`(^|` + ws + `)(-p|--password` + ws + `+)([^\s\x{00A0}\-][^\s\x{00A0}]*)`)
	// longOptionAfterP lists single-dash long options that start with "p",
	// as the bao and vault command lines write them ("-policy=x",
	// "-path=y"). passwordFlag would otherwise read "-policy=bao-discovery"
	// as the flag -p with the password "olicy=bao-discovery". The list is
	// explicit and each entry must be followed by "=" or end the word, so a
	// password that merely starts with one of these letters is still
	// removed.
	longOptionAfterP = regexp.MustCompile(`^(?:olicy|ath|ort|eriod|lugin|lugin-name|lugin-version|rofile|refix|arallel|assthrough-request-headers|olicies)(?:=|$)`)
	// passwordClient matches the command-line clients that take a password
	// as "-p<password>".
	passwordClient = regexp.MustCompile(`(?i)\b(?:mysql|mysqldump|mysqladmin|mysqlsh|mariadb|mariadb-dump|mariadb-admin|sshpass)\b`)
	// longToken matches the long token form of OpenBao, in particular batch
	// tokens ("b." followed by 170 to 190 characters). 64 characters are
	// required because a DNS label cannot be longer than 63, so a host
	// name that starts with "s.", "b." or "r." never matches.
	longToken = regexp.MustCompile(`\b[sbr]\.[A-Za-z0-9_\-]{64,}`)
	// sqlStatement finds the start of a statement that can set a password.
	sqlStatement = regexp.MustCompile(`(?i)(?:^|;)\s*(?:CREATE|ALTER|SET)\b`)
	// sqlNotAPassword lists the keywords that can follow PASSWORD in such a
	// statement without being a password.
	sqlNotAPassword = regexp.MustCompile(`(?i)^(?:NULL|EXPIRE|EXPIRED|HISTORY|REUSE|REQUIRE|POLICY|VALUES|PASSWORD|DEFAULT|FOR|BY|AS|WITH|VALID|LOCK_TIME)$`)
	// prefixedToken matches current Vault and OpenBao tokens.
	prefixedToken = regexp.MustCompile(`\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_\-]{20,}`)
	// legacyToken matches the older token format: "s.", "b." or "r."
	// followed by exactly 24 letters and digits, optionally followed by a
	// namespace suffix. What follows is checked in code, because a host
	// name such as "b.internalclusterprodeuwest1x.example.com" has the same
	// beginning.
	legacyToken = regexp.MustCompile(`\b[sbr]\.[A-Za-z0-9]{24}`)
	namespaceID = regexp.MustCompile(`^\.[A-Za-z0-9]{5,6}(?:[^A-Za-z0-9.\-]|$)`)
)

// IsSensitiveName reports whether a field name looks like it holds a secret.
func IsSensitiveName(name string) bool {
	n := strings.ToLower(name)
	if safeNames[n] {
		return false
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

// keepValue reports whether the text at the start of rest is a "{{...}}"
// template placeholder or an earlier redaction marker, and how long it is.
// Such values are configuration, not secrets, and are left as they are.
func keepValue(rest string) (int, bool) {
	trimmed := strings.TrimLeft(rest, `"'`)
	lead := len(rest) - len(trimmed)
	if strings.HasPrefix(trimmed, "{{") {
		if end := strings.Index(trimmed, "}}"); end >= 0 {
			n := lead + end + 2
			if n < len(rest) && (rest[n] == '"' || rest[n] == '\'') && lead > 0 {
				n++
			}
			return n, true
		}
	}
	for _, marker := range []string{Redacted, "[REDACTED", "REDACTED@"} {
		if strings.HasPrefix(trimmed, marker) {
			return lead + len(marker), true
		}
	}
	return 0, false
}

// endOfLine returns the length of rest up to, not including, its first line
// break.
func endOfLine(rest string) int {
	if i := strings.IndexAny(rest, "\r\n"); i >= 0 {
		return i
	}
	return len(rest)
}

// quotedLen returns the length of the quoted literal at the start of rest,
// including its quotes, and whether rest starts with one. It understands
// single, double and backtick quotes, the SQL prefixes N'..', E'..', B'..'
// and X'..', PostgreSQL dollar quoting ($$..$$ and $tag$..$tag$), backslash
// escapes and doubled quotes. A literal without a closing quote extends to
// the end of the line, so that a parsing surprise removes more, not less.
func quotedLen(rest string) (int, bool) {
	start := 0
	if len(rest) >= 2 && strings.ContainsRune("NnEeBbXx", rune(rest[0])) && rest[1] == '\'' {
		start = 1
	}
	if start >= len(rest) {
		return 0, false
	}
	if rest[start] == '$' {
		if end := strings.IndexByte(rest[start+1:], '$'); end >= 0 && !strings.ContainsAny(rest[start+1:start+1+end], " \t\r\n'\"") {
			tag := rest[start : start+end+2]
			if closing := strings.Index(rest[start+len(tag):], tag); closing >= 0 {
				return start + len(tag) + closing + len(tag), true
			}
			return len(rest), true
		}
		return 0, false
	}
	quote := rest[start]
	if quote != '\'' && quote != '"' && quote != '`' {
		return 0, false
	}
	for i := start + 1; i < len(rest); i++ {
		switch {
		case rest[i] == '\\' && i+1 < len(rest):
			i++
		case rest[i] == quote:
			if i+1 < len(rest) && rest[i+1] == quote {
				i++ // a doubled quote is an escaped quote
				continue
			}
			return i + 1, true
		case rest[i] == '\n' || rest[i] == '\r':
			return i, true
		}
	}
	return len(rest), true
}

// sqlLiteralPrefixLen returns the length of what may stand between an SQL
// password keyword and its quoted literal: block comments, white space, and
// a Unicode ("U&") or character-set ("_utf8") prefix directly before the
// quote. It returns 0 when no quote follows.
func sqlLiteralPrefixLen(rest string) int {
	i := 0
	for i < len(rest) {
		switch {
		case strings.HasPrefix(rest[i:], "/*"):
			end := strings.Index(rest[i+2:], "*/")
			if end < 0 {
				return 0
			}
			i += end + 4
		case rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\n' || rest[i] == '\r':
			i++
		default:
			j := i
			if strings.HasPrefix(rest[j:], "U&") || strings.HasPrefix(rest[j:], "u&") {
				j += 2
			} else if rest[j] == '_' {
				j++
				for j < len(rest) && (rest[j] >= 'a' && rest[j] <= 'z' || rest[j] >= 'A' && rest[j] <= 'Z' || rest[j] >= '0' && rest[j] <= '9') {
					j++
				}
			}
			if j < len(rest) && (rest[j] == '\'' || rest[j] == '"') && (j > i || i > 0) {
				return j
			}
			return 0
		}
	}
	return 0
}

// bracketLen returns the length of the bracketed value ("[...]" or "{...}")
// at the start of rest, honouring nested brackets and quoted strings. A
// value that is not closed extends to the end of the line.
func bracketLen(rest string) int {
	depth := 0
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '"', '\'':
			n, _ := quotedLen(rest[i:])
			i += n - 1
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '\n', '\r':
			return i
		}
	}
	return len(rest)
}

// secretValueLen returns how much of rest, which follows a credential-like
// key and its separator, is the value to remove: a quoted literal up to its
// closing quote, a bracketed value up to its closing bracket, and otherwise
// everything up to the end of the line. Going to the end of the line is
// deliberate: an unquoted password may contain commas, semicolons, braces
// and spaces, so no shorter end can be trusted.
func secretValueLen(rest string) int {
	if n, ok := quotedLen(rest); ok {
		return n
	}
	if strings.HasPrefix(rest, "[") {
		return bracketLen(rest)
	}
	return endOfLine(rest)
}

// redactKeyed removes the value after each credential key (see
// keyedSecret). One shape is left alone: an unquoted number or count phrase
// after a colon and a space ("secret: 5 versions"), which is how prose and
// YAML write counts and settings. After "=" a number is still removed,
// because "password=123456" in a connection string is a password.
func redactKeyed(s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := keyedSecret.FindStringSubmatchIndex(s[pos:])
		if loc == nil {
			break
		}
		end := pos + loc[1]
		b.WriteString(s[pos:end])
		rest := s[end:]
		if n, keep := keepValue(rest); keep {
			b.WriteString(rest[:n])
			pos = end + n
			continue
		}
		if identifierSegment(s, pos+loc[2], pos+loc[3], end) {
			// The "key" is one segment of a path or of a colon-separated
			// identifier, not the name of a setting.
			pos = end
			continue
		}
		separator := strings.TrimRight(s[pos+loc[3]:end], " \t\u00a0")
		if strings.HasSuffix(separator, ":") && end > 0 && (s[end-1] == ' ' || s[end-1] == '\t') {
			if line := rest[:endOfLine(rest)]; countPhrase.MatchString(strings.TrimSpace(line)) {
				b.WriteString(line)
				pos = end + len(line)
				continue
			}
		}
		n := secretValueLen(rest)
		if value := rest[:n]; value == "[]" || value == "{}" || value == `""` || value == "''" {
			// An empty value holds nothing, and whether it is empty can
			// matter: in an ACL policy, "password" = [] means that the
			// parameter may have any value.
			b.WriteString(value)
			pos = end + n
			continue
		}
		if n > 0 {
			b.WriteString(Redacted)
		}
		pos = end + n
	}
	b.WriteString(s[pos:])
	return b.String()
}

// identifierSegment reports whether a match of keyedSecret is really one
// segment of a longer identifier, in which case nothing follows that could
// be a credential. keyStart and keyEnd delimit the key, valueStart is where
// the value begins. The shapes are:
//
//   - a path segment: the key follows a "/", as in the policy path
//     "auth/approle/role/ci/secret-id" or in "repo:org/infra-token:ref:...";
//   - a middle segment of a colon-separated identifier: the key follows a
//     ":" and is followed by ":" without spaces, as in
//     "arn:aws:secretsmanager:...:secret:prod/db";
//   - a first or middle segment whose value continues with a further
//     ":"-separated segment, as in "system:serviceaccount:vault-secret:app";
//   - a host name with a port: "bao-token:8200".
func identifierSegment(s string, keyStart, keyEnd, valueStart int) bool {
	if keyStart > 0 && s[keyStart-1] == '/' {
		return true
	}
	if s[keyEnd:valueStart] != ":" {
		return false // "=", a quoted key, or spaces around the separator
	}
	if keyStart > 0 && s[keyStart-1] == ':' {
		return true
	}
	rest := s[valueStart:]
	n := 0
	for n < len(rest) && (rest[n] == '_' || rest[n] == '-' || rest[n] == '.' || rest[n] == '/' ||
		rest[n] >= '0' && rest[n] <= '9' || rest[n] >= 'a' && rest[n] <= 'z' || rest[n] >= 'A' && rest[n] <= 'Z') {
		n++
	}
	if n == 0 {
		return false
	}
	if n < len(rest) && rest[n] == ':' && n+1 < len(rest) && rest[n+1] != ' ' {
		return true // a further segment follows
	}
	port := n <= 5
	for i := 0; i < n; i++ {
		port = port && rest[i] >= '0' && rest[i] <= '9'
	}
	return port
}

// RedactComposed is the safety net for text the tool composes itself:
// finding titles, details, recommendations and evidence, the summary, and
// coverage reasons, notes and limits. Server-supplied strings inside that
// text were scrubbed with RedactString before the text was composed, so the
// value patterns of RedactString are not applied again: they are written
// for configuration data, and on prose they would remove ordinary words
// ("secrets: 5", a key named "card-tokenization"). What is applied here
// cannot match prose: private-key PEM blocks, and strings shaped like
// Vault or OpenBao tokens, JSON Web Tokens and AWS access key IDs.
func RedactComposed(s string) string {
	if strings.Contains(s, "PRIVATE KEY-----") {
		return "[REDACTED: private key]"
	}
	return redactShapes(s)
}

// redactShapes removes the values that are recognisable by their shape
// alone, wherever they stand: JSON Web Tokens, AWS access key IDs, and Vault
// or OpenBao tokens.
func redactShapes(s string) string {
	s = jwtShaped.ReplaceAllString(s, Redacted)
	s = awsAccessKey.ReplaceAllString(s, Redacted)
	s = prefixedToken.ReplaceAllString(s, Redacted)
	s = longToken.ReplaceAllString(s, Redacted)
	return redactLegacyTokens(s)
}

// redactAfter removes the value that follows each match of re. valueLen
// decides how long the value is; it returns 0 to leave the text alone.
func redactAfter(s string, re *regexp.Regexp, valueLen func(rest string) int) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := re.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		end := pos + loc[1]
		b.WriteString(s[pos:end])
		rest := s[end:]
		if n, keep := keepValue(rest); keep {
			b.WriteString(rest[:n])
			pos = end + n
			continue
		}
		n := valueLen(rest)
		if n > 0 {
			b.WriteString(Redacted)
		}
		pos = end + n
		if n == 0 && loc[1] == 0 {
			break
		}
	}
	b.WriteString(s[pos:])
	return b.String()
}

// RedactString scrubs secrets that can be recognised from a value alone. It
// is applied to every string that is stored in the report. The rules are:
//
//   - a private key PEM block replaces the whole value (all other PEM data is
//     dropped as well, for brevity);
//   - the literal after IDENTIFIED BY or PASSWORD in SQL text, in any of the
//     SQL quoting styles;
//   - the value after a credential-like key and "=" or ":" (password=...,
//     "password": ..., client_secret: ..., pw=..., Authorization: ...), up
//     to the closing quote or bracket, or else to the end of the line;
//   - the user part of "scheme://user:password@host" and long or unusual
//     user parts of "scheme://user@host", and "user:password@host";
//   - Bearer and Basic credentials, JSON Web Tokens, AWS access key IDs,
//     command-line password flags, and Vault or OpenBao tokens.
//
// Template placeholders such as {{password}} are left intact. The rules are
// deliberately greedy: when in doubt they remove more than necessary. They
// cannot recognise every secret (a legacy token that is a bare UUID looks
// like every other UUID), which is why the documentation asks for free text
// to be reviewed.
func RedactString(s string) string {
	if strings.Contains(s, "PRIVATE KEY-----") {
		return "[REDACTED: private key]"
	}
	if strings.Contains(s, "-----BEGIN ") {
		// Certificates and public keys are not secret, but they are bulky
		// and not needed for planning, so they are left out as well.
		return "[PEM data omitted]"
	}
	// The shape rules come first, so that a string that consists of
	// nothing but such a value (an AWS access key ID has none of the
	// characters tested below) is caught as well.
	s = redactShapes(s)
	if !strings.ContainsAny(s, "=:@.") && !strings.ContainsAny(s, " \t") {
		// A plain name or number cannot match any rule below.
		return s
	}

	settingStatement := sqlStatement.MatchString(s)
	s = redactAfter(s, sqlSecret, func(rest string) int {
		// A character-set or Unicode prefix and comments may stand between
		// the keyword and the literal: U&'..', _utf8'..', /* c */ '..'.
		skip := sqlLiteralPrefixLen(rest)
		if n, quoted := quotedLen(rest[skip:]); quoted {
			return skip + n
		}
		if !settingStatement || skip > 0 {
			return 0 // see sqlBarePassword and keyedSecret for unquoted forms
		}
		// In a statement that begins with CREATE, ALTER or SET, the token
		// after the keyword is the password even without quotes.
		n := 0
		for n < len(rest) && !strings.ContainsRune(" \t\r\n;,)", rune(rest[n])) {
			n++
		}
		if token := rest[:n]; n == 0 || strings.ContainsAny(token[:1], "=(") || sqlNotAPassword.MatchString(token) || strings.Contains(token, "REDACTED") {
			return 0
		}
		return n
	})
	s = sqlBarePassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := sqlBarePassword.FindStringSubmatch(m)
		if sub[1] == "" {
			// The case-insensitive alternative matched.
			sub = sub[3:]
		}
		if _, keep := keepValue(sub[2]); keep || strings.EqualFold(sub[2], "password") {
			return m
		}
		return sub[1] + Redacted + sub[3]
	})
	s = redactKeyed(s)
	s = redactURLUserinfo(s)
	s = barePassword.ReplaceAllStringFunc(s, func(m string) string {
		sub := barePassword.FindStringSubmatch(m)
		if _, keep := keepValue(sub[3]); keep || strings.HasPrefix(sub[3], "//") || strings.Contains(sub[3], "REDACTED") {
			return m
		}
		return sub[1] + sub[2] + ":REDACTED@"
	})
	s = bearer.ReplaceAllString(s, "$1 "+Redacted)
	s = jwtShaped.ReplaceAllString(s, Redacted)
	s = awsAccessKey.ReplaceAllString(s, Redacted)
	s = passwordFlag.ReplaceAllStringFunc(s, func(m string) string {
		sub := passwordFlag.FindStringSubmatch(m)
		if sub[2] == "-p" && (longOptionAfterP.MatchString(sub[3]) || !passwordClient.MatchString(s)) {
			// "-p<password>" is the syntax of the MySQL family of command
			// lines. Without such a client in the text, a word that starts
			// with "-p" is something else ("-prod.example.com").
			return m
		}
		return sub[1] + sub[2] + Redacted
	})
	s = prefixedToken.ReplaceAllString(s, Redacted)
	return redactLegacyTokens(s)
}

// redactURLUserinfo removes credentials from the user part of URLs.
//
// "scheme://user:password@host": everything between the first ":" and the
// last "@" of the whitespace-free run is password (a password may contain
// "@" and "/"). When that run has no "@", the password may contain spaces;
// the text up to the next "@" on the line is then removed, unless what
// follows the colon is a port number, which means there is no user part.
//
// "scheme://user@host" has no password, but the user part can be a token
// ("https://<token>@host"), so it is removed unless it is a short plain name.
func redactURLUserinfo(s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := urlUserinfo.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		start := pos + loc[1] // first character after "://"
		b.WriteString(s[pos:start])
		pos = start
		rest := s[start:]
		run := rest
		if i := strings.IndexAny(rest, " \t\r\n\u00a0"); i >= 0 {
			run = rest[:i]
		}
		authority := run
		if i := strings.IndexAny(run, "/?#"); i >= 0 {
			authority = run[:i]
		}
		colon := strings.IndexByte(authority, ':')
		at := strings.LastIndexByte(run, '@')
		switch {
		case colon >= 0 && at > colon:
			// user:password@ within one run.
			if n, keep := keepValue(run[colon+1:]); keep && colon+1+n == at {
				continue
			}
			b.WriteString(run[:colon] + ":REDACTED@")
			pos = start + at + 1
		case colon >= 0 && at < 0:
			// Possibly a password with spaces: look further along the line.
			line := rest[:endOfLine(rest)]
			after := line[colon+1:]
			lineAt := strings.IndexByte(after, '@')
			if lineAt < 0 || strings.Contains(after[:lineAt], "/") || startsWithPort(after) {
				continue
			}
			if _, keep := keepValue(after); keep {
				continue
			}
			b.WriteString(run[:colon] + ":REDACTED@")
			pos = start + colon + 1 + lineAt + 1
		case colon < 0:
			userAt := strings.IndexByte(authority, '@')
			if userAt < 0 {
				continue
			}
			user := authority[:userAt]
			if _, keep := keepValue(user); keep || plainUserName(user) {
				continue
			}
			b.WriteString("REDACTED@")
			pos = start + userAt + 1
		}
	}
	b.WriteString(s[pos:])
	return b.String()
}

// startsWithPort reports whether s starts with a port number, as in
// "8200/v1" or "8200 is the port".
func startsWithPort(s string) bool {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i > 0 && i <= 5 && (i == len(s) || strings.ContainsRune("/?# \t,.;)", rune(s[i])))
}

// plainUserName reports whether the user part of a URL is a short, ordinary
// account name such as "git" or "app_reader", as opposed to a token.
func plainUserName(user string) bool {
	if user == "" || len(user) > 15 {
		return false
	}
	for _, r := range user {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// redactLegacyTokens removes tokens of the older "s.<24 characters>" format,
// with or without a namespace suffix, while leaving host names that begin in
// the same way.
func redactLegacyTokens(s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := legacyToken.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		start, end := pos+loc[0], pos+loc[1]
		rest := s[end:]
		suffix := namespaceID.FindString(rest)
		switch {
		case suffix != "":
			// Token with a namespace suffix: ".<5 or 6 characters>".
			n := len(suffix)
			if last := suffix[n-1]; !(last >= '0' && last <= '9' || last >= 'a' && last <= 'z' || last >= 'A' && last <= 'Z') {
				n--
			}
			b.WriteString(s[pos:start] + Redacted)
			pos = end + n
		case rest != "" && (isLabelChar(rest[0]) || rest[0] == '-' || (rest[0] == '.' && len(rest) > 1 && isLabelChar(rest[1]))):
			// A longer label or further DNS labels follow: a host name.
			b.WriteString(s[pos:end])
			pos = end
		default:
			b.WriteString(s[pos:start] + Redacted)
			pos = end
		}
	}
	b.WriteString(s[pos:])
	return b.String()
}

func isLabelChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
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

// Names inside configuration.
//
// With -redact-names the names of roles, keys, users and secrets are hashed
// wherever they are listed. Some configuration values refer to such a name
// (the default role of an auth mount, for example). They are hashed with the
// same function, so that a reference and the item it refers to carry the
// same hash and can still be matched in the report.

// nameFields are configuration fields whose value is the name of a role.
var nameFields = set("default_role", "role", "issuer_ref", "key_id")

// nameListFields are configuration fields that hold a list of role or scope
// names. The wildcard "*" and the standard scope "openid" are not names.
var nameListFields = set("allowed_roles", "scopes_supported", "allowed_issuers")

// providerURL matches the name of an identity OIDC provider at the end of a
// discovery or issuer URL.
var providerURL = regexp.MustCompile(`(/identity/oidc/provider/)([^/?#]+)`)

// hashConfigNames hashes, in place, the names found in the known reference
// fields of a configuration object. It is only called with -redact-names.
func hashConfigNames(m map[string]any) {
	hashOne := func(v any) any {
		s, ok := v.(string)
		if !ok || s == "" || s == "*" || s == "openid" || s == "default" || strings.HasPrefix(s, "sha256-") {
			return v
		}
		return HashName(s)
	}
	for k, v := range m {
		key := strings.ToLower(k)
		switch t := v.(type) {
		case map[string]any:
			hashConfigNames(t)
		case []any:
			for i, item := range t {
				if sub, ok := item.(map[string]any); ok {
					hashConfigNames(sub)
				} else if nameListFields[key] {
					t[i] = hashOne(item)
				}
			}
		case string:
			switch {
			case nameFields[key]:
				m[k] = hashOne(t)
			case key == "default_directory_policy" && strings.HasPrefix(t, "role:"):
				// PKI ACME: "role:<name>", "sign-verbatim" or "forbid".
				m[k] = "role:" + HashName(strings.TrimPrefix(t, "role:"))
			case key == "oidc_discovery_url" || key == "issuer" || key == "bound_issuer":
				m[k] = providerURL.ReplaceAllStringFunc(t, func(match string) string {
					sub := providerURL.FindStringSubmatch(match)
					return sub[1] + HashName(sub[2])
				})
			}
		}
	}
}
