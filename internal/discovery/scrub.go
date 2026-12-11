package discovery

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"openbao-discovery/internal/bao"
)

// This file holds the last line of defence against secrets in free text.
//
// Collectors sanitise what they store, but a report has many string fields
// (descriptions, options, error text, policy bodies) and a new field is
// easily forgotten. ScrubReport therefore walks the report by reflection and
// passes every string it finds through a scrubbing function, whatever field
// it is in.
//
// The report has two kinds of text, and they are scrubbed differently:
//
//   - Data that came from the server (everything except the three sections
//     below) passes through RedactString, with all its value patterns.
//   - Text the tool composed itself (Findings, Summary, Coverage) passes
//     through RedactComposed, which only removes what cannot occur in prose.
//     The server-supplied names and values quoted in that text are already
//     scrubbed, because Run scrubs the data before the findings are derived
//     from it, and coverage reasons scrub server messages where they are
//     recorded.
//
// Run calls ScrubReport twice: before Analyze, so that findings are built
// from scrubbed data, and at the very end, so that nothing can reach a
// rendered report without passing through it. The function is idempotent.

// composedSections are the Report fields that hold tool-composed text.
var composedSections = set("Findings", "Summary", "Coverage")

// ScrubReport scrubs every string value in the report.
func ScrubReport(rep *Report) {
	v := reflect.ValueOf(rep).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if !f.CanSet() {
			continue
		}
		if composedSections[v.Type().Field(i).Name] {
			scrubValue(f, RedactComposed)
		} else {
			scrubValue(f, RedactString)
		}
	}
}

// scrubValue scrubs v in place where v is addressable, and returns the
// scrubbed value for the cases (map entries, interface contents) where the
// caller has to store it back.
func scrubValue(v reflect.Value, redact func(string) string) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			scrubValue(v.Elem(), redact)
		}
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		// The dynamic value is not addressable: scrub a copy and return it.
		inner := reflect.New(v.Elem().Type()).Elem()
		inner.Set(v.Elem())
		scrubbed := scrubValue(inner, redact)
		if v.CanSet() {
			v.Set(scrubbed)
			return v
		}
		return scrubbed
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				scrubValue(f, redact)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			scrubValue(v.Index(i), redact)
		}
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		for _, key := range v.MapKeys() {
			elem := reflect.New(v.Type().Elem()).Elem()
			elem.Set(v.MapIndex(key))
			scrubbed := scrubValue(elem, redact)
			// Keys can be server-supplied too (mount paths, option names).
			// They are not redacted, but control characters are removed.
			if key.Kind() == reflect.String {
				if clean := bao.CleanText(key.String()); clean != key.String() {
					v.SetMapIndex(key, reflect.Value{})
					key = reflect.ValueOf(clean).Convert(key.Type())
				}
			}
			v.SetMapIndex(key, scrubbed)
		}
	case reflect.String:
		if v.CanSet() {
			// Control characters are removed first, so that an escape
			// sequence cannot hide a secret from the patterns either.
			v.SetString(redact(bao.CleanText(v.String())))
		}
	}
	return v
}

// auditOptionNames are the audit device options whose values are stored.
// They are the documented options of the file, socket and syslog devices.
// The value of any other option is not stored, because an option this tool
// does not know cannot be shown to be harmless.
var auditOptionNames = set(
	"file_path", "path", "mode", "format", "prefix", "hmac_accessor", "log_raw",
	"elide_list_responses", "address", "socket_type", "write_timeout",
	"facility", "tag", "fallback", "filter", "exclude",
)

// notStored replaces the value of an option that is not on an allow-list.
const notStored = "[not stored: option is not on the allow-list]"

// auditOptions keeps the values of allow-listed audit device options and
// only the names of all others.
func auditOptions(options map[string]any) map[string]any {
	if options == nil {
		return nil
	}
	clean := SanitizeMap(options)
	for name := range clean {
		if !auditOptionNames[strings.ToLower(name)] {
			clean[name] = notStored
		}
	}
	return clean
}

// parametersUnparsed replaces a parameter block that the scanner below
// could not follow. Nothing of the block is kept in that case.
const parametersUnparsed = `{ "[REDACTED: parameter block could not be parsed]" = [] }`

// RedactPolicyBody scrubs an ACL policy body for storage in the report.
//
// On top of RedactString it removes the literal values in allowed_parameters
// and denied_parameters blocks. Those lists name the values a client may or
// may not send for a parameter, and policy authors do occasionally put real
// values there. The parameter names and the fact that a restriction exists
// are kept; an empty list and the "*" wildcard are kept as they are.
//
// The body is read with a small scanner that understands strings, comments
// and nested braces and brackets, in both the HCL and the JSON form of a
// policy. It fails closed: when a block does not have the expected shape
// (name, "=" or ":", list) the whole block is replaced, and when its end
// cannot be found everything after it is dropped.
func RedactPolicyBody(body string) string {
	var out strings.Builder
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '#' || strings.HasPrefix(body[i:], "//"):
			n := endOfLine(body[i:])
			out.WriteString(body[i : i+n])
			i += n
		case strings.HasPrefix(body[i:], "/*"):
			n := blockCommentLen(body[i:])
			out.WriteString(body[i : i+n])
			i += n
		case c == '"':
			n, closed := policyStringLen(body[i:])
			out.WriteString(body[i : i+n])
			word := ""
			if closed {
				// The keyword is compared after resolving escapes, so
				// that "allowed_\u0070arameters" is recognised.
				word = unquotePolicyString(body[i : i+n])
			}
			i += n
			if isParameterKeyword(word) {
				i = redactParameterSetting(body, i, &out)
			}
		case isWordByte(c):
			j := i
			for j < len(body) && isWordByte(body[j]) {
				j++
			}
			out.WriteString(body[i:j])
			word := body[i:j]
			i = j
			if isParameterKeyword(word) {
				i = redactParameterSetting(body, i, &out)
			}
		default:
			out.WriteByte(c)
			i++
		}
	}
	return RedactString(out.String())
}

// unquotePolicyString returns the text of a double-quoted policy string
// with its escape sequences resolved. A string that cannot be unquoted is
// returned without its quotes.
func unquotePolicyString(quoted string) string {
	if text, err := strconv.Unquote(quoted); err == nil {
		return text
	}
	return strings.Trim(quoted, `"`)
}

// unquoteKeys returns a policy body in which every double-quoted string is
// written without escape sequences, for keyword searches.
func unquoteKeys(body string) string {
	var out strings.Builder
	for i := 0; i < len(body); {
		if body[i] != '"' {
			out.WriteByte(body[i])
			i++
			continue
		}
		n, _ := policyStringLen(body[i:])
		out.WriteString(`"` + unquotePolicyString(body[i:i+n]) + `"`)
		i += n
	}
	return out.String()
}

// isParameterKeyword reports whether a word is one of the policy settings
// whose values are removed. The comparison ignores case so that an unusual
// spelling cannot bypass the scanner.
func isParameterKeyword(word string) bool {
	switch strings.ToLower(word) {
	case "allowed_parameters", "denied_parameters":
		return true
	}
	return false
}

func isWordByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// blockCommentLen returns the length of the "/* ... */" comment at the start
// of s. An unterminated comment extends to the end.
func blockCommentLen(s string) int {
	if end := strings.Index(s[2:], "*/"); end >= 0 {
		return end + 4
	}
	return len(s)
}

// policyStringLen returns the length of the double-quoted string at the
// start of s, including the quotes, and whether it is closed.
func policyStringLen(s string) (int, bool) {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1, true
		}
	}
	return len(s), false
}

// skipSpaceAndComments returns the index of the first byte at or after i
// that is neither white space nor part of a comment.
func skipSpaceAndComments(s string, i int) int {
	for i < len(s) {
		switch {
		case s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n':
			i++
		case s[i] == '#' || strings.HasPrefix(s[i:], "//"):
			i += endOfLine(s[i:])
		case strings.HasPrefix(s[i:], "/*"):
			i += blockCommentLen(s[i:])
		default:
			return i
		}
	}
	return i
}

// balancedLen returns the length of the "{...}" or "[...]" value at the
// start of s, honouring nesting, strings and comments, and whether its end
// was found.
func balancedLen(s string) (int, bool) {
	depth := 0
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"':
			n, closed := policyStringLen(s[i:])
			if !closed {
				return len(s), false
			}
			i += n
		case c == '#' || strings.HasPrefix(s[i:], "//"):
			i += endOfLine(s[i:])
		case strings.HasPrefix(s[i:], "/*"):
			i += blockCommentLen(s[i:])
		case c == '{' || c == '[':
			depth++
			i++
		case c == '}' || c == ']':
			depth--
			i++
			if depth == 0 {
				return i, true
			}
		default:
			i++
		}
	}
	return len(s), false
}

// redactParameterSetting handles what follows an allowed_parameters or
// denied_parameters keyword at body[i:]. It writes the scrubbed setting to
// out and returns the index at which normal scanning continues.
func redactParameterSetting(body string, i int, out *strings.Builder) int {
	j := skipSpaceAndComments(body, i)
	if j < len(body) && (body[j] == '=' || body[j] == ':') {
		j = skipSpaceAndComments(body, j+1)
	}
	if j >= len(body) {
		return i
	}
	// The separator style is kept, so that a JSON policy stays JSON.
	if strings.Contains(stripComments(body[i:j]), ":") {
		out.WriteString(":")
	} else {
		out.WriteString(" = ")
	}
	switch body[j] {
	case '{':
		n, closed := balancedLen(body[j:])
		if closed && strings.Contains(body[j:j+n], "<<") {
			// A heredoc inside the block cannot be scanned for its end
			// reliably, so the rest of the block body is replaced.
			out.WriteString(parametersUnparsed)
			return j + n
		}
		if !closed {
			// The end of the block is unknown, so nothing after its start
			// can be trusted to be outside it.
			out.WriteString(parametersUnparsed)
			return len(body)
		}
		if rewritten, ok := rewriteParameters(body[j+1 : j+n-1]); ok {
			out.WriteString("{" + rewritten + "}")
		} else {
			out.WriteString(parametersUnparsed)
		}
		return j + n
	case '[':
		n, _ := balancedLen(body[j:])
		out.WriteString(`["` + Redacted + `"]`)
		return j + n
	case '"':
		n, _ := policyStringLen(body[j:])
		out.WriteString(`"` + Redacted + `"`)
		return j + n
	default:
		// Not a block, a list or a string: remove the rest of the line.
		out.WriteString(`"` + Redacted + `"`)
		return j + endOfLine(body[j:])
	}
}

// planningParameters are the request parameters whose allowed or denied
// values are kept in a policy body. They are settings of tokens, roles and
// mounts that never hold a credential. Every other parameter keeps only its
// name, because a constraint such as "password" = ["Winter2026"] is itself
// a secret.
var planningParameters = set(
	"token_policies", "policies", "token_ttl", "token_max_ttl", "token_explicit_max_ttl", "token_period",
	"token_num_uses", "token_type", "token_no_default_policy", "token_bound_cidrs",
	"ttl", "max_ttl", "default_ttl", "period", "explicit_max_ttl", "num_uses", "renewable", "no_default_policy",
	"type", "key_type", "key_bits", "exportable", "allow_plaintext_backup", "max_versions", "cas_required",
)

// simpleValueList matches a list of short quoted words, numbers and
// booleans: the only value shapes that are kept. It is matched against the
// original text, so a quoted value that contains a space, a comment or an
// escape does not qualify.
var simpleValueList = regexp.MustCompile(`^(?:"[A-Za-z0-9_.\-/]{0,64}"|[0-9]{1,12}|true|false)(?:\s*,\s*(?:"[A-Za-z0-9_.\-/]{0,64}"|[0-9]{1,12}|true|false))*$`)

// rewriteParameters rewrites the inside of a parameter block, keeping each
// parameter name and replacing each non-trivial value list. It reports false
// when the text is not a sequence of "name = [list]" entries.
func rewriteParameters(inner string) (string, bool) {
	var entries [][2]string
	json := false
	i := 0
	for {
		next := skipSpaceAndComments(inner, i)
		for next < len(inner) && inner[next] == ',' {
			next = skipSpaceAndComments(inner, next+1)
		}
		if next >= len(inner) {
			break
		}
		i = next
		// The parameter name: a quoted string or a bare word.
		var name string
		switch {
		case inner[i] == '"':
			n, closed := policyStringLen(inner[i:])
			if !closed {
				return "", false
			}
			name = inner[i : i+n]
			i += n
		case isWordByte(inner[i]) || inner[i] == '*':
			j := i
			for j < len(inner) && (isWordByte(inner[j]) || inner[j] == '*' || inner[j] == '-' || inner[j] == '.') {
				j++
			}
			name = `"` + inner[i:j] + `"`
			i = j
		default:
			return "", false
		}
		i = skipSpaceAndComments(inner, i)
		if i >= len(inner) || (inner[i] != '=' && inner[i] != ':') {
			return "", false
		}
		json = json || inner[i] == ':'
		i = skipSpaceAndComments(inner, i+1)
		if i >= len(inner) || inner[i] != '[' {
			return "", false
		}
		n, closed := balancedLen(inner[i:])
		if !closed {
			return "", false
		}
		raw := strings.TrimSpace(inner[i+1 : i+n-1])
		values := strings.Join(strings.Fields(raw), "")
		i += n
		value := `["` + Redacted + `"]`
		switch {
		case values == "":
			value = "[]"
		case values == `"*"`:
			value = `["*"]`
		case planningParameters[strings.ToLower(strings.Trim(name, `"`))] && simpleValueList.MatchString(raw) && RedactString(values) == values:
			// Policy names, TTLs and token types are what a migration
			// planner reads a parameter constraint for, and they are not
			// credentials. The list of such parameters is explicit; the
			// values of every other parameter are removed.
			value = "[" + strings.ReplaceAll(values, ",", ", ") + "]"
		}
		entries = append(entries, [2]string{name, value})
	}
	if len(entries) == 0 {
		return "", true
	}
	var out strings.Builder
	for n, e := range entries {
		if json {
			if n > 0 {
				out.WriteString(",")
			}
			out.WriteString(e[0] + ":" + e[1])
		} else {
			out.WriteString("\n    " + e[0] + " = " + e[1])
		}
	}
	if !json {
		out.WriteString("\n  ")
	}
	return out.String(), true
}

// stripComments removes comments from the short text between a keyword and
// its value.
func stripComments(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if next := skipSpaceAndComments(s, i); next > i {
			out.WriteByte(' ')
			i = next
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// auditedHeaders converts the audited request header settings into the form
// stored in the report: the header name and whether its value is HMAC-ed in
// the audit log. The map is built field by field because the general
// field-name redaction would remove the settings of any header whose name
// looks sensitive ("x-client-secret"), and that flag is exactly what the
// migration has to carry over. Header names are configuration, not values.
func auditedHeaders(headers map[string]any) map[string]any {
	if headers == nil {
		return nil
	}
	out := map[string]any{}
	for name, raw := range headers {
		entry := map[string]any{}
		if settings, ok := raw.(map[string]any); ok {
			if hmac, ok := settings["hmac"].(bool); ok {
				entry["hmac"] = hmac
			}
		}
		out[RedactString(name)] = entry
	}
	return out
}
