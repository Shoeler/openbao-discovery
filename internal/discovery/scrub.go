package discovery

import (
	"reflect"
	"regexp"
	"strings"
)

// This file holds the last line of defence against secrets in free text.
//
// Collectors sanitise what they store, but a report has many string fields
// (descriptions, options, error text, policy bodies) and a new field is
// easily forgotten. ScrubReport therefore walks the finished report by
// reflection and passes every string it finds through RedactString, whatever
// field it is in. It runs once, at the end of Run, so nothing can reach a
// rendered report without passing through it.

// ScrubReport applies RedactString to every string value in the report.
func ScrubReport(rep *Report) {
	scrubValue(reflect.ValueOf(rep))
}

// scrubValue scrubs v in place where v is addressable, and returns the
// scrubbed value for the cases (map entries, interface contents) where the
// caller has to store it back.
func scrubValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			scrubValue(v.Elem())
		}
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		// The dynamic value is not addressable: scrub a copy and return it.
		inner := reflect.New(v.Elem().Type()).Elem()
		inner.Set(v.Elem())
		scrubbed := scrubValue(inner)
		if v.CanSet() {
			v.Set(scrubbed)
			return v
		}
		return scrubbed
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				scrubValue(f)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			scrubValue(v.Index(i))
		}
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		for _, key := range v.MapKeys() {
			elem := reflect.New(v.Type().Elem()).Elem()
			elem.Set(v.MapIndex(key))
			v.SetMapIndex(key, scrubValue(elem))
		}
	case reflect.String:
		if v.CanSet() {
			v.SetString(RedactString(v.String()))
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

var (
	// parameterBlock matches an allowed_parameters, denied_parameters or
	// required_parameters setting of an ACL policy up to its closing brace
	// or bracket, in HCL or JSON form.
	parameterBlock = regexp.MustCompile(`(?s)"?(allowed_parameters|denied_parameters)"?\s*[=:]?\s*\{[^{}]*\}`)
	// parameterValues matches the value list of one parameter.
	parameterValues = regexp.MustCompile(`(?s)([=:]\s*)\[([^\[\]]*)\]`)
)

// RedactPolicyBody scrubs an ACL policy body for storage in the report.
//
// On top of RedactString it removes the literal values in allowed_parameters
// and denied_parameters blocks. Those lists name the values a client may or
// may not send for a parameter, and policy authors do occasionally put real
// values there. The parameter names and the fact that a restriction exists
// are kept; an empty list and the "*" wildcard are kept as they are.
func RedactPolicyBody(body string) string {
	body = parameterBlock.ReplaceAllStringFunc(body, func(block string) string {
		return parameterValues.ReplaceAllStringFunc(block, func(list string) string {
			sub := parameterValues.FindStringSubmatch(list)
			values := strings.TrimSpace(sub[2])
			if values == "" || values == `"*"` {
				return list
			}
			return sub[1] + `["` + Redacted + `"]`
		})
	})
	return RedactString(body)
}
