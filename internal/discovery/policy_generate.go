package discovery

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"openbao-discovery/policies"
)

// PolicyRule is one path stanza of an ACL policy.
type PolicyRule struct {
	Path         string
	Capabilities []string
}

// safePolicyPath restricts the namespace and mount paths that are written
// into a generated policy. A path segment "+" or a trailing "*" would act as
// a wildcard, and quotes or control characters could break out of the quoted
// string, so anything outside this conservative character set is skipped and
// reported instead.
var safePolicyPath = regexp.MustCompile(`^[A-Za-z0-9_.\-]+(/[A-Za-z0-9_.\-]+)*$`)

// MountRules returns the policy rules for one mount, relative to the mount's
// namespace. They are derived from the endpoint catalogue, so the policy
// grants exactly the paths the collector for that mount type requests:
//
//   - a catalogued GET becomes "read", a catalogued LIST becomes "list";
//   - a name placeholder becomes "+", which matches exactly one path
//     segment, so "role/+" covers "role/<name>" but not
//     "role/<name>/secret-id";
//   - KV version 2 gets config, metadata/* and detailed-metadata/* only,
//     never data/;
//   - KV version 1 gets "list" on the mount and nothing else, so secrets can
//     be counted but not read;
//   - a mount type without a collector gets no rule at all.
//
// A rule ending in "/+" also carries "list" when its parent is listed: the
// server evaluates a LIST of "x/roles" as the path "x/roles/", which the
// more specific rule "x/roles/+" matches, so that rule would otherwise
// shadow the list rule.
func MountRules(m MountRef) []PolicyRule {
	want := baseType(m.Type)
	isAuth := strings.HasPrefix(m.Path, "auth/")
	switch {
	case m.KVVersion == 1:
		want = "kv (version 1)"
	case m.KVVersion == 2:
		want = "kv (version 2)"
	}

	caps := map[string]map[string]bool{}
	var order []string
	add := func(path, capability string) {
		if caps[path] == nil {
			caps[path] = map[string]bool{}
			order = append(order, path)
		}
		caps[path][capability] = true
	}
	listed := map[string]bool{}
	for _, ep := range Catalog {
		if (ep.Scope == ScopeAuthMount) != isAuth || (ep.Scope != ScopeAuthMount && ep.Scope != ScopeSecretsMount) {
			continue
		}
		if !typeListed(ep.MountType, want) {
			continue
		}
		capability := "read"
		if ep.Op == "LIST" {
			capability = "list"
		}
		for _, path := range rulePaths(ep.Template, m.Path) {
			add(path, capability)
			if capability == "list" {
				listed[path] = true
			}
		}
	}
	var rules []PolicyRule
	for _, path := range order {
		if parent, ok := strings.CutSuffix(path, "/+"); ok && listed[parent] {
			caps[path]["list"] = true
		}
		var list []string
		for _, capability := range []string{"read", "list"} {
			if caps[path][capability] {
				list = append(list, capability)
			}
		}
		rules = append(rules, PolicyRule{Path: path, Capabilities: list})
	}
	return rules
}

// typeListed reports whether a catalogue MountType such as "jwt, oidc"
// includes the wanted type.
func typeListed(catalogued, want string) bool {
	for _, t := range strings.Split(catalogued, ",") {
		if strings.TrimSpace(t) == want {
			return true
		}
	}
	return false
}

// rulePaths turns an endpoint template into policy paths for one mount.
func rulePaths(template, mount string) []string {
	path := strings.Replace(template, "{mount}", mount, 1)
	if strings.Contains(path, "{section}") {
		// Fixed section names are written out; no wildcard is needed.
		var out []string
		for _, section := range pkiConfigSections {
			out = append(out, strings.Replace(path, "{section}", section, 1))
		}
		return out
	}
	path = strings.NewReplacer("{name}", "+", "{id}", "+", "{path}", "*").Replace(path)
	if strings.Contains(path, "{") {
		// An unknown placeholder must never turn into an accidental grant.
		return nil
	}
	return []string{path}
}

// GeneratePolicy returns a complete ACL policy for the discovery token: the
// static policy (cluster-wide paths plus the sys/ and identity/ paths of
// every namespace) followed by exact rules for every mount in the layout.
// The second result lists everything that was left out and why; the same
// remarks are written into the policy as comments.
//
// The policy is meant to be written in the namespace the layout was
// collected from (the root namespace unless -namespace was given). Paths
// inside child namespaces carry the namespace path as a prefix.
func GeneratePolicy(layout *Layout) (string, []string, error) {
	var warnings []string
	var namespaces []string
	skipped := map[string]bool{}
	for _, ns := range layout.Namespaces {
		switch {
		case ns.Path == "":
		case !safePolicyPath.MatchString(ns.Path):
			skipped[ns.Path] = true
			warnings = append(warnings, fmt.Sprintf("namespace %s is not covered: its path contains characters that are not safe in a generated policy",
				strconv.Quote(ns.Path)))
		default:
			namespaces = append(namespaces, ns.Path)
		}
	}
	static, err := policies.Generate(namespaces)
	if err != nil {
		return "", nil, err
	}

	var b strings.Builder
	b.WriteString("# Generated by \"bao-discovery -generate-policy\" from the mount tables of the\n" +
		"# cluster. It consists of the static policy (policies/bao-discovery.hcl),\n" +
		"# followed by exact rules for every mount that existed when it was generated.\n" +
		"# Generate it shortly before the discovery run, and generate it again when\n" +
		"# mounts or namespaces were added: a mount that is not listed here is reported\n" +
		"# as NOT COLLECTED, and a mount that was replaced by one of another type at\n" +
		"# the same path would be read with the rules of the old type.\n\n")
	b.WriteString(strings.TrimRight(static, "\n") + "\n")

	for _, ns := range layout.Namespaces {
		if skipped[ns.Path] {
			continue
		}
		label := "the namespace the policy is written in"
		prefix := ""
		if ns.Path != "" {
			label = "namespace " + strconv.Quote(ns.Path)
			prefix = ns.Path + "/"
		}
		fmt.Fprintf(&b, "\n# ---------------------------------------------------------------------------\n"+
			"# Mounts of %s.\n"+
			"# ---------------------------------------------------------------------------\n", label)
		if ns.Unavailable != "" {
			w := fmt.Sprintf("the mounts of %s are not covered: %s", label, ns.Unavailable)
			warnings = append(warnings, w)
			b.WriteString("# NOT COVERED: " + oneLine(w) + "\n")
			continue
		}
		for _, p := range ns.Problems {
			w := fmt.Sprintf("%s is covered only in part: %s", label, p)
			warnings = append(warnings, w)
			b.WriteString("# NOT COVERED: " + oneLine(w) + "\n")
		}
		mounts := append(append([]MountRef{}, ns.Auth...), ns.Secrets...)
		sort.SliceStable(mounts, func(i, j int) bool { return mounts[i].Path < mounts[j].Path })
		for _, m := range mounts {
			kind := m.Type
			if m.KVVersion > 0 {
				kind = fmt.Sprintf("%s version %d", m.Type, m.KVVersion)
			}
			if internalMountTypes[m.Type] {
				continue
			}
			if !safePolicyPath.MatchString(m.Path) {
				w := fmt.Sprintf("mount %s in %s is not covered: its path contains characters that are not safe in a generated policy",
					strconv.Quote(m.Path), label)
				warnings = append(warnings, w)
				b.WriteString("\n# NOT COVERED: " + oneLine(w) + "\n")
				continue
			}
			rules := MountRules(m)
			if len(rules) == 0 {
				fmt.Fprintf(&b, "\n# Mount %s%s (type %s): no rules. bao-discovery has no collector for this\n"+
					"# type, so it reads only the mount's entry and tuning from sys/.\n", prefix, m.Path, strconv.Quote(kind))
				continue
			}
			fmt.Fprintf(&b, "\n# Mount %s%s (type %s).\n", prefix, m.Path, strconv.Quote(kind))
			for _, rule := range rules {
				fmt.Fprintf(&b, "path \"%s%s\" {\n  capabilities = [%s]\n}\n", prefix, rule.Path, quoteList(rule.Capabilities))
			}
		}
	}
	return b.String(), warnings, nil
}

// oneLine keeps a remark on one comment line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// quoteList renders capabilities as `"read", "list"`.
func quoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = strconv.Quote(item)
	}
	return strings.Join(quoted, ", ")
}

var (
	policyStanza = regexp.MustCompile(`(?s)path\s+"([^"]*)"\s*\{(.*?)\}`)
	stanzaCaps   = regexp.MustCompile(`capabilities\s*=\s*\[([^\]]*)\]`)
	policyQuoted = regexp.MustCompile(`"([^"]*)"`)
)

// ParsePolicyRules extracts the path stanzas from policy text in the plain
// HCL form this project writes (path "x" { capabilities = [...] }). Comment
// lines are ignored. It is not a general HCL parser; it exists so that the
// shipped and the generated policies can be checked by tests and by the lab.
func ParsePolicyRules(policy string) []PolicyRule {
	var lines []string
	for _, line := range strings.Split(policy, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			lines = append(lines, line)
		}
	}
	var rules []PolicyRule
	for _, m := range policyStanza.FindAllStringSubmatch(strings.Join(lines, "\n"), -1) {
		rule := PolicyRule{Path: m[1]}
		if c := stanzaCaps.FindStringSubmatch(m[2]); c != nil {
			for _, q := range policyQuoted.FindAllStringSubmatch(c[1], -1) {
				rule.Capabilities = append(rule.Capabilities, q[1])
			}
		}
		rules = append(rules, rule)
	}
	return rules
}

// PolicyPathMatches reports whether an ACL policy path pattern matches a
// request path, following the OpenBao and Vault path syntax: "+" stands for
// exactly one path segment (which may be empty), and a "*" at the very end
// of the pattern matches any suffix, including the empty one.
func PolicyPathMatches(pattern, path string) bool {
	glob := strings.HasSuffix(pattern, "*")
	if glob {
		pattern = strings.TrimSuffix(pattern, "*")
	}
	pp := strings.Split(pattern, "/")
	rp := strings.Split(path, "/")
	if len(rp) < len(pp) || (!glob && len(rp) != len(pp)) {
		return false
	}
	for i, seg := range pp {
		last := i == len(pp)-1
		switch {
		case glob && last:
			// The final pattern segment is a prefix of the request segment.
			if seg != "+" && !strings.HasPrefix(rp[i], seg) {
				return false
			}
		case seg == "+":
		case seg != rp[i]:
			return false
		}
	}
	return true
}

// CapabilitiesGranted returns the union of the capabilities of every rule
// that matches path. The server applies only the most specific matching
// rule; taking the union instead is deliberately pessimistic, so a path
// that this function reports as not readable is not readable under any
// precedence between the rules.
func CapabilitiesGranted(rules []PolicyRule, path string) map[string]bool {
	granted := map[string]bool{}
	for _, rule := range rules {
		if PolicyPathMatches(rule.Path, path) {
			for _, c := range rule.Capabilities {
				granted[c] = true
			}
		}
	}
	return granted
}
