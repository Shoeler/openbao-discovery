package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// collectPolicies reads ACL and password policies of a namespace. Policy
// bodies are always read, because the analysis needs them, but they are only
// stored in the report when -include-policy-bodies is true.
func (r *run) collectPolicies(ctx context.Context, ns *Namespace) {
	ns.Policies = []Policy{}
	ns.PasswordPolicies = []Policy{}

	// Names of direct child namespaces, used to spot policy paths that reach
	// into a child namespace.
	var children []string
	for _, other := range r.rep.Namespaces {
		if other.Path == ns.Path || !strings.HasPrefix(other.Path, strings.TrimLeft(ns.Path+"/", "/")) {
			continue
		}
		rest := strings.TrimPrefix(other.Path, strings.TrimLeft(ns.Path+"/", "/"))
		if rest != "" && !strings.Contains(rest, "/") {
			children = append(children, rest)
		}
	}

	s := r.scope("policies.acl", ns.Path, "")
	if lr := s.list(ctx, epPolicyList); lr != nil {
		for i, name := range lr.Keys {
			p := Policy{Name: name}
			if i < r.opts.MaxDetailReads {
				if d := s.get(ctx, epPolicyRead, name); d != nil {
					body := str(d, "policy")
					if body == "" {
						body = str(d, "rules")
					}
					p.Analysis = AnalyzePolicy(body, children)
					attrs := SanitizeMap(d)
					for _, k := range []string{"policy", "rules", "name"} {
						delete(attrs, k)
					}
					if exp := str(attrs, "expiration"); exp != "" {
						p.Analysis.OpenBaoOnlySyntax = appendUnique(p.Analysis.OpenBaoOnlySyntax, "policy-level expiration")
					}
					if len(attrs) > 0 {
						p.Attributes = attrs
					}
					if r.opts.IncludePolicyBodies {
						p.Body = RedactPolicyBody(body)
					}
				}
			}
			ns.Policies = append(ns.Policies, p)
		}
		if len(lr.Keys) > r.opts.MaxDetailReads {
			s.detailLimit(fmt.Sprintf("more ACL policies exist than -max-detail-reads (%d) allows; the remaining policies are listed by name only and were not analysed", r.opts.MaxDetailReads))
		}
	}

	ps := r.scope("policies.password", ns.Path, "")
	if lr := ps.list(ctx, epPwPolicyList); lr != nil {
		for i, name := range lr.Keys {
			p := Policy{Name: name}
			if r.opts.IncludePolicyBodies && i < r.opts.MaxDetailReads {
				if d := ps.get(ctx, epPwPolicyRead, name); d != nil {
					p.Body = RedactString(str(d, "policy"))
				}
			}
			ns.PasswordPolicies = append(ns.PasswordPolicies, p)
		}
		if r.opts.IncludePolicyBodies && len(lr.Keys) > r.opts.MaxDetailReads {
			ps.detailLimit(fmt.Sprintf("more password policies exist than -max-detail-reads (%d) allows; the remaining policies are listed by name only", r.opts.MaxDetailReads))
		}
	}
}

var (
	// policyPath matches the opening of an HCL path block.
	policyPath = regexp.MustCompile(`(?m)^\s*path\s+"((?:[^"\\]|\\.)*)"\s*\{`)
	// policyCaps matches a capabilities list in HCL or JSON form.
	policyCaps = regexp.MustCompile(`"?capabilities"?\s*[=:]\s*\[([^\]]*)\]`)
	// quoted matches one double-quoted string.
	quoted = regexp.MustCompile(`"([^"]*)"`)
	// accessorShape matches mount accessors such as auth_userpass_1a2b3c4d.
	accessorShape = regexp.MustCompile(`\b[a-z][a-z0-9_\-]*_[0-9a-f]{8}\b`)
	// attribute matchers for path-block settings.
	paramRules     = regexp.MustCompile(`\b(allowed_parameters|denied_parameters|required_parameters|min_wrapping_ttl|max_wrapping_ttl)\b`)
	paginationRule = regexp.MustCompile(`\bpagination_limit\s*[=:]`)
	expirationRule = regexp.MustCompile(`(?m)^\s*"?expiration"?\s*[=:]`)
	identityIDs    = regexp.MustCompile(`\{\{\s*identity\.(entity\.id|groups\.ids\.)`)
)

// AnalyzePolicy inspects the text of an ACL policy. It is a text scan, not a
// policy parser: it is meant to count and to flag syntax worth a closer
// look, and it errs on the side of flagging. childNamespaces are the names
// of the direct child namespaces of the namespace the policy lives in.
func AnalyzePolicy(body string, childNamespaces []string) *PolicyAnalysis {
	a := &PolicyAnalysis{}

	// Drop whole-line comments so that commented-out rules are not counted.
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		lines = append(lines, line)
	}
	text := strings.Join(lines, "\n")

	var paths []string
	for _, m := range policyPath.FindAllStringSubmatch(text, -1) {
		paths = append(paths, m[1])
	}
	if len(paths) == 0 && strings.HasPrefix(strings.TrimSpace(text), "{") {
		// Policies may also be written as JSON: {"path": {"<path>": {...}}}.
		var doc struct {
			Path map[string]json.RawMessage `json:"path"`
		}
		if json.Unmarshal([]byte(text), &doc) == nil {
			for p := range doc.Path {
				paths = append(paths, p)
			}
			sort.Strings(paths)
		}
	}
	a.PathCount = len(paths)

	for _, m := range policyCaps.FindAllStringSubmatch(text, -1) {
		for _, c := range quoted.FindAllStringSubmatch(m[1], -1) {
			switch c[1] {
			case "sudo":
				a.GrantsSudo = true
			case "deny":
				a.UsesDeny = true
			case "scan":
				a.OpenBaoOnlySyntax = appendUnique(a.OpenBaoOnlySyntax, `"scan" capability`)
			}
		}
	}
	for _, p := range paths {
		if strings.Contains(p, "+") {
			a.UsesWildcardSegments = true
		}
		first := strings.SplitN(strings.TrimLeft(p, "/"), "/", 2)[0]
		if strings.HasPrefix(p, "sys/namespaces") {
			a.NamespacePathRefs++
			continue
		}
		for _, child := range childNamespaces {
			if first == child {
				a.NamespacePathRefs++
				break
			}
		}
	}
	a.UsesTemplating = strings.Contains(text, "{{identity.") || strings.Contains(text, "{{ identity.")
	a.ReferencesEntityID = identityIDs.MatchString(text)
	a.ReferencesAccessors = accessorShape.MatchString(text)
	a.UsesParameterRules = paramRules.MatchString(unquoteKeys(text))
	if paginationRule.MatchString(text) {
		a.OpenBaoOnlySyntax = appendUnique(a.OpenBaoOnlySyntax, "pagination_limit")
	}
	if expirationRule.MatchString(text) {
		a.OpenBaoOnlySyntax = appendUnique(a.OpenBaoOnlySyntax, "path-level expiration")
	}
	return a
}

func appendUnique(list []string, v string) []string {
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}
