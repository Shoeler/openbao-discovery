// Package policies embeds the least-privilege discovery policy so that the
// command-line tool can print it, and can generate a variant that also covers
// child namespaces. The policy file bao-discovery.hcl in this directory is
// the single source of truth; nothing here adds or changes a rule, it only
// repeats the per-namespace section with a namespace prefix.
package policies

import (
	_ "embed" // required for the go:embed directive below
	"fmt"
	"regexp"
	"strings"
)

// Discovery is the content of bao-discovery.hcl.
//
//go:embed bao-discovery.hcl
var Discovery string

const (
	beginMarker = "# BEGIN PER-NAMESPACE SECTION"
	endMarker   = "# END PER-NAMESPACE SECTION"
)

// pathLine matches the opening line of a policy path stanza.
var pathLine = regexp.MustCompile(`(?m)^path "([^"]+)"`)

// safePath is the one definition of which namespace and mount paths may be
// written into a generated policy; see SafePath.
var safePath = regexp.MustCompile(`^[A-Za-z0-9_.\-]+(/[A-Za-z0-9_.\-]+)*$`)

// SafePath reports whether a namespace or mount path can be written into a
// quoted policy path without changing the meaning of the policy. Letters,
// digits, "_", "." and "-" are allowed in any position of a segment, so a
// name such as "_ops", "-edge" or ".hidden" is fine: inside a quoted HCL
// string none of these characters is special. What is refused is everything
// that could act as policy syntax or break out of the string: "+" and "*"
// (wildcards), quotes, backslashes, "$" and "%" (template introducers),
// white space and control characters. The segments "." and ".." are refused
// as well; no real namespace or mount has such a name.
//
// It is the only validator for generated policies, used for namespaces and
// for mounts alike, so the two cannot disagree.
func SafePath(path string) bool {
	if !safePath.MatchString(path) {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// Generate returns the static discovery policy, followed by one copy of its
// per-namespace section (sys/ and identity/ paths) for every namespace
// given. In a copy every path is prefixed with the namespace path, which is
// how a policy in the root namespace grants access inside a child namespace.
// Namespace names are always written out in full; wildcards are deliberately
// not used for them. Rules for mounts are not part of this package: they are
// generated from the real mount tables by "bao-discovery -generate-policy".
//
// A namespace whose path is not a SafePath is left out and returned in
// skipped; it never aborts the generation, because one unusual name must
// not cost the operator the policy for the whole cluster.
func Generate(namespaces []string) (policy string, skipped []string, err error) {
	begin := strings.Index(Discovery, beginMarker)
	end := strings.Index(Discovery, endMarker)
	if begin < 0 || end < begin {
		return "", nil, fmt.Errorf("the embedded policy is missing its section markers")
	}
	// Strip comment lines from the repeated copies; the explanations are in
	// the first copy.
	var stanzas []string
	for _, line := range strings.Split(Discovery[begin+len(beginMarker):end], "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		stanzas = append(stanzas, line)
	}
	section := strings.TrimSpace(strings.Join(stanzas, "\n"))
	// Collapse the blank lines left behind by removed comments.
	section = regexp.MustCompile(`\n{2,}`).ReplaceAllString(section, "\n")

	var b strings.Builder
	b.WriteString(strings.TrimRight(Discovery, "\n") + "\n")
	for _, ns := range namespaces {
		ns = strings.Trim(strings.TrimSpace(ns), "/")
		if ns == "" {
			continue
		}
		if !SafePath(ns) {
			skipped = append(skipped, ns)
			continue
		}
		fmt.Fprintf(&b, "\n# ---------------------------------------------------------------------------\n"+
			"# Per-namespace paths for namespace %q (generated copy of the section above).\n"+
			"# ---------------------------------------------------------------------------\n", ns)
		b.WriteString(pathLine.ReplaceAllString(section, `path "`+ns+`/$1"`))
		b.WriteString("\n")
	}
	return b.String(), skipped, nil
}
