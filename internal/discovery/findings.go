package discovery

import (
	"fmt"
	"sort"
	"strings"
)

// This file turns the collected inventory into migration findings.
//
// Editorial rules for every finding in this file:
//
//   - A finding states only what the collected data shows, plus properties of
//     OpenBao and Vault that are long-standing and documented (for example
//     that a non-exportable transit key cannot be exported).
//   - Where a statement about Vault Enterprise depends on the target version
//     or could not be confirmed while this tool was written, the text says
//     "verify" instead of asserting it.
//   - Severity is a plain-text label: BLOCKER means the item cannot be carried
//     over by copying configuration through the API and needs a decision;
//     WARN means manual work or verification is needed; INFO is context.
//   - There is no numeric score. The summary only counts.

// Finding categories, used to group the complexity summary.
const (
	catPlatform   = "Platform and topology"
	catNamespaces = "Namespaces"
	catPlugins    = "Plugins and mount types"
	catKV         = "KV secrets"
	catTransit    = "Transit keys"
	catPKI        = "PKI"
	catDynamic    = "Dynamic secrets and leases"
	catOther      = "SSH and TOTP"
	catAuth       = "Auth methods"
	catIdentity   = "Identity"
	catPolicies   = "Policies"
	catGovernance = "Audit, quotas and UI settings"
	catClients    = "Client-side compatibility"
	catCoverage   = "Coverage"
)

// maxEvidence bounds the evidence lines of one finding so that reports stay
// readable on large clusters. The full data is always in report.json.
const maxEvidence = 25

// findings accumulates the result of Analyze.
type findings struct{ list []Finding }

func (f *findings) add(id, severity, category, title, detail, recommendation string, evidence []string) {
	if len(evidence) > maxEvidence {
		more := len(evidence) - maxEvidence
		evidence = append(evidence[:maxEvidence:maxEvidence], fmt.Sprintf("... and %d more (see report.json)", more))
	}
	if evidence == nil {
		evidence = []string{}
	}
	f.list = append(f.list, Finding{
		ID: id, Severity: severity, Category: category, Title: title,
		Detail: detail, Evidence: evidence, Recommendation: recommendation,
	})
}

// coverageIndex answers "was this actually collected?" for the rules below.
//
// It keeps two views of every coverage entry. The status is the one shown in
// the coverage section. The count status answers a narrower question: is the
// NUMBER of objects the collector found complete? The two differ in one
// case: when only -max-detail-reads cut a collector short, the objects were
// all listed and counted, and merely not all read, so their number is exact
// although the collector is PARTIAL.
//
// A namespace that is unavailable or was not reached has a single coverage
// entry ("namespace"). The index treats each of its per-namespace collectors
// as NOT COLLECTED, and remembers that the cluster has such a gap: every
// total over namespaces is then a lower bound, whatever it counts.
type coverageIndex struct {
	collectors map[string]string // collector + "\x00" + namespace -> count status
	mounts     map[string]string // namespace + "\x00" + mount -> worst status
	mountCount map[string]string // namespace + "\x00" + mount -> worst count status
	worst      map[string]string // collector -> worst count status in any namespace
	best       map[string]string // collector -> best count status in any namespace
	// gap is true when a namespace is unavailable or was not reached, or
	// when the namespace walk itself was incomplete, so that namespaces may
	// exist which the report does not list.
	gap bool
}

var statusRank = map[string]int{"": 0, StatusOK: 1, StatusPartial: 2, StatusNotCollected: 3}

// CountStatus returns the status of the numbers a coverage entry produced
// (see coverageIndex).
func (e CoverageEntry) CountStatus() string { return countStatus(e) }

// countStatus returns the status of the numbers a coverage entry produced.
func countStatus(e CoverageEntry) string {
	if e.noCount {
		return StatusNotCollected
	}
	if e.Status == StatusPartial && e.Failed == 0 && e.gaps == 0 && len(e.Limits) > 0 && e.detailLimits == len(e.Limits) {
		return StatusOK
	}
	return e.Status
}

func indexCoverage(rep *Report) *coverageIndex {
	c := &coverageIndex{collectors: map[string]string{}, mounts: map[string]string{}, mountCount: map[string]string{}, worst: map[string]string{}, best: map[string]string{}}
	record := func(collector, status string) {
		if statusRank[status] > statusRank[c.worst[collector]] {
			c.worst[collector] = status
		}
		if b, seen := c.best[collector]; !seen || statusRank[status] < statusRank[b] {
			c.best[collector] = status
		}
	}
	for _, e := range rep.Coverage.Collectors {
		cs := countStatus(e)
		record(e.Collector, cs)
		if e.Collector == "namespaces" && e.Status != StatusOK {
			c.gap = true
		}
		if e.Mount == "" {
			c.collectors[e.Collector+"\x00"+e.Namespace] = cs
			continue
		}
		key := e.Namespace + "\x00" + e.Mount
		if statusRank[e.Status] > statusRank[c.mounts[key]] {
			c.mounts[key] = e.Status
		}
		if statusRank[cs] > statusRank[c.mountCount[key]] {
			c.mountCount[key] = cs
		}
	}
	for _, ns := range rep.Namespaces {
		if ns.Unavailable == "" && !ns.NotReached {
			continue
		}
		c.gap = true
		for _, name := range namespaceCollectors {
			key := name + "\x00" + displayNS(ns.Path)
			if _, exists := c.collectors[key]; !exists {
				c.collectors[key] = StatusNotCollected
				record(name, StatusNotCollected)
			}
		}
	}
	return c
}

// index returns the coverage lookup of the report, building it when needed.
func (rep *Report) index() *coverageIndex {
	if rep.cov == nil {
		rep.cov = indexCoverage(rep)
	}
	return rep.cov
}

// collector returns the count status of a per-namespace collector.
func (c *coverageIndex) collector(ns *Namespace, name string) string {
	return c.collectors[name+"\x00"+displayNS(ns.Path)]
}

// combined returns the status that describes a number added up over all
// entries of the named collectors: OK when all are OK, NOT COLLECTED when
// none delivered anything, PARTIAL otherwise. Collectors whose name ends in
// "." are matched by prefix ("secrets." matches every secrets collector).
// seen reports whether any entry matched.
func (c *coverageIndex) combined(names ...string) (status string, seen bool) {
	worst, best := "", ""
	for name, w := range c.worst {
		match := false
		for _, n := range names {
			match = match || name == n || (strings.HasSuffix(n, ".") && strings.HasPrefix(name, n))
		}
		if !match {
			continue
		}
		if statusRank[w] > statusRank[worst] {
			worst = w
		}
		if b := c.best[name]; !seen || statusRank[b] < statusRank[best] {
			best = b
		}
		seen = true
	}
	switch {
	case !seen || worst == StatusOK:
		return StatusOK, seen
	case best == StatusNotCollected:
		return StatusNotCollected, seen
	}
	return StatusPartial, seen
}

// total returns the status of a cluster-wide total.
//
// sources are the collectors that produce the number. For a number that
// comes from inside mounts (KV secrets, roles, keys) these are the per-mount
// collectors, and lists names the mount-table collector that tells the tool
// which mounts exist. The status follows the sources alone, so that
// contents which were skipped or could not be read are NOT COLLECTED even
// though the mount table was read. The mount table only matters in two
// ways: when no mount of the kind is known, its status is the answer (no
// mount table, no knowledge), and when it is incomplete, a complete total
// becomes a lower bound. The same demotion applies when a namespace is
// missing from the report.
func (c *coverageIndex) total(sources []string, lists ...string) string {
	status, seen := c.combined(sources...)
	if len(lists) > 0 {
		listStatus, _ := c.combined(lists...)
		switch {
		case !seen:
			status = listStatus
		case status == StatusOK && listStatus != StatusOK:
			status = StatusPartial
		}
	}
	clusterWide := true
	for _, name := range append(append([]string{}, sources...), lists...) {
		clusterWide = clusterWide && strings.HasPrefix(name, "cluster.")
	}
	if c.gap && !clusterWide && status == StatusOK {
		status = StatusPartial
	}
	return status
}

// inventory returns the status of an inventory item of the summary. Finding
// titles use the same function, so that a title and the summary never
// disagree about whether a number is a lower bound.
func (c *coverageIndex) inventory(key string) string {
	sources, lists := inventorySources(key)
	return c.total(sources, lists...)
}

// Plural renders a count with its noun: "1 namespace", "2 namespaces",
// "0 namespaces". The plural form is passed in full, because English
// plurals are not regular ("policy", "policies").
func Plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Pick returns the singular or the plural form of a word (usually a verb:
// "is"/"are", "holds"/"hold") to agree with a count.
func Pick(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// qualify renders a count together with what is known about its
// completeness, so that a number is never stated more firmly than the
// collection behind it allows.
func qualify(n int, status string) string {
	switch status {
	case StatusNotCollected:
		return "not collected"
	case StatusPartial:
		return fmt.Sprintf("at least %d", n)
	}
	return fmt.Sprint(n)
}

// atLeast puts "at least " in front of a title number when status is not OK.
func atLeast(status string) string {
	if status != StatusOK && status != "" {
		return "at least "
	}
	return ""
}

// mountRef pairs a mount with its namespace for iteration.
type mountRef struct {
	ns *Namespace
	m  *Mount
	// status is the worst coverage status of the mount's collectors, or ""
	// when no type-specific collector exists for the mount.
	status string
	// counts is the same for the numbers of objects found in the mount; it
	// is OK when only -max-detail-reads cut the collector short.
	counts string
}

// count renders the size of a named collection of the mount: the number,
// "at least N" when the list was truncated or the collector was cut short,
// and "not collected" when the collection is missing because it could not
// be read.
func (x mountRef) count(name string) string {
	var c *Collection
	if x.m.Detail != nil {
		c = x.m.Detail.Collections[name]
	}
	switch {
	case c == nil && (x.status == StatusNotCollected || x.status == StatusPartial):
		return "not collected"
	case c == nil:
		return "0"
	case c.Truncated || x.counts == StatusPartial:
		return qualify(c.Count, StatusPartial)
	}
	return fmt.Sprint(c.Count)
}

// lower reports whether the size of a named collection of the mount is a
// lower bound.
func (x mountRef) lower(name string) bool {
	return x.collection(name).Truncated || x.counts == StatusPartial || x.counts == StatusNotCollected
}

// ref builds the mountRef of a mount.
func (rep *Report) ref(ns *Namespace, m *Mount) mountRef {
	key := displayNS(ns.Path) + "\x00" + m.Path
	return mountRef{ns, m, rep.index().mounts[key], rep.index().mountCount[key]}
}

func (x mountRef) label() string {
	return fmt.Sprintf("namespace %s, mount %s/", displayNS(x.ns.Path), x.m.Path)
}

// collection returns a named collection of the mount, or an empty one.
func (x mountRef) collection(name string) *Collection {
	if x.m.Detail != nil {
		if c := x.m.Detail.Collections[name]; c != nil {
			return c
		}
	}
	return &Collection{}
}

func secretMounts(rep *Report, types ...string) []mountRef {
	want := set(types...)
	var out []mountRef
	for _, ns := range rep.Namespaces {
		for _, m := range ns.SecretMounts {
			if len(types) == 0 || want[m.Type] {
				out = append(out, rep.ref(ns, m))
			}
		}
	}
	return out
}

func authMounts(rep *Report, types ...string) []mountRef {
	want := set(types...)
	var out []mountRef
	for _, ns := range rep.Namespaces {
		for _, m := range ns.AuthMounts {
			if len(types) == 0 || want[baseType(m.Type)] {
				out = append(out, rep.ref(ns, m))
			}
		}
	}
	return out
}

// Analyze applies every rule to the report and returns the findings sorted
// by severity and ID.
func Analyze(rep *Report) []Finding {
	rep.cov = indexCoverage(rep)
	f := &findings{}
	rulesPlatform(rep, f)
	rulesNamespaces(rep, f)
	rulesPlugins(rep, f)
	rulesKV(rep, f)
	rulesTransit(rep, f)
	rulesPKI(rep, f)
	rulesDynamic(rep, f)
	rulesSSHAndTOTP(rep, f)
	rulesAuth(rep, f)
	rulesIdentity(rep, f)
	rulesPolicies(rep, f)
	rulesGovernance(rep, f)
	rulesClients(rep, f)
	rulesCoverage(rep, f)

	rank := map[string]int{SeverityBlocker: 0, SeverityWarn: 1, SeverityInfo: 2}
	sort.SliceStable(f.list, func(i, j int) bool {
		if rank[f.list[i].Severity] != rank[f.list[j].Severity] {
			return rank[f.list[i].Severity] < rank[f.list[j].Severity]
		}
		return f.list[i].ID < f.list[j].ID
	})
	return f.list
}

func rulesPlatform(rep *Report, f *findings) {
	c := &rep.Cluster

	f.add("PLAT-001", SeverityInfo, catPlatform,
		fmt.Sprintf("Source cluster runs OpenBao %s", orUnknown(c.Version)),
		"OpenBao was forked from the Vault 1.14 code line (according to the OpenBao project, shortly after 1.14.8 and before the licence change) and the two products have diverged since. This report assumes an API-level migration: "+
			"configuration and secrets are read from OpenBao and written to a newly built Vault Enterprise cluster. "+
			"Whether Vault Enterprise can start from OpenBao storage or from an OpenBao Raft snapshot was not verified by this tool and must not be assumed; "+
			"the OpenBao project states that it makes no guarantees about storage compatibility with Vault.",
		"Confirm the migration approach with HashiCorp before detailed planning. Treat the target as a new cluster with its own initialisation, seal and root of trust.",
		[]string{"version: " + orUnknown(c.Version), "build date: " + orUnknown(c.BuildDate), "cluster name: " + orUnknown(c.ClusterName)})

	if c.VersionNote != "" {
		f.add("PLAT-006", SeverityInfo, catPlatform, "The server version is outside the range this tool was tested against",
			"This tool was run against "+TestedVersions+" while it was built. On any other version an API path may be missing, may have moved or may answer in a different shape, "+
				"and the tool then uses its most conservative behaviour. Counts and findings may be incomplete in ways the coverage section cannot show.",
			"Review the results with extra care: compare a sample of the counts (mounts, KV secrets, policies) with the server, and check requests.log for unexpected status codes.",
			[]string{c.VersionNote})
	}
	if c.NamespacesUnsupported {
		f.add("NS-003", SeverityInfo, catNamespaces, "This OpenBao version has no namespaces",
			"The server answered the namespace listing with \"unsupported path\". OpenBao has namespaces from version 2.3, so everything on this cluster lives in a single namespace.",
			"Decide whether the target Vault Enterprise cluster keeps the single-namespace layout or introduces namespaces as part of the migration.",
			[]string{"server version: " + orUnknown(c.Version)})
	}

	storage := orUnknown(c.StorageType)
	// A number that was not read is "not collected", never 0.
	clusterCount := func(n int, collector string) string {
		switch st := rep.index().collectors[collector+"\x00root"]; {
		case st == StatusNotCollected:
			return "not collected"
		case collector == "cluster.raft_configuration" && c.StorageType != "" && c.StorageType != "raft":
			return "not applicable (the storage type is not raft)"
		}
		return fmt.Sprint(n)
	}
	nodes := "nodes reported by sys/ha-status: " + clusterCount(c.NodeCount, "cluster.ha_status")
	ev := []string{"storage type: " + storage, fmt.Sprintf("HA enabled: %t", c.HAEnabled), nodes,
		"Raft peers: " + clusterCount(c.RaftPeers, "cluster.raft_configuration")}
	switch c.StorageType {
	case "raft":
		f.add("PLAT-002", SeverityInfo, catPlatform, "Integrated storage (Raft) is in use",
			"The source uses integrated storage, the same storage model HashiCorp recommends for Vault Enterprise. In an API-level migration the storage itself is not copied; the peer count and data volume are inputs for sizing the target.",
			"Size the target cluster from the inventory in this report and from the Raft data size on the source nodes.", ev)
	case "inmem":
		f.add("PLAT-002", SeverityWarn, catPlatform, "The server uses in-memory storage",
			"In-memory storage is what a development-mode server uses. Data on this server does not survive a restart, which suggests it is not the production cluster.",
			"Confirm that the tool was run against the intended cluster.", ev)
	case "":
		// Storage type unknown: covered by the coverage finding.
	default:
		f.add("PLAT-002", SeverityWarn, catPlatform, fmt.Sprintf("Storage backend is %q, not integrated storage", storage),
			"HashiCorp recommends integrated storage (Raft) for Vault Enterprise. In an API-level migration the source storage backend is not carried over, "+
				"so this mainly affects how the source is backed up and kept consistent during the migration, and how the target is sized.",
			"Plan the target on integrated storage and verify the storage backends supported by the target Vault Enterprise version.", ev)
	}

	seal := orUnknown(c.SealType)
	sealEv := []string{"seal type: " + seal}
	switch c.SealType {
	case "shamir":
		f.add("PLAT-003", SeverityInfo, catPlatform, "Shamir seal (manual unseal) is in use",
			"The target Vault Enterprise cluster is initialised separately and receives its own unseal keys; the OpenBao unseal keys are not reused.",
			"Decide whether the target keeps Shamir unseal or adopts an auto-unseal mechanism, and plan custody of the new key shares.", sealEv)
	case "static":
		f.add("PLAT-003", SeverityWarn, catPlatform, "The OpenBao \"static\" seal is in use",
			"The static seal is an OpenBao feature. To our knowledge Vault does not offer a seal of this type, so the target needs a different seal mechanism. Verify against the target version.",
			"Choose a supported seal (Shamir, a cloud KMS, Transit, or an HSM) for the target cluster.", sealEv)
	case "":
	default:
		detail := "The source uses auto-unseal. The target Vault Enterprise cluster needs its own seal configuration; seal configuration is not part of an API-level migration."
		if strings.Contains(c.SealType, "pkcs11") {
			detail += " HSM (PKCS#11) seals in Vault Enterprise depend on licence entitlements; verify them."
		}
		f.add("PLAT-003", SeverityInfo, catPlatform, fmt.Sprintf("Auto-unseal with seal type %q is in use", seal), detail,
			"Provision a separate KMS or HSM key for the target cluster rather than sharing the source cluster's key, and plan custody of the recovery keys.", sealEv)
	}

	f.add("PLAT-004", SeverityInfo, catPlatform, "No replication state exists on the source",
		"OpenBao has no performance or disaster-recovery replication. If the target design uses Vault Enterprise replication, it is a new design element rather than something to migrate.",
		"Decide on the target topology (single cluster, DR secondary, performance replication) as part of the design.",
		[]string{fmt.Sprintf("HA enabled: %t", c.HAEnabled), nodes})

	var wrapped []string
	for _, x := range secretMounts(rep) {
		if x.m.SealWrap && !internalMountTypes[x.m.Type] {
			wrapped = append(wrapped, x.label())
		}
	}
	if len(wrapped) > 0 {
		f.add("PLAT-005", SeverityInfo, catPlatform, "Mounts with seal wrapping enabled",
			"These mounts were created with seal_wrap=true. To our knowledge OpenBao does not implement seal wrapping, so the setting has no effect on the source. In Vault, seal wrapping is an Enterprise feature that depends on the seal type and on licence entitlements; verify both for the target before deciding whether the target mounts need it.",
			"Carry the setting over deliberately when recreating the mounts; it can only be set at mount time.", wrapped)
	}
}

func rulesNamespaces(rep *Report, f *findings) {
	if len(rep.Namespaces) <= 1 {
		return
	}
	depth := 0
	var ev, flagged []string
	for _, ns := range rep.Namespaces {
		if ns.Path == "" {
			continue
		}
		if d := strings.Count(ns.Path, "/") + 1; d > depth {
			depth = d
		}
		// Internal mounts (sys, identity, cubbyhole) are left out, as in the
		// inventory summary, so that the two sets of numbers agree.
		secretCount := 0
		for _, m := range ns.SecretMounts {
			if !internalMountTypes[m.Type] {
				secretCount++
			}
		}
		cov := rep.index()
		if ns.Unavailable != "" || ns.NotReached {
			ev = append(ev, fmt.Sprintf("%s (not collected)", ns.Path))
		} else {
			ev = append(ev, fmt.Sprintf("%s (secrets mounts: %s, auth mounts: %s, ACL policies: %s)", ns.Path,
				qualify(secretCount, cov.collector(ns, "mounts.secrets")), qualify(len(ns.AuthMounts), cov.collector(ns, "mounts.auth")),
				qualify(countPolicies(rep, ns).migratable, cov.collector(ns, "policies.acl"))))
		}
		if boolean(ns.Info, "locked") || boolean(ns.Info, "tainted") || ns.Unavailable != "" {
			entry := fmt.Sprintf("%s (locked=%t, tainted=%t)", ns.Path, boolean(ns.Info, "locked"), boolean(ns.Info, "tainted"))
			if ns.Unavailable != "" {
				entry += ": not collected: " + ns.Unavailable
			}
			flagged = append(flagged, entry)
		}
	}
	children := len(rep.Namespaces) - 1
	nsTitle := fmt.Sprintf("%s %s in use below the start namespace", Plural(children, "namespace", "namespaces"), Pick(children, "is", "are"))
	if rep.index().inventory("namespaces") != StatusOK {
		nsTitle = fmt.Sprintf("At least %s %s in use below the start namespace (the namespace walk was incomplete)", Plural(children, "namespace", "namespaces"), Pick(children, "is", "are"))
	}
	f.add("NS-001", SeverityInfo, catNamespaces, nsTitle,
		"Vault Enterprise supports namespaces, so the hierarchy can be recreated. Every namespace has its own mounts, policies and identity store and is migrated separately. "+
			"Namespace IDs and mount accessors will be different on the target.",
		"Recreate the namespace hierarchy first, then migrate each namespace. Review whether the existing hierarchy is still the desired design.",
		append([]string{fmt.Sprintf("maximum depth: %d", depth), "the mount counts leave out the internal sys, identity and cubbyhole mounts, and the policy counts leave out the built-in policies and the policies of the token used for this run"}, ev...))
	if len(flagged) > 0 {
		f.add("NS-002", SeverityWarn, catNamespaces, "Some namespaces are locked, tainted or otherwise unavailable",
			"A locked namespace rejects API requests, and a tainted namespace is in the process of being deleted. This tool does not send requests to such a namespace, so its contents are missing from this report. "+
				"A namespace that answered with \"service unavailable\" for another reason (for example because it is sealed) is listed here as well.",
			"Clarify whether each of these namespaces is in scope. A locked namespace that is in scope has to be unlocked by its administrator, and a sealed one unsealed, before the tool is run again. "+
				"A tainted namespace is being deleted and normally does not need to be migrated; confirm that with its owner.", flagged)
	}
}

func rulesPlugins(rep *Report, f *findings) {
	var external []string
	for _, p := range rep.Cluster.Plugins {
		if !p.Builtin {
			external = append(external, fmt.Sprintf("catalogue: %s plugin %q version %s", p.Type, p.Name, orUnknown(p.Version)))
		}
	}
	var unknown []string
	for _, x := range append(secretMounts(rep), authMounts(rep)...) {
		if x.m.External {
			external = append(external, fmt.Sprintf("%s runs external plugin type %q (%s)", x.label(), x.m.Type, orUnknown(x.m.RunningPluginVersion)))
		}
		if !x.m.KnownInVault {
			unknown = append(unknown, fmt.Sprintf("%s has type %q", x.label(), x.m.Type))
		}
	}
	if len(external) > 0 {
		f.add("PLUG-001", SeverityWarn, catPlugins, "External plugins are registered or in use",
			"External plugins are separate binaries registered in the plugin catalogue. Check each one against the target Vault version first: according to the OpenBao 2.7.0 release notes, OpenBao moved the LDAP, Kerberos and RADIUS auth methods and the LDAP secrets engine out of its main binary, "+
				"so on OpenBao 2.7 and later they appear here as external plugins, while Vault ships plugins of the same names built in (verify for the target version). "+
				"A plugin without a built-in equivalent in Vault must be obtained or built for the target, registered there, and tested. "+
				"A plugin built against the OpenBao SDK is not guaranteed to work with Vault; verify each plugin with its vendor or maintainer.",
			"For each external plugin, first check whether the target Vault version has it built in. Otherwise identify its source and owner and confirm a Vault-compatible build exists, or plan a replacement.", external)
	}
	if len(unknown) > 0 {
		f.add("PLUG-002", SeverityWarn, catPlugins, "Mount types that are not in this tool's list of Vault built-in plugins",
			"The tool carries a list of plugin names that ship with HashiCorp Vault. These mounts use a type that is not on the list. The list may be incomplete or out of date, so this is a prompt to verify, not a statement that the type is unsupported.",
			"Verify that the target Vault Enterprise version provides each of these mount types, or plan an alternative.", unknown)
	}

	var db []string
	for _, x := range secretMounts(rep, "database") {
		for _, it := range x.collection("connections").Items {
			if p := str(it.Attributes, "plugin_name"); p != "" && !vaultDatabasePlugins[p] {
				db = append(db, fmt.Sprintf("%s connection %q uses %s", x.label(), it.Name, p))
			}
		}
	}
	if len(db) > 0 {
		f.add("PLUG-003", SeverityWarn, catPlugins, "Database plugins that are not in this tool's list of Vault built-in database plugins",
			"These database connections use a plugin name that is not on the tool's list of database plugins shipped with Vault. Verify availability in the target version; a different plugin or an external plugin may be required.",
			"Verify plugin availability for each connection and test credential generation on the target before cutover.", db)
	}

	total := 0
	var ek []string
	for _, ns := range rep.Namespaces {
		if ns.ExternalKeyConfigs > 0 {
			total += ns.ExternalKeyConfigs
			ek = append(ek, fmt.Sprintf("namespace %s: %s", displayNS(ns.Path), Plural(ns.ExternalKeyConfigs, "external key configuration", "external key configurations")))
		}
	}
	if total > 0 {
		f.add("PLUG-004", SeverityWarn, catPlugins, "OpenBao external key configurations exist",
			"The sys/external-keys API is specific to OpenBao. Mounts that use keys held in an external KMS or HSM through this feature need an equivalent design on Vault Enterprise (for example managed keys); verify the options for the target version.",
			"Identify which mounts use external keys and design the equivalent on the target.", ek)
	}
}

func rulesKV(rep *Report, f *findings) {
	mounts := secretMounts(rep, "kv")
	if len(mounts) == 0 {
		return
	}
	var sizing, history, extras, partial, v1 []string
	secrets, versions, complete := 0, 0, 0
	skipped := ""
	for _, area := range rep.Options.Skip {
		if area == "kv" || area == "secrets" {
			skipped = "-skip " + area
		}
	}
	for _, x := range mounts {
		isV1 := str(x.m.Options, "version") != "2"
		if x.m.Detail == nil || x.m.Detail.KV == nil {
			// Skipping KV on request is not a defect of the walk, so it is
			// stated as what it is and does not raise KV-005.
			why := "not collected"
			if skipped != "" {
				why = "not collected (skipped with " + skipped + ")"
			} else {
				partial = append(partial, x.label()+": not walked")
			}
			sizing = append(sizing, x.label()+": "+why)
			if isV1 {
				v1 = append(v1, x.label()+": secrets "+why)
			}
			continue
		}
		k := x.m.Detail.KV
		// A walk is complete only when nothing cut it short and no request
		// of the mount's collector failed. Otherwise every count of the
		// mount is a lower bound, or, when nothing could be listed at all,
		// not a count.
		st := StatusOK
		switch {
		case x.status == StatusNotCollected:
			st = StatusNotCollected
		case k.Truncated || k.FoldersNotListed > 0 || k.MetadataUnavailable > 0 || x.status == StatusPartial:
			st = StatusPartial
		}
		if st == StatusOK {
			complete++
		}
		secrets += k.SecretCount
		versions += k.TotalVersions
		if k.Version == 1 {
			v1 = append(v1, fmt.Sprintf("%s: secrets: %s", x.label(), qualify(k.SecretCount, st)))
			sizing = append(sizing, fmt.Sprintf("%s (KV v1): secrets: %s, depth %d", x.label(), qualify(k.SecretCount, st), k.MaxDepth))
		} else {
			sizing = append(sizing, fmt.Sprintf("%s (KV v2): secrets: %s, stored versions: %s, depth %d", x.label(), qualify(k.SecretCount, st), qualify(k.TotalVersions, st), k.MaxDepth))
		}
		if k.SecretsWithHistory > 0 || k.DeletedVersions > 0 || k.DestroyedVersions > 0 || k.ScheduledDeletionVersions > 0 {
			history = append(history, fmt.Sprintf("%s: %s with more than one version, %s, %s, %s whose current version is deleted or destroyed, %s scheduled for deletion by delete_version_after",
				x.label(), Plural(k.SecretsWithHistory, "secret", "secrets"), Plural(k.DeletedVersions, "soft-deleted version", "soft-deleted versions"), Plural(k.DestroyedVersions, "destroyed version", "destroyed versions"),
				Plural(k.SecretsCurrentlyDeleted, "secret", "secrets"), Plural(k.ScheduledDeletionVersions, "live version", "live versions")))
		}
		cfg := object(x.m.Detail.Config, "config")
		dva := str(cfg, "delete_version_after")
		mountTuned := integer(cfg, "max_versions") != 0 || boolean(cfg, "cas_required") || (dva != "" && dva != "0s")
		if k.SecretsWithCustomMetadata > 0 || k.SecretsWithOwnSettings > 0 || mountTuned {
			extras = append(extras, fmt.Sprintf("%s: %s with custom metadata, %s with per-secret settings, mount config max_versions=%d cas_required=%t delete_version_after=%s",
				x.label(), Plural(k.SecretsWithCustomMetadata, "secret", "secrets"), Plural(k.SecretsWithOwnSettings, "secret", "secrets"), integer(cfg, "max_versions"), boolean(cfg, "cas_required"), orUnknown(dva)))
		}
		if k.Truncated || k.FoldersNotListed > 0 || k.MetadataUnavailable > 0 {
			partial = append(partial, fmt.Sprintf("%s: truncated=%t (%s), folders not listed=%d, secrets without readable metadata=%d",
				x.label(), k.Truncated, orUnknown(k.TruncatedReason), k.FoldersNotListed, k.MetadataUnavailable))
		}
	}
	// The title follows the same status as the summary line for KV
	// secrets, so the two cannot disagree about lower bounds.
	nMounts := Plural(len(mounts), "KV mount", "KV mounts")
	content := fmt.Sprintf("%s and %s", Plural(secrets, "secret", "secrets"), Plural(versions, "stored version", "stored versions"))
	kvTitle := fmt.Sprintf("%s %s %s", nMounts, Pick(len(mounts), "holds", "hold"), content)
	switch st := rep.index().inventory("kv_secrets"); {
	case complete == 0 && secrets == 0 && st != StatusOK:
		kvTitle = fmt.Sprintf("%s%s %s; their contents were not collected", capitalAtLeast(rep.index().inventory("secret_mounts")), nMounts, Pick(len(mounts), "exists", "exist"))
		if skipped != "" {
			kvTitle += " (skipped with " + skipped + ")"
		}
	case complete < len(mounts):
		kvTitle = fmt.Sprintf("At least %s in %s (lower bounds: %d of the mounts %s walked completely)", content, nMounts, complete, Pick(complete, "was", "were"))
	case st != StatusOK:
		kvTitle = fmt.Sprintf("At least %s in %s (lower bounds: %s)", content, nMounts, rep.index().why())
	}
	f.add("KV-001", SeverityInfo, catKV, kvTitle,
		"KV data is migrated by reading every secret from OpenBao and writing it to Vault Enterprise. The counts determine how long the copy runs and how it should be batched. No secret value was read to produce them.",
		"Use the per-mount counts to plan copy batches and a verification step (for example comparing key counts and metadata per mount).", sizing)
	if len(history) > 0 {
		f.add("KV-002", SeverityWarn, catKV, "KV version history cannot be reproduced exactly through the API",
			"Secrets written to the target become new versions there. Copying only the current version drops the history. Replaying all versions keeps their order, but creation times will be those of the migration, "+
				"destroyed versions have no data left to copy, soft-deleted versions have to be undeleted on the source or skipped, and version numbers will not line up where older versions were already pruned. "+
				"Versions that are scheduled for deletion (delete_version_after) are still readable today; whether they still exist at cutover depends on their remaining lifetime, and on the target their lifetime starts again when they are written.",
			"Decide with the secret owners whether only current versions or the full history are migrated, and how soft-deleted secrets are treated.", history)
	}
	if len(extras) > 0 {
		f.add("KV-003", SeverityInfo, catKV, "KV mounts or secrets carry settings beyond their data",
			"Mount configuration (max_versions, cas_required, delete_version_after), per-secret settings and custom metadata are stored separately from the secret data and need their own copy step through the config and metadata endpoints. "+
				"If cas_required is enabled, the copy process must send check-and-set values.",
			"Include mount configuration and secret metadata in the migration procedure.", extras)
	}
	if len(v1) > 0 {
		f.add("KV-004", SeverityInfo, catKV, "KV version 1 mounts are present",
			"KV version 1 mounts can be recreated as version 1 on the target. Upgrading them to version 2 changes the API paths clients use and is best treated as a separate change.",
			"Keep the KV version unchanged during the migration unless there is a reason to combine the changes.", v1)
	}
	if len(partial) > 0 {
		f.add("KV-005", SeverityWarn, catKV, "KV inventory is incomplete for some mounts",
			"The walk of these mounts was cut short or parts could not be read. Their counts are lower bounds.",
			"Check the coverage section for the reason given for each mount. Where a limit was reached, rerun with a higher -max-list or -max-kv-secrets; where permission was denied, generate the discovery policy again; then use the numbers for planning.", partial)
	}
}

func rulesTransit(rep *Report, f *findings) {
	var locked, exportable, derived, xchacha []string
	nLocked, nExportable, nKeys := 0, 0, 0
	keysLower := rep.index().inventory("transit_keys") != StatusOK
	for _, x := range secretMounts(rep, "transit") {
		keysLower = keysLower || x.lower("keys")
		nKeys += x.collection("keys").Count
		for _, it := range x.collection("keys").Items {
			a := it.Attributes
			if a == nil {
				continue
			}
			desc := fmt.Sprintf("%s key %q: type %s, versions: %v, min_decryption_version %d", x.label(), it.Name, orUnknown(str(a, "type")), orUnknownValue(a["version_count"]), integer(a, "min_decryption_version"))
			if boolean(a, "exportable") {
				nExportable++
				exportable = append(exportable, desc+fmt.Sprintf(", allow_plaintext_backup %t", boolean(a, "allow_plaintext_backup")))
			} else {
				nLocked++
				locked = append(locked, desc)
			}
			if strings.HasPrefix(str(a, "type"), "xchacha20") {
				xchacha = append(xchacha, desc)
			}
			if boolean(a, "derived") || boolean(a, "convergent_encryption") {
				derived = append(derived, fmt.Sprintf("%s key %q: derived=%t convergent_encryption=%t", x.label(), it.Name, boolean(a, "derived"), boolean(a, "convergent_encryption")))
			}
		}
	}
	if nLocked > 0 {
		f.add("TRANSIT-001", SeverityBlocker, catTransit, countTitle(nLocked, nLocked+nExportable, nKeys, keysLower, Pick(nLocked, "transit key is not exportable", "transit keys are not exportable"), "transit keys", Pick(nLocked, "is not exportable", "are not exportable")),
			"A transit key with exportable=false cannot be read out of OpenBao through the API. Ciphertext, signatures and HMACs produced with such a key can only be processed by a cluster that holds the same key material, so these keys cannot simply be recreated on Vault Enterprise. "+
				"The usual options are: (a) the key owner marks the key exportable on the source, which cannot be undone and is a security decision, then the key is exported and imported into Vault; "+
				"or (b) a new key is created in Vault and applications re-encrypt their data during a transition period in which both clusters run (decrypt with OpenBao, encrypt with Vault). Option (b) is not possible for existing signatures. "+
				"The transit backup and restore endpoints are a variant of option (a): a backup carries a key with all its versions, but it can only be taken when both exportable and allow_plaintext_backup are set on the key, and neither setting can be turned off again.",
			"Agree an approach per key with its owner. Verify with HashiCorp how exported key versions are imported into Vault Enterprise for each key type, and verify OpenBao-to-Vault backup compatibility before relying on backup and restore. Test decryption of sample ciphertext on the target before cutover.", locked)
	}
	if nExportable > 0 {
		f.add("TRANSIT-002", SeverityWarn, catTransit, countTitle(nExportable, nLocked+nExportable, nKeys, keysLower, Pick(nExportable, "transit key is exportable and can be moved with an export and import procedure", "transit keys are exportable and can be moved with an export and import procedure"), "transit keys", Pick(nExportable, "is exportable and can be moved with an export and import procedure", "are exportable and can be moved with an export and import procedure")),
			"Exportable keys can be read with the transit export endpoint and brought into Vault Enterprise through its key import (bring-your-own-key) endpoints. Every key version that is still needed for decryption or verification has to be moved, and exported key material must be protected in transit. "+
				"Alternatively, the transit backup and restore endpoints move a key with all its versions in one step; a backup additionally requires allow_plaintext_backup to be set on the key (shown per key below), which, like exportable, cannot be turned off again. "+
				"This tool called neither the export nor the backup endpoint.",
			"Write and rehearse an export and import procedure. Verify that the import supports each key type in use and preserves version numbers, because ciphertext embeds the key version. If backup and restore is preferred, verify OpenBao-to-Vault backup compatibility with HashiCorp first.", exportable)
	}
	if len(xchacha) > 0 {
		f.add("TRANSIT-004", SeverityWarn, catTransit, "Transit keys use the key type xchacha20-poly1305",
			"OpenBao offers the transit key type xchacha20-poly1305. To our knowledge Vault's transit engine has no key type of that name (a backup and import test against a Vault 2.2.2 community server found none), so these keys may have no destination on the target and data encrypted with them would have to be re-encrypted with another key type while the source still runs. Verify against the target version.",
			"Verify whether the target Vault Enterprise version supports this key type. If it does not, plan re-encryption of the data protected by these keys.", xchacha)
	}
	if len(derived) > 0 {
		f.add("TRANSIT-003", SeverityWarn, catTransit, "Transit keys use key derivation or convergent encryption",
			"Derived and convergent keys depend on the derivation algorithm and context handling of the server. After moving such a key, verify that existing ciphertext decrypts and that convergent encryption yields the same ciphertext as before, since applications may rely on that for lookups.",
			"Include these keys in pre-cutover tests with real sample ciphertext.", derived)
	}
}

func rulesPKI(rep *Report, f *findings) {
	var roots, inters, acme, cel, stored, urls []string
	nIssuers, nInspected := 0, 0
	issuersLower := rep.index().inventory("pki_issuers") != StatusOK
	for _, x := range secretMounts(rep, "pki") {
		issuersLower = issuersLower || x.lower("issuers")
		nIssuers += x.collection("issuers").Count
		for _, it := range x.collection("issuers").Items {
			a := it.Attributes
			if a != nil {
				nInspected++
			}
			if a == nil || !boolean(a, "has_key_in_mount") {
				continue
			}
			desc := fmt.Sprintf("%s issuer %s (name %q): subject %s, expires %s, key algorithm %s", x.label(), it.Name, str(a, "issuer_name"), orUnknown(str(a, "subject")), orUnknown(str(a, "not_after")), orUnknown(str(a, "public_key_algorithm")))
			if boolean(a, "is_root") {
				roots = append(roots, desc)
			} else {
				inters = append(inters, desc)
			}
		}
		if x.m.Detail == nil {
			continue
		}
		if boolean(object(x.m.Detail.Config, "acme"), "enabled") {
			acme = append(acme, fmt.Sprintf("%s: ACME enabled, eab_policy=%s", x.label(), orUnknown(str(object(x.m.Detail.Config, "acme"), "eab_policy"))))
		}
		if n := x.collection("cel_roles").Count; n > 0 {
			cel = append(cel, fmt.Sprintf("%s: %s", x.label(), Plural(n, "CEL role", "CEL roles")))
		}
		sc, rc := x.collection("stored_certificates"), x.collection("revoked_certificates")
		if sc.Count > 0 || rc.Count > 0 {
			stored = append(stored, fmt.Sprintf("%s: %s%s, %d revoked%s", x.label(), Plural(sc.Count, "stored certificate", "stored certificates"), lowerBound(sc), rc.Count, lowerBound(rc)))
		}
		u := object(x.m.Detail.Config, "urls")
		for _, k := range []string{"issuing_certificates", "crl_distribution_points", "ocsp_servers", "delta_crl_distribution_points"} {
			if list, ok := u[k].([]any); ok && len(list) > 0 {
				urls = append(urls, fmt.Sprintf("%s: %s = %v", x.label(), k, list))
			}
		}
	}
	const keyText = "The private key of an existing PKI issuer cannot be read through the OpenBao API. An issuer can therefore only be recreated on Vault Enterprise with the same key if the organisation holds a copy of that key outside OpenBao " +
		"(for example because it was generated externally and imported, or was exported when it was generated). "
	if len(roots) > 0 {
		f.add("PKI-001", SeverityBlocker, catPKI, countTitle(len(roots), nInspected, nIssuers, issuersLower, Pick(len(roots), "root CA issuer has its private key inside OpenBao", "root CA issuers have their private key inside OpenBao"), "PKI issuers", Pick(len(roots), "is a root CA with its private key inside OpenBao", "are root CAs with their private key inside OpenBao")),
			keyText+"Without such a copy, a new root must be created for the target, and every system that trusts the current root needs the new root distributed to it (or the new CA is cross-signed by the old one while the old cluster still runs).",
			"Establish for each root whether its key exists outside OpenBao. If not, plan a root rollover with a trust distribution period before cutover.", roots)
	}
	if len(inters) > 0 {
		f.add("PKI-002", SeverityWarn, catPKI, countTitle(len(inters), nInspected, nIssuers, issuersLower, Pick(len(inters), "intermediate CA issuer has its private key inside OpenBao", "intermediate CA issuers have their private key inside OpenBao"), "PKI issuers", Pick(len(inters), "is an intermediate CA with its private key inside OpenBao", "are intermediate CAs with their private key inside OpenBao")),
			keyText+"Without such a copy, the usual approach is to generate a new intermediate in Vault Enterprise and have it signed by the same parent CA, so that existing trust chains keep working.",
			"Plan new intermediates signed by the existing parent CA, and schedule the signing with the owner of the parent.", inters)
	}
	if len(stored) > 0 || len(urls) > 0 {
		f.add("PKI-003", SeverityWarn, catPKI, "Issued certificates stay tied to the source cluster for revocation",
			"Certificates already issued remain valid until they expire. Their revocation information (CRL and OCSP) is produced by the issuer in OpenBao, and the AIA and CRL URLs embedded in them point wherever the mount's URL configuration pointed at issuance. "+
				"The store of issued and revoked certificates is not something an API-level migration copies.",
			"Decide how revocation is handled for certificates issued by OpenBao until they expire: keep the old issuer reachable, publish a final long-lived CRL at the same URL, or reissue. Make sure the embedded URLs keep resolving.",
			append(stored, urls...))
	}
	if len(acme) > 0 {
		f.add("PKI-004", SeverityWarn, catPKI, "ACME is enabled on PKI mounts",
			"ACME accounts, orders and external account bindings live in the PKI mount's storage and are not copied by an API-level migration. ACME clients will have to register again against the directory URL of the target. Verify that the ACME settings in use are available in the target version.",
			"Inventory the ACME clients, and plan their re-registration and the directory URL change.", acme)
	}
	if len(cel) > 0 {
		f.add("PKI-005", SeverityWarn, catPKI, "CEL-based PKI roles are defined",
			"CEL roles (the pki cel/roles API) are an OpenBao feature. To our knowledge Vault has no equivalent API, so these roles have to be re-expressed as standard PKI roles, possibly combined with Vault Enterprise features such as Sentinel policies or the certificate issuance external policy service (CIEPS); verify which of them the target version and licence offer.",
			"Review each CEL role with its owner and design the equivalent on the target.", cel)
	}
}

func rulesDynamic(rep *Report, f *findings) {
	// DYN-001. The title says how many leases were counted and, when that
	// number is not the whole truth, why: the request budget, a stopped
	// run, a failed request, or a namespace that could not be collected.
	// Each cause has its own remedy, so they are not folded into one
	// sentence about an "incomplete walk".
	total, walked, budget, requests := 0, 0, 0, 0
	var lev, causes []string
	cause := func(c string) {
		for _, existing := range causes {
			if existing == c {
				return
			}
		}
		causes = append(causes, c)
	}
	for _, ns := range rep.Namespaces {
		name := displayNS(ns.Path)
		st := rep.index().collector(ns, "leases")
		switch {
		case ns.Unavailable != "" || ns.NotReached:
			lev = append(lev, fmt.Sprintf("namespace %s: leases were not collected (the namespace was not collected)", name))
			cause("namespaces that were not collected are not included")
			continue
		case st == StatusNotCollected:
			lev = append(lev, fmt.Sprintf("namespace %s: leases were not collected", name))
			cause("the leases of some namespaces could not be read")
			continue
		}
		walked++
		total += ns.Leases.Total
		if ns.Leases.Truncated || st == StatusPartial {
			requests += ns.Leases.Requests
		}
		switch {
		case ns.Leases.BudgetReached:
			budget++
			lev = append(lev, fmt.Sprintf("namespace %s: the lease walk stopped at its budget after %s; the counts for this namespace are lower bounds", name, Plural(ns.Leases.Requests, "LIST request", "LIST requests")))
			cause("the walk reached -max-lease-requests")
		case ns.Leases.Truncated || st == StatusPartial:
			lev = append(lev, fmt.Sprintf("namespace %s: the lease walk was incomplete (see the coverage section); the counts for this namespace are lower bounds", name))
			cause("the walk was cut short, see the coverage section")
		}
		for _, p := range sortedKeys(ns.Leases.ByPrefix) {
			lev = append(lev, fmt.Sprintf("namespace %s: %s: %s", name, p, Plural(ns.Leases.ByPrefix[p], "lease", "leases")))
		}
	}
	// Nothing is raised when leases were not collected anywhere: that is a
	// coverage gap (COV-001), not a statement about leases. A walk that was
	// cut short is different: it proves nothing about the part it did not
	// reach, so the finding is raised even when the count so far is zero.
	if walked > 0 && (total > 0 || len(causes) > 0) {
		title := fmt.Sprintf("%s %s counted and will not carry over", Plural(total, "active lease", "active leases"), Pick(total, "was", "were"))
		switch {
		case total == 0:
			title = fmt.Sprintf("The lease count is unknown (walk stopped after %s); leases will not carry over", Plural(requests, "request", "requests"))
		case len(causes) > 0:
			title = fmt.Sprintf("At least %s %s (lower bound: %s) and will not carry over", Plural(total, "active lease", "active leases"), Pick(total, "exists", "exist"), strings.Join(causes, "; "))
		}
		recommendation := "Plan the cutover so that outstanding leases are either left to expire or revoked on the source, and make sure clients handle re-authentication."
		if budget > 0 {
			recommendation += " To count all leases, rerun with a higher -max-lease-requests."
		}
		f.add("DYN-001", SeverityWarn, catDynamic, title,
			"Leases track tokens and dynamic credentials issued by OpenBao. They are not migrated. Credentials that OpenBao created in target systems stay valid until their TTL ends or OpenBao revokes them; Vault Enterprise will not know about them. "+
				"After cutover every client has to authenticate to Vault and request new credentials.",
			recommendation, lev)
	}

	var cfg, static []string
	for _, x := range secretMounts(rep, "database", "rabbitmq", "ldap", "openldap", "kubernetes") {
		switch x.m.Type {
		case "database":
			conns := x.collection("connections")
			if conns.Count > 0 || x.status == StatusNotCollected || x.status == StatusPartial {
				cfg = append(cfg, fmt.Sprintf("%s: database connections: %s, dynamic roles: %s", x.label(), x.count("connections"), x.count("roles")))
			}
			if n := x.collection("static_roles").Count; n > 0 {
				static = append(static, fmt.Sprintf("%s: database static roles: %s", x.label(), x.count("static_roles")))
			}
		case "ldap", "openldap":
			cfg = append(cfg, fmt.Sprintf("%s: LDAP secrets engine, dynamic roles: %s", x.label(), x.count("dynamic_roles")))
			if n := x.collection("static_roles").Count; n > 0 {
				static = append(static, fmt.Sprintf("%s: LDAP static roles: %s", x.label(), x.count("static_roles")))
			}
		default:
			cfg = append(cfg, fmt.Sprintf("%s: %s secrets engine, roles: %s", x.label(), x.m.Type, x.count("roles")))
		}
	}
	if len(cfg) > 0 {
		f.add("DYN-002", SeverityWarn, catDynamic, "Secrets engines hold connection credentials that cannot be read back",
			"The privileged credentials these engines use to reach their target systems are write-only: the API does not return them. They must be supplied again when the engines are configured on Vault Enterprise. "+
				"Where OpenBao has rotated such a credential (for example with the database rotate-root operation), only OpenBao knows the current value, and a new privileged credential has to be provisioned in the target system for Vault.",
			"For each connection, identify the owner of the privileged account and arrange a credential for the target cluster. Role definitions can be copied through the API.", cfg)
	}
	if len(static) > 0 {
		f.add("DYN-003", SeverityWarn, catDynamic, "Static roles have passwords managed by OpenBao",
			"The current passwords of static-role accounts are rotated and stored by OpenBao. When Vault Enterprise takes over a static role it by default sets a new password, and from then on the two clusters must not both rotate the same account. "+
				"The Vault documentation describes options to skip that first rotation when a static role is imported (skip_import_rotation, in recent versions); verify whether the target version has them.",
			"Schedule the handover of each static account, and disable rotation on the source at cutover.", static)
	}

	var inline []string
	for _, x := range secretMounts(rep) {
		if x.m.Detail == nil {
			continue
		}
		findInlineCredentials(x.m.Detail.Config, x.label()+" configuration", &inline)
		for _, name := range sortedKeys(x.m.Detail.Collections) {
			for _, it := range x.m.Detail.Collections[name].Items {
				findInlineCredentials(it.Attributes, fmt.Sprintf("%s %s %q", x.label(), name, it.Name), &inline)
			}
		}
	}
	for _, ns := range rep.Namespaces {
		for _, m := range ns.AuthMounts {
			if m.Detail != nil {
				findInlineCredentials(m.Detail.Config, fmt.Sprintf("%s (namespace %s) configuration", m.Path, displayNS(ns.Path)), &inline)
			}
		}
	}
	if len(inline) > 0 {
		f.add("DYN-004", SeverityWarn, catDynamic, Plural(len(inline), "connection string", "connection strings")+" may contain inline credentials",
			"These connection strings do not use the {{username}} and {{password}} templates, and this tool could not establish that they are free of credentials, so their values were withheld from the report "+
				"(only the scheme and host are shown where they could be extracted safely). What the server returns depends on the form of the string: the password of a URL-form connection string (scheme://user:password@host) is masked by the server when the configuration is read, "+
				"whereas other forms, such as a MySQL data source name or a key=value string, are returned as they were configured, so a password embedded in one of those is readable by everyone who may read the connection configuration on the source "+
				"(the masking was observed on Vault and is present in the OpenBao 2.7 source code; verify on your version). In every form, an embedded password is not changed by root credential rotation, and it has to be supplied again when the connection is configured on Vault Enterprise.",
			"Review each connection string on the source. Where a credential is embedded, plan to configure the target with the username and password fields and the {{username}} and {{password}} templates instead, and consider rotating the embedded credential.", inline)
	}
}

// findInlineCredentials walks a sanitised object and reports every withheld
// connection string (see ConnectionValue in redact.go).
func findInlineCredentials(v any, where string, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		if t["inline_credentials"] == true {
			desc := where + ": value withheld"
			if scheme := str(t, "scheme"); scheme != "" {
				desc += ", scheme " + scheme
			}
			if host := str(t, "host"); host != "" {
				desc += ", host " + host
			}
			*out = append(*out, desc)
			return
		}
		for _, k := range sortedKeys(t) {
			findInlineCredentials(t[k], where+", field "+k, out)
		}
	case []any:
		for _, item := range t {
			findInlineCredentials(item, where, out)
		}
	}
}

// countTitle builds a finding title that does not overstate what was looked
// at. When every listed object was inspected it reads, for example, "3
// transit keys are not exportable"; when detail reads failed or were capped
// it reads "3 of 5 inspected transit keys are not exportable (2 more could
// not be inspected)". When the list of objects itself is incomplete (cut by
// -max-list, or part of the cluster was not collected), lower is true and
// the title starts with "At least", so that no title states a count more
// firmly than the collection allows. subject is the phrase for the first
// form, and inspectedNoun and predicate build the second; the caller picks
// singular or plural wording.
func countTitle(n, inspected, total int, lower bool, subject, inspectedNoun, predicate string) string {
	title := fmt.Sprintf("%d %s", n, subject)
	if inspected < total {
		title = fmt.Sprintf("%d of %d inspected %s %s (%d more could not be inspected)", n, inspected, inspectedNoun, predicate, total-inspected)
	}
	if lower {
		return "At least " + title
	}
	return title
}

// triState renders a boolean setting as "true", "false" or, when the
// configuration or the field could not be read, "unknown". A missing value
// must never be reported as "false".
func triState(cfg map[string]any, key string) string {
	if b, ok := cfg[key].(bool); ok {
		return fmt.Sprint(b)
	}
	return "unknown"
}

func rulesSSHAndTOTP(rep *Report, f *findings) {
	var ca, multi []string
	for _, x := range secretMounts(rep, "ssh") {
		if x.m.Detail == nil {
			continue
		}
		if configured, _ := x.m.Detail.Config["ca_configured"].(bool); configured {
			ca = append(ca, fmt.Sprintf("%s: SSH CA configured, roles: %s", x.label(), x.count("roles")))
		}
		if n := x.collection("issuers").Count; n > 1 {
			multi = append(multi, fmt.Sprintf("%s: %s", x.label(), Plural(n, "SSH issuer", "SSH issuers")))
		}
	}
	if len(ca) > 0 {
		f.add("SSH-001", SeverityWarn, catOther, "SSH certificate authorities are configured",
			"The private key of an SSH CA cannot be read through the API. Unless the organisation holds the key outside OpenBao (it was supplied at configuration time rather than generated), the target gets a new CA, and every host that trusts the current CA public key (TrustedUserCAKeys) and every client that trusts it for host certificates needs the new public key.",
			"Establish whether the CA keys exist outside OpenBao. If not, distribute the new CA public key alongside the old one before cutover.", ca)
	}
	if len(multi) > 0 {
		f.add("SSH-002", SeverityWarn, catOther, "SSH mounts with more than one issuer",
			"OpenBao allows several CA issuers in one SSH mount. To our knowledge a Vault SSH mount has a single CA, so these mounts may have to be split into several mounts on the target. Verify against the target version.",
			"Map each issuer and the roles that reference it to a mount on the target.", multi)
	}

	var totp []string
	n := 0
	totpLower := rep.index().inventory("totp_keys") != StatusOK
	for _, x := range secretMounts(rep, "totp") {
		totpLower = totpLower || x.lower("keys")
		if c := x.collection("keys"); c.Count > 0 {
			n += c.Count
			totp = append(totp, fmt.Sprintf("%s: TOTP keys: %s", x.label(), x.count("keys")))
		}
	}
	if n > 0 {
		f.add("TOTP-001", SeverityWarn, catOther, fmt.Sprintf("%s%s cannot be read back from OpenBao", capitalAtLeast(lowerStatus(totpLower)), Plural(n, "TOTP key", "TOTP keys")),
			"The TOTP secrets engine does not return the seed of an existing key, so the keys cannot be copied through the API. A key can be recreated on the target with the same seed only if the seed is held outside OpenBao, "+
				"for example because the key was imported from a third-party service or its seed was recorded when OpenBao generated it. Otherwise the key has to be created anew, and whatever shares the seed (an authenticator app or a third-party service) has to be enrolled again. "+
				"This tool listed the key names only.",
			"Establish for each TOTP key whether its seed exists outside OpenBao. Where it does not, plan re-enrolment, or keep the source available for TOTP until its users have moved.", totp)
	}
}

func rulesAuth(rep *Report, f *findings) {
	var approle, userpass, external, cel, cert, tokenRoles []string
	nRoles, nUsers := 0, 0
	rolesLower := rep.index().total([]string{"auth.approle"}, "mounts.auth") != StatusOK
	usersLower := rep.index().total([]string{"auth.userpass"}, "mounts.auth") != StatusOK
	for _, x := range authMounts(rep) {
		switch baseType(x.m.Type) {
		case "approle":
			c := x.collection("roles")
			withSecret := 0
			for _, it := range c.Items {
				if boolean(it.Attributes, "bind_secret_id") {
					withSecret++
				}
			}
			if c.Count > 0 {
				nRoles += c.Count
				rolesLower = rolesLower || x.lower("roles")
				inspected := 0
				for _, it := range c.Items {
					if it.Attributes != nil {
						inspected++
					}
				}
				approle = append(approle, fmt.Sprintf("%s: roles: %s, %d of the %s %s a secret ID", x.label(), x.count("roles"), withSecret, Plural(inspected, "inspected role", "inspected roles"), Pick(withSecret, "requires", "require")))
			}
		case "userpass":
			if c := x.collection("users"); c.Count > 0 {
				nUsers += c.Count
				usersLower = usersLower || x.lower("users")
				userpass = append(userpass, fmt.Sprintf("%s: users: %s", x.label(), x.count("users")))
			}
		case "kubernetes":
			cfg := object(detailConfig(x.m), "config")
			external = append(external, fmt.Sprintf("%s: Kubernetes auth, host %s, reviewer JWT set=%s, roles: %s", x.label(), orUnknown(str(cfg, "kubernetes_host")), triState(cfg, "token_reviewer_jwt_set"), x.count("roles")))
		case "jwt", "oidc":
			cfg := object(detailConfig(x.m), "config")
			kind := "JWT validation"
			switch {
			case cfg == nil:
				kind = "JWT or OIDC (the configuration could not be read, so which of the two is unknown)"
			case str(cfg, "oidc_client_id") != "":
				kind = "OIDC login with a client secret"
			}
			external = append(external, fmt.Sprintf("%s: %s, roles: %s", x.label(), kind, x.count("roles")))
			if n := x.collection("cel_roles").Count; n > 0 {
				cel = append(cel, fmt.Sprintf("%s: %s", x.label(), Plural(n, "CEL role", "CEL roles")))
			}
		case "ldap":
			cfg := object(detailConfig(x.m), "config")
			bindDN := "unknown"
			if _, present := cfg["binddn"]; present {
				bindDN = fmt.Sprint(str(cfg, "binddn") != "")
			}
			external = append(external, fmt.Sprintf("%s: LDAP auth, bind DN configured=%s, group mappings: %s, user mappings: %s", x.label(), bindDN, x.count("groups"), x.count("users")))
		case "cert":
			if c := x.collection("certs"); c.Count > 0 {
				cert = append(cert, fmt.Sprintf("%s: %s", x.label(), Plural(c.Count, "trusted certificate entry", "trusted certificate entries")))
			}
		case "token":
			if c := x.collection("roles"); c.Count > 0 {
				tokenRoles = append(tokenRoles, fmt.Sprintf("%s: %s", x.label(), Plural(c.Count, "token role", "token roles")))
			}
		}
	}
	if len(approle) > 0 {
		f.add("AUTH-001", SeverityWarn, catAuth, fmt.Sprintf("%s%s: secret IDs must be reissued", capitalAtLeast(lowerStatus(rolesLower)), Plural(nRoles, "AppRole role", "AppRole roles")),
			"AppRole secret IDs are stored as hashes and cannot be read back, so they cannot be copied to Vault Enterprise. Role definitions can be copied, and a role ID can be read from the source and set explicitly on the target, which keeps the role ID that clients already have. "+
				"A client keeps working unchanged only if the value of its current secret ID is known outside OpenBao (to the client or its deployment system) and is registered on the target with the custom-secret-id endpoint of the AppRole method; "+
				"every other client needs a new secret ID issued by the target. This tool read neither role IDs nor secret IDs.",
			"Inventory the consumers of each role. Decide per role whether known secret IDs are registered on the target as custom secret IDs or new ones are issued, and plan how new secret IDs are delivered at cutover.", approle)
	}
	if len(userpass) > 0 {
		f.add("AUTH-002", SeverityWarn, catAuth, fmt.Sprintf("%s%s: passwords must be reset", capitalAtLeast(lowerStatus(usersLower)), Plural(nUsers, "userpass user", "userpass users")),
			"Userpass passwords are stored as hashes and are not returned by the API. Users can be recreated on the target, but each needs a new password.",
			"Plan a password reset for these users, or use the migration to move them to a central identity provider.", userpass)
	}
	if len(external) > 0 {
		f.add("AUTH-003", SeverityWarn, catAuth, "Auth methods depend on external systems and on secrets that cannot be read back",
			"The configuration of these methods can be copied except for its secret parts (Kubernetes token reviewer JWT, OIDC client secret, LDAP bind password), which the API does not return and which must be supplied again. "+
				"The external systems also have to accept the new cluster: OIDC providers need the redirect URIs of the target, and Kubernetes clusters need to allow the target to review tokens.",
			"For each method, identify the owner of the external system, obtain the secret configuration values, and register the target cluster's addresses.", external)
	}
	if len(cel) > 0 {
		f.add("AUTH-004", SeverityWarn, catAuth, "CEL-based JWT/OIDC roles are defined",
			"CEL roles (the jwt cel/role API) are an OpenBao feature. To our knowledge Vault has no equivalent API, so the logic of these roles must be re-expressed with standard JWT roles (bound claims and claim mappings). Verify against the target version.",
			"Review each CEL role and design the equivalent role on the target.", cel)
	}

	tokens := rep.Cluster.ServiceTokenCount
	ev := tokenRoles
	if tokens >= 0 {
		ev = append([]string{fmt.Sprintf("service tokens in the cluster: %d", tokens)}, ev...)
	}
	f.add("AUTH-005", SeverityInfo, catAuth, "Existing tokens are not migrated",
		"Tokens issued by OpenBao are not valid on Vault Enterprise. Every client authenticates again after cutover. Long-lived, periodic or manually distributed tokens need a replacement plan; token roles can be copied as configuration.",
		"Find consumers of long-lived tokens (the audit log of the source is the best evidence) and move them to an auth method before cutover.", ev)
	if len(cert) > 0 {
		f.add("AUTH-006", SeverityInfo, catAuth, "TLS certificate auth entries can be copied",
			"Trusted certificates of the cert auth method are public and are returned by the API, so these entries can be recreated on the target. Clients keep using their existing certificates.",
			"Copy the entries and test a login per entry.", cert)
	}
}

func rulesIdentity(rep *Report, f *findings) {
	entities, aliases, groups, external := 0, 0, 0, 0
	var ev, oidc, mfa []string
	for _, ns := range rep.Namespaces {
		id := &ns.Identity
		entities += id.EntityCount
		aliases += id.EntityAliasCount + id.GroupAliasCount
		groups += id.GroupCount
		external += id.ExternalGroupCount
		entSt, grpSt := rep.index().collector(ns, "identity.entities"), rep.index().collector(ns, "identity.groups")
		if ns.Unavailable != "" || ns.NotReached {
			ev = append(ev, fmt.Sprintf("namespace %s: not collected", displayNS(ns.Path)))
			continue
		}
		if entSt == StatusNotCollected && grpSt == StatusNotCollected {
			ev = append(ev, fmt.Sprintf("namespace %s: entities and groups were not collected", displayNS(ns.Path)))
			continue
		}
		if id.EntityCount+id.GroupCount > 0 || (entSt != StatusOK && entSt != "") || (grpSt != StatusOK && grpSt != "") {
			ev = append(ev, fmt.Sprintf("namespace %s: entities: %s, entity aliases: %s, groups: %s (%d internal, %d external), group aliases: %s",
				displayNS(ns.Path), qualify(id.EntityCount, entSt), qualify(id.EntityAliasCount, entSt), qualify(id.GroupCount, grpSt), id.InternalGroupCount, id.ExternalGroupCount, qualify(id.GroupAliasCount, grpSt))+groupsUnread(id))
		}
		for _, a := range id.EntityAliasesByMount {
			ev = append(ev, fmt.Sprintf("namespace %s: %s on %s (accessor %s)", displayNS(ns.Path), Plural(a.Count, "entity alias", "entity aliases"), orUnknown(a.MountPath), a.MountAccessor))
		}
		for _, a := range id.GroupAliasesByMount {
			ev = append(ev, fmt.Sprintf("namespace %s: %s on %s (accessor %s)", displayNS(ns.Path), Plural(a.Count, "group alias", "group aliases"), orUnknown(a.MountPath), a.MountAccessor))
		}
		if c := id.OIDC.Clients; c != nil && c.Count > 0 {
			providers := 0
			if id.OIDC.Providers != nil {
				providers = id.OIDC.Providers.Count
			}
			oidc = append(oidc, fmt.Sprintf("namespace %s: %s, %s", displayNS(ns.Path), Plural(c.Count, "OIDC client", "OIDC clients"), Plural(providers, "provider", "providers")))
		}
		if m := id.MFA.Methods; m != nil && m.Count > 0 {
			types := map[string]int{}
			for _, it := range m.Items {
				types[orUnknown(str(it.Attributes, "type"))]++
			}
			var parts []string
			for _, t := range sortedKeys(types) {
				parts = append(parts, fmt.Sprintf("%d %s", types[t], t))
			}
			enf := 0
			if id.MFA.Enforcements != nil {
				enf = id.MFA.Enforcements.Count
			}
			mfa = append(mfa, fmt.Sprintf("namespace %s: MFA methods: %s; %s", displayNS(ns.Path), strings.Join(parts, ", "), Plural(enf, "login enforcement", "login enforcements")))
		}
	}
	if entities+groups > 0 {
		idCounts := fmt.Sprintf("%s, %s and %s", Plural(entities, "entity", "entities"), Plural(groups, "group", "groups"), Plural(aliases, "alias", "aliases"))
		idTitle := idCounts + " must be re-mapped to new mount accessors"
		if rep.index().inventory("entities") != StatusOK || rep.index().inventory("groups") != StatusOK {
			idTitle = fmt.Sprintf("At least %s (lower bounds: %s) must be re-mapped to new mount accessors", idCounts, rep.index().why())
		}
		f.add("ID-001", SeverityWarn, catIdentity, idTitle,
			"Entity aliases and group aliases point at auth mounts through the mount accessor. Accessors are generated when a mount is created, so the auth mounts on Vault Enterprise will have different accessors and every alias has to be recreated against the new one. "+
				"Entity and group IDs are also generated. Expect new IDs on the target: a create request that names an unknown ID was rejected by a Vault 2.2.2 community server when this was checked (verify for the target version). Entities that are not recreated in advance are created implicitly at first login, without the policies and metadata attached to the old entity.",
			"Build an accessor mapping (old accessor to mount path to new accessor) and migrate entities, groups and aliases with it. Check systems that store entity IDs.", ev)
	}
	if len(oidc) > 0 {
		f.add("ID-002", SeverityWarn, catIdentity, "The built-in OIDC provider has client applications",
			"Applications use this cluster as their OIDC identity provider. Client IDs and client secrets are generated by the server, and the signing keys cannot be exported, so each relying party will need new client credentials, and tokens are signed with new keys. "+
				"The issuer URL is built from the cluster address and the provider name; it stays the same only if the target is reached under the same address or the provider's issuer setting is set to the old value (verify on the target version). "+
				"This tool listed the clients but did not read their secrets.",
			"Inventory the relying parties and plan their reconfiguration at cutover.", oidc)
	}
	if len(mfa) > 0 {
		f.add("ID-003", SeverityWarn, catIdentity, "Login MFA is configured",
			"MFA methods and login enforcements are recreated on the target with new method IDs. TOTP MFA secrets are held per entity and cannot be exported, so users of TOTP MFA have to enrol again. Duo, Okta and PingID methods need their API credentials supplied again.",
			"Plan MFA re-enrolment and obtain the provider credentials.", mfa)
	}
}

func rulesPolicies(rep *Report, f *findings) {
	// The headline counts the policies a migration has to recreate. The
	// analysis figures (path rules, sudo, templating, deny) are counted over
	// exactly that set, so that they can be read next to the headline; the
	// built-in policies and the policies of the token used for this run are
	// stated separately.
	sudo, templ, deny, pw, read, unread := 0, 0, 0, 0, 0, 0
	migratable, builtin, total := 0, 0, 0
	var ev, baoOnly, ids, accessors, own []string
	for _, ns := range rep.Namespaces {
		if ns.Unavailable != "" || ns.NotReached {
			ev = append(ev, fmt.Sprintf("namespace %s: not collected", displayNS(ns.Path)))
			continue
		}
		pw += len(ns.PasswordPolicies)
		pc := countPolicies(rep, ns)
		ownSet := set(pc.own...)
		nsSudo, nsPaths, nsUnread := 0, 0, 0
		for _, p := range ns.Policies {
			total++
			counted := p.Name != "root" && p.Name != "default" && !ownSet[p.Name]
			a := p.Analysis
			if a == nil {
				if counted {
					unread++
					nsUnread++
				}
				continue
			}
			where := fmt.Sprintf("namespace %s, policy %q", displayNS(ns.Path), p.Name)
			if counted {
				read++
				nsPaths += a.PathCount
				if a.GrantsSudo {
					sudo++
					nsSudo++
				}
				if a.UsesTemplating {
					templ++
				}
				if a.UsesDeny {
					deny++
				}
				if len(a.OpenBaoOnlySyntax) > 0 {
					baoOnly = append(baoOnly, where+": "+strings.Join(a.OpenBaoOnlySyntax, ", "))
				}
				if a.ReferencesAccessors {
					accessors = append(accessors, where)
				}
			}
			// The built-in default policy templates on the entity ID only to
			// let a token look up its own entity, which needs no attention.
			if counted && a.ReferencesEntityID {
				ids = append(ids, where)
			}
		}
		migratable += pc.migratable
		builtin += pc.builtin
		own = append(own, pc.own...)
		aclSt, pwSt := rep.index().collector(ns, "policies.acl"), rep.index().collector(ns, "policies.password")
		if len(ns.Policies) > 0 || (aclSt != StatusOK && aclSt != "") {
			line := fmt.Sprintf("namespace %s: ACL policies to recreate: %s", displayNS(ns.Path), qualify(pc.migratable, aclSt))
			if pc.migratable > 0 {
				line += fmt.Sprintf(" (%s in the ones that were read, %s sudo", Plural(nsPaths, "path rule", "path rules"), Plural(nsSudo, "grants", "grant"))
				if nsUnread > 0 {
					line += fmt.Sprintf("; %s not read", Plural(nsUnread, "was", "were"))
				}
				line += ")"
			}
			ev = append(ev, line+", password policies: "+qualify(len(ns.PasswordPolicies), pwSt))
		}
	}
	if total > 0 {
		analysis := fmt.Sprintf("of the %s to recreate, %s read: %s identity templating, %s sudo, %s deny",
			Plural(migratable, "ACL policy", "ACL policies"), Plural(read, "was", "were"), Plural(templ, "uses", "use"), Plural(sudo, "grants", "grant"), Plural(deny, "uses", "use"))
		if unread > 0 {
			analysis += fmt.Sprintf("; %s listed by name only and not analysed (-max-detail-reads, or the read failed)", Plural(unread, "was", "were"))
		}
		ev = append([]string{
			fmt.Sprintf("not counted here: %s (\"root\" and \"default\" exist in every namespace of the target already) and %s of the token used for this run (%s), which %s only for discovery",
				Plural(builtin, "built-in policy", "built-in policies"), Plural(len(own), "policy", "policies"), orWordList(own), Pick(len(own), "exists", "exist")),
			analysis,
		}, ev...)
		polCounts := fmt.Sprintf("%s and %s", Plural(migratable, "ACL policy", "ACL policies"), Plural(pw, "password policy", "password policies"))
		polTitle := polCounts + " to recreate"
		if rep.index().inventory("acl_policies") != StatusOK || rep.index().inventory("password_policies") != StatusOK {
			polTitle = fmt.Sprintf("At least %s to recreate (lower bounds: %s)", polCounts, rep.index().why())
		}
		f.add("POL-001", SeverityInfo, catPolicies, polTitle,
			"ACL policies are text and can be copied through the API. The built-in \"root\" and \"default\" policies exist on the target already; compare the source \"default\" policy with the target's instead of overwriting it blindly. "+
				"The analysis figures come from a text scan of the policies, not from evaluating them.",
			"Copy policies per namespace, then test representative tokens against the target.", ev)
	}
	if len(baoOnly) > 0 {
		f.add("POL-002", SeverityWarn, catPolicies, "Policies use OpenBao-specific syntax",
			"These policies use syntax that OpenBao accepts (confirmed against an OpenBao 2.x server while building this tool) and that, to our knowledge, Vault does not have: the \"scan\" capability for recursive listing, pagination_limit, and policy or path expiration. "+
				"Vault may reject such a policy or ignore the setting; verify against the target version.",
			"Rewrite these policies for Vault and review what the OpenBao-specific settings were protecting.", baoOnly)
	}
	if len(accessors) > 0 {
		f.add("POL-003", SeverityWarn, catPolicies, "Policies contain mount accessors",
			"These policies contain text shaped like a mount accessor, typically inside an identity template such as identity.entity.aliases.<accessor>.name. Accessors are generated when a mount is created and will be different on the target, so these policies must be updated with the new accessors.",
			"Update these policies with the accessor mapping produced during the identity migration.", accessors)
	}
	if len(ids) > 0 {
		f.add("POL-004", SeverityWarn, catPolicies, "Policies build paths from entity or group IDs",
			"These policies use identity templates that insert an entity ID or group ID into a path. The templates are resolved at request time, so the policies themselves work unchanged, but on the target they resolve to the IDs of the target cluster. "+
				"Data stored under paths that contain an ID from the source (for example a KV folder per entity ID) will not be found there unless it is moved to paths with the new IDs. Do not plan on preserving the IDs: a create request that names an unknown ID was rejected by a Vault 2.2.2 community server when this was checked (verify for the target version).",
			"Find the paths these templates protect and include re-keying of that data in the migration plan.", ids)
	}
}

func rulesGovernance(rep *Report, f *findings) {
	c := &rep.Cluster
	var ev []string
	for _, d := range c.AuditDevices {
		ev = append(ev, fmt.Sprintf("audit device %s/ of type %s", d.Path, d.Type))
	}
	if v, ok := c.SanitizedConfig["unsafe_allow_api_audit_creation"].(bool); ok {
		ev = append(ev, fmt.Sprintf("server setting unsafe_allow_api_audit_creation=%t", v))
	}
	if len(c.AuditDevices) > 0 {
		f.add("GOV-001", SeverityInfo, catGovernance, Plural(len(c.AuditDevices), "audit device", "audit devices")+" to recreate",
			"Audit devices are recreated on the target. Recent OpenBao versions define audit devices in the server configuration file and refuse to create them through the API unless explicitly allowed, whereas Vault enables them through the sys/audit API; the operational procedure therefore changes. "+
				"Each audit device hashes sensitive values with its own salt, so hashed values in OpenBao audit logs cannot be correlated with those in Vault audit logs.",
			"Design audit devices for the target, and retain the OpenBao audit logs according to your retention policy.", ev)
	} else if coverageOK(rep, "cluster.audit_devices") {
		f.add("GOV-001", SeverityWarn, catGovernance, "No audit device is enabled on the source",
			"Without an audit log there is no record of which clients use which paths, which makes it harder to find all consumers that must be repointed. It also means the target's audit design starts from nothing.",
			"Consider enabling an audit device on the source ahead of the migration to learn about client usage, and design audit devices for the target.", ev)
	}

	if len(c.RateLimitQuotas) > 0 {
		var q []string
		for _, quota := range c.RateLimitQuotas {
			q = append(q, fmt.Sprintf("quota %q: rate %v per %vs on path %q", str(quota, "name"), quota["rate"], quota["interval"], str(quota, "path")))
		}
		quotaCount := c.RateLimitQuotaCount
		if quotaCount < len(c.RateLimitQuotas) {
			quotaCount = len(c.RateLimitQuotas)
		}
		if quotaCount > len(c.RateLimitQuotas) {
			more := quotaCount - len(c.RateLimitQuotas)
			q = append(q, fmt.Sprintf("%s counted but not read (-max-detail-reads)", Plural(more, "further quota was", "further quotas were")))
		}
		f.add("GOV-002", SeverityInfo, catGovernance, fmt.Sprintf("%s%s to recreate", capitalAtLeast(rep.index().inventory("rate_limit_quotas")), Plural(quotaCount, "rate-limit quota", "rate-limit quotas")),
			"Rate-limit quotas are configuration and can be recreated on the target. Quotas bound to a namespace or mount path must be created after those exist. Vault Enterprise additionally offers lease-count quotas.",
			"Recreate the quotas and review them against the capacity of the target.", q)
	}
	if boolean(c.CORS, "enabled") || len(c.UIHeaderNames) > 0 {
		f.add("GOV-003", SeverityInfo, catGovernance, "CORS or custom UI headers are configured",
			"These are cluster settings that have to be set again on the target.",
			"Recreate the settings and review the allowed origins against the target's address.",
			[]string{fmt.Sprintf("CORS enabled: %t, allowed origins: %v", boolean(c.CORS, "enabled"), c.CORS["allowed_origins"]), fmt.Sprintf("custom UI headers: %d", len(c.UIHeaderNames))})
	}
}

func rulesClients(rep *Report, f *findings) {
	// What the text says the server offers depends on its version: the
	// "scan" operation was observed from OpenBao 2.2 and is absent in 2.0
	// and 2.1; list pagination was observed on all tested versions.
	scan := "recursive listing with \"scan\" (observed from OpenBao 2.2; this server's version could not be determined)"
	switch v := parseServerVersion(rep.Cluster.Version); {
	case v.atLeast(2, 2):
		scan = "recursive listing with \"scan\" (observed on OpenBao 2.2 and later, which includes this server)"
	case v.known:
		scan = "in OpenBao 2.2 and later, recursive listing with \"scan\" (this server is older and does not offer it)"
	}
	f.add("CLIENT-001", SeverityInfo, catClients, "Client use of OpenBao-only API features cannot be seen from the server",
		"OpenBao has API behaviour that, to our knowledge, Vault does not share, for example list pagination with the \"limit\" and \"after\" parameters (observed on OpenBao 2.0 to 2.7) and "+scan+", "+
			"and features described in OpenBao release notes such as inline authentication (verify). Applications and automation that rely on them, that use the bao command-line tool, or that read BAO_* environment variables need review. "+
			"This tool inspects server configuration and cannot tell which clients use these features.",
		"Review client code and automation for OpenBao-specific usage. The source audit log shows request paths and parameters and is the best evidence.",
		[]string{"server version: " + orUnknown(rep.Cluster.Version)})
}

func rulesCoverage(rep *Report, f *findings) {
	var gaps []string
	for _, e := range rep.Coverage.Collectors {
		if e.Status != StatusOK {
			where := e.Namespace
			if e.Mount != "" {
				where += ", mount " + e.Mount + "/"
			}
			gaps = append(gaps, fmt.Sprintf("%s [%s] (namespace %s): %s", e.Collector, e.Status, where, strings.Join(append(append([]string{}, e.Reasons...), e.Limits...), "; ")))
		}
	}
	// The title counts collectors; the line that says the run stopped early
	// is evidence, not a collector.
	nGaps := len(gaps)
	if rep.Coverage.Aborted != "" {
		gaps = append([]string{rep.Coverage.Aborted}, gaps...)
	}
	if len(gaps) > 0 {
		covTitle := fmt.Sprintf("%s did not fully complete", Plural(nGaps, "collector", "collectors"))
		if nGaps == 0 {
			covTitle = "The run stopped early"
		}
		f.add("COV-001", SeverityWarn, catCoverage, covTitle,
			"Some information could not be read or was cut short: the token's policy does not allow it, the server does not support the path, an area was skipped with -skip, a limit such as -max-list was reached, or the run stopped early. "+
				"Findings are only derived from what was collected, so the absence of a finding in an affected area does not mean there is nothing to find, and counts from a PARTIAL collector are lower bounds.",
			"Review the coverage section. Where a mount is reported with \"permission denied\", generate the policy again from the current mount tables with \"bao-discovery -generate-policy\", create a new token from it and rerun. "+
				"For gaps outside mounts, compare the token's policy with policies/bao-discovery.hcl.", gaps)
	}
	var opts []string
	if rep.Options.RedactNames {
		opts = append(opts, "-redact-names was set: names of secrets, roles, users, groups and keys are hashed, and free-form role attributes are omitted")
	}
	if len(rep.Options.Skip) > 0 {
		opts = append(opts, "areas skipped with -skip: "+strings.Join(rep.Options.Skip, ", "))
	}
	if rep.Options.StartNamespace != "" {
		opts = append(opts, "the run started in namespace "+rep.Options.StartNamespace+", so cluster-wide and parent-namespace data may be missing")
	}
	if len(opts) > 0 {
		f.add("COV-002", SeverityInfo, catCoverage, "Run options reduce the detail in this report",
			"The report was produced with options that deliberately leave information out.",
			"Take these options into account when reading the inventory.", opts)
	}
}

// Summarize builds the migration complexity summary: counts only.
func Summarize(rep *Report) Summary {
	s := Summary{
		Inventory:          map[string]int{},
		SecretMountsByType: map[string]int{},
		AuthMountsByType:   map[string]int{},
		FindingsBySeverity: map[string]int{SeverityBlocker: 0, SeverityWarn: 0, SeverityInfo: 0},
	}
	rep.cov = indexCoverage(rep)
	inv := s.Inventory
	// The headline items always exist, so that each of them has a status
	// even when its count is zero because nothing could be read.
	for _, key := range []string{"secret_mounts", "auth_mounts", "acl_policies", "password_policies", "entities", "entity_aliases",
		"groups", "group_aliases", "leases_counted", "kv_secrets", "kv_versions", "external_plugins_in_catalog"} {
		inv[key] = 0
	}
	inv["namespaces"] = len(rep.Namespaces)
	inv["audit_devices"] = len(rep.Cluster.AuditDevices)
	inv["rate_limit_quotas"] = len(rep.Cluster.RateLimitQuotas)
	for _, p := range rep.Cluster.Plugins {
		if !p.Builtin {
			inv["external_plugins_in_catalog"]++
		}
	}
	// Every collection a known mount type can have gets an inventory row,
	// so that a skipped or unreadable area shows NOT COLLECTED instead of
	// silently losing its rows.
	for _, ns := range rep.Namespaces {
		for _, m := range ns.AuthMounts {
			for _, name := range mountCollections["auth."+baseType(m.Type)] {
				inv["auth_"+name] += 0
			}
		}
		for _, m := range ns.SecretMounts {
			for _, name := range mountCollections["secrets."+m.Type] {
				inv[m.Type+"_"+name] += 0
			}
		}
	}
	for _, ns := range rep.Namespaces {
		inv["acl_policies"] += countPolicies(rep, ns).migratable
		inv["password_policies"] += len(ns.PasswordPolicies)
		inv["entities"] += ns.Identity.EntityCount
		inv["entity_aliases"] += ns.Identity.EntityAliasCount
		inv["groups"] += ns.Identity.GroupCount
		inv["group_aliases"] += ns.Identity.GroupAliasCount
		inv["leases_counted"] += ns.Leases.Total
		for _, m := range ns.AuthMounts {
			inv["auth_mounts"]++
			s.AuthMountsByType[baseType(m.Type)]++
			if m.Detail != nil {
				for name, c := range m.Detail.Collections {
					inv["auth_"+name] += c.Count
				}
			}
		}
		for _, m := range ns.SecretMounts {
			if internalMountTypes[m.Type] {
				continue
			}
			inv["secret_mounts"]++
			s.SecretMountsByType[m.Type]++
			if m.Detail == nil {
				continue
			}
			if k := m.Detail.KV; k != nil {
				inv["kv_secrets"] += k.SecretCount
				inv["kv_versions"] += k.TotalVersions
			}
			for name, c := range m.Detail.Collections {
				inv[m.Type+"_"+name] += c.Count
			}
		}
	}

	s.InventoryStatus = map[string]string{}
	for key := range inv {
		s.InventoryStatus[key] = rep.cov.inventory(key)
	}

	by := map[string]*CategorySummary{}
	var order []string
	for _, fd := range rep.Findings {
		s.FindingsBySeverity[fd.Severity]++
		c, ok := by[fd.Category]
		if !ok {
			c = &CategorySummary{Category: fd.Category}
			by[fd.Category] = c
			order = append(order, fd.Category)
		}
		switch fd.Severity {
		case SeverityBlocker:
			c.Blocker++
		case SeverityWarn:
			c.Warn++
		default:
			c.Info++
		}
	}
	sort.Strings(order)
	s.Categories = []CategorySummary{}
	for _, name := range order {
		s.Categories = append(s.Categories, *by[name])
	}
	return s
}

// Small formatting helpers.

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func lowerBound(c *Collection) string {
	if c.Truncated {
		return " (lower bound, list truncated at -max-list)"
	}
	return ""
}

func truncatedNote(t bool) string {
	if t {
		return " (lower bound, list truncated at -max-list)"
	}
	return ""
}

func detailConfig(m *Mount) map[string]any {
	if m.Detail == nil {
		return nil
	}
	return m.Detail.Config
}

// coverageOK reports whether the named collector ran without failures in at
// least one place and failed nowhere.
func coverageOK(rep *Report, collector string) bool {
	seen := false
	for _, e := range rep.Coverage.Collectors {
		if e.Collector == collector {
			if e.Status != StatusOK {
				return false
			}
			seen = true
		}
	}
	return seen
}

// capitalAtLeast is atLeast for the start of a title.
func capitalAtLeast(status string) string {
	if atLeast(status) != "" {
		return "At least "
	}
	return ""
}

// orUnknownValue renders a loosely typed attribute, or "unknown" when it is
// missing.
func orUnknownValue(v any) string {
	if v == nil {
		return "unknown"
	}
	return fmt.Sprint(v)
}

func orWordList(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// policyCount splits the ACL policies of a namespace into those that a
// migration has to recreate and those it does not.
type policyCount struct {
	migratable int      // policies written by the cluster's administrators
	builtin    int      // "root" and "default", which every namespace has
	own        []string // policies attached to the token used for this run
}

// countPolicies classifies the ACL policies of a namespace. The built-in
// "root" and "default" policies exist on the target already, and the
// policies of the discovery token (in the namespace the run started in)
// exist only so that this tool can run; neither kind is something "to
// recreate", so they are counted separately.
func countPolicies(rep *Report, ns *Namespace) policyCount {
	var pc policyCount
	tokenPolicies := map[string]bool{}
	if displayNS(ns.Path) == displayNS(rep.Options.StartNamespace) {
		for _, name := range rep.Target.Token.Policies {
			tokenPolicies[name] = true
		}
	}
	for _, p := range ns.Policies {
		switch {
		case p.Name == "root" || p.Name == "default":
			pc.builtin++
		case tokenPolicies[p.Name]:
			pc.own = append(pc.own, p.Name)
		default:
			pc.migratable++
		}
	}
	return pc
}

// inventorySources names the collectors that feed an inventory item of the
// summary, for use with coverageIndex.total: the collectors that produce
// the number, and for numbers from inside mounts the mount-table collector
// that says which mounts exist.
func inventorySources(key string) (sources, lists []string) {
	switch key {
	case "namespaces":
		return []string{"namespaces"}, nil
	case "audit_devices":
		return []string{"cluster.audit_devices"}, nil
	case "rate_limit_quotas":
		return []string{"cluster.rate_limit_quotas"}, nil
	case "external_plugins_in_catalog":
		return []string{"cluster.plugin_catalog"}, nil
	case "acl_policies":
		return []string{"policies.acl"}, nil
	case "password_policies":
		return []string{"policies.password"}, nil
	case "entities", "entity_aliases":
		return []string{"identity.entities"}, nil
	case "groups", "group_aliases":
		return []string{"identity.groups"}, nil
	case "leases_counted":
		return []string{"leases"}, nil
	case "auth_mounts":
		return []string{"mounts.auth"}, nil
	case "secret_mounts":
		return []string{"mounts.secrets"}, nil
	case "kv_secrets", "kv_versions":
		// "secrets.kv" is the entry a KV mount gets with -skip secrets.
		return []string{"secrets.kv", "secrets.kv-v1", "secrets.kv-v2"}, []string{"mounts.secrets"}
	}
	if strings.HasPrefix(key, "auth_") {
		name := strings.TrimPrefix(key, "auth_")
		var out []string
		for collector, names := range mountCollections {
			if strings.HasPrefix(collector, "auth.") && contains(names, name) {
				out = append(out, collector)
			}
		}
		if len(out) == 0 {
			out = []string{"auth."}
		}
		sort.Strings(out)
		return out, []string{"mounts.auth"}
	}
	// "<mount type>_<collection>", for example "database_roles".
	for mountType := range knownSecretCollectors {
		if strings.HasPrefix(key, mountType+"_") {
			return []string{"secrets." + mountType}, []string{"mounts.secrets"}
		}
	}
	return []string{"secrets."}, []string{"mounts.secrets"}
}

// mountCollections lists, per mount collector, the collections it fills.
// The summary uses it to give every such collection an inventory row even
// when the collector did not run.
var mountCollections = map[string][]string{
	"auth.approle":       {"roles"},
	"auth.userpass":      {"users"},
	"auth.kubernetes":    {"roles"},
	"auth.jwt":           {"roles", "cel_roles"},
	"auth.oidc":          {"roles", "cel_roles"},
	"auth.ldap":          {"groups", "users"},
	"auth.cert":          {"certs"},
	"auth.token":         {"roles"},
	"secrets.transit":    {"keys"},
	"secrets.pki":        {"issuers", "keys", "roles", "cel_roles", "stored_certificates", "revoked_certificates"},
	"secrets.database":   {"connections", "roles", "static_roles"},
	"secrets.ssh":        {"roles", "issuers"},
	"secrets.totp":       {"keys"},
	"secrets.kubernetes": {"roles"},
	"secrets.rabbitmq":   {"roles"},
	"secrets.ldap":       {"dynamic_roles", "static_roles"},
	"secrets.openldap":   {"dynamic_roles", "static_roles"},
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// lowerStatus turns "is a lower bound" into a status for capitalAtLeast.
func lowerStatus(lower bool) string {
	if lower {
		return StatusPartial
	}
	return StatusOK
}

// why says in a few words why cluster-wide totals are lower bounds.
func (c *coverageIndex) why() string {
	if c.gap {
		return "namespaces that were not collected are not included"
	}
	return "not everything could be collected, see the coverage section"
}

// groupsUnread says how many groups of a namespace were counted but not
// read, so that the internal and external figures are not mistaken for a
// breakdown of all groups.
func groupsUnread(id *Identity) string {
	if unread := id.GroupCount - id.InternalGroupCount - id.ExternalGroupCount; unread > 0 {
		return fmt.Sprintf("; the type of %s is unknown because %s not read", Plural(unread, "group", "groups"), Pick(unread, "it was", "they were"))
	}
	return ""
}

// knownSecretCollectors are the secrets engine types with a type-specific
// collector, used to map inventory keys back to their collector.
var knownSecretCollectors = set("transit", "database", "ssh", "totp", "kubernetes", "rabbitmq", "ldap", "openldap", "pki")
