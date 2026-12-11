// Package report renders a discovery report as JSON, as Markdown and as a
// short console summary.
//
// Accessibility: nothing in the rendered output relies on colour. Severity
// and status are always written as text labels such as [BLOCKER], [WARN],
// [INFO], OK, PARTIAL and NOT COLLECTED, and no ANSI colour codes are ever
// emitted.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"openbao-discovery/internal/discovery"
	"openbao-discovery/internal/privatefile"
)

// WriteFile writes data to path with owner-only permissions. The report can
// describe a production system in detail, so it should not be readable by
// other users of the machine.
//
// The mode passed to os.WriteFile applies only when the file is created, so
// a file left over from an earlier run with wider permissions is tightened
// explicitly before anything is written to it.
//
// The file is opened with privatefile.Create, which refuses to follow a
// symbolic link: a link planted in the output directory must not be able to
// make the tool overwrite some other file of the user.
//
// exclusive is set when the directory was created by this run; the file
// must then not exist yet.
func WriteFile(path string, data []byte, exclusive bool) error {
	f, err := privatefile.Create(path, exclusive)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// JSON renders the full report as indented JSON.
func JSON(rep *discovery.Report) ([]byte, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Console renders the short summary printed at the end of a run.
func Console(rep *discovery.Report) string {
	var b strings.Builder
	c := rep.Cluster
	fmt.Fprintf(&b, "Target:      %s (OpenBao %s, storage %s, seal %s)\n", rep.Target.Address, orNotCollected(c.Version), orNotCollected(c.StorageType), orNotCollected(c.SealType))
	fmt.Fprintf(&b, "Inventory:   namespaces: %s; secrets mounts: %s; auth mounts: %s; ACL policies: %s; KV secrets: %s; entities: %s\n",
		inventoryText(rep, "namespaces"), inventoryText(rep, "secret_mounts"), inventoryText(rep, "auth_mounts"),
		inventoryText(rep, "acl_policies"), inventoryText(rep, "kv_secrets"), inventoryText(rep, "entities"))
	sev := rep.Summary.FindingsBySeverity
	fmt.Fprintf(&b, "Findings:    %d [BLOCKER], %d [WARN], %d [INFO]\n", sev[discovery.SeverityBlocker], sev[discovery.SeverityWarn], sev[discovery.SeverityInfo])
	ok, partial, missing := coverageCounts(rep)
	fmt.Fprintf(&b, "Coverage:    %s OK, %d PARTIAL, %d NOT COLLECTED\n", discovery.Plural(ok, "collector", "collectors"), partial, missing)
	// Name what is missing as a whole, so that "at least" above has a
	// visible reason.
	for _, ns := range rep.Namespaces {
		switch {
		case ns.Unavailable != "":
			fmt.Fprintf(&b, "Not collected: namespace %s: %s\n", displayNS(ns.Path), ns.Unavailable)
		case ns.NotReached:
			fmt.Fprintf(&b, "Not collected: namespace %s: the run stopped before it was reached\n", displayNS(ns.Path))
		}
	}
	if len(rep.Options.Skip) > 0 {
		fmt.Fprintf(&b, "Skipped:     %s (requested with -skip; shown as NOT COLLECTED in the report)\n", strings.Join(rep.Options.Skip, ", "))
	}
	fmt.Fprintf(&b, "Requests:    %d HTTP GET requests in %.1f seconds\n", rep.Coverage.Requests.Total, rep.DurationSeconds)
	if rep.Coverage.Aborted != "" {
		fmt.Fprintf(&b, "INCOMPLETE:  %s\n", rep.Coverage.Aborted)
	}
	for _, f := range rep.Findings {
		if f.Severity == discovery.SeverityBlocker {
			fmt.Fprintf(&b, "  [BLOCKER] %s: %s\n", f.ID, f.Title)
		}
	}
	return b.String()
}

func coverageCounts(rep *discovery.Report) (ok, partial, missing int) {
	for _, e := range rep.Coverage.Collectors {
		switch e.Status {
		case discovery.StatusOK:
			ok++
		case discovery.StatusPartial:
			partial++
		default:
			missing++
		}
	}
	return
}

// Markdown renders the human-readable report.
func Markdown(rep *discovery.Report) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	c := &rep.Cluster

	w("# OpenBao discovery report\n\n")
	w("This report was produced by `%s` version %s. It is an inventory of an OpenBao cluster for planning a migration to HashiCorp Vault Enterprise. "+
		"The tool only sends read requests, never requests secret values, and redacts sensitive-looking fields. "+
		"Please review the report before sharing it. `requests.log` in the same directory lists every request that was sent%s.\n\n", rep.Tool.Name, rep.Tool.Version,
		map[bool]string{
			true:  "; because `-redact-names` was set, the names in its paths are hashed in the same way as in this report",
			false: ", with the real request paths, which include the names of secrets, roles and users (never values)",
		}[rep.Options.RedactNames])
	w("In this report, **NOT COLLECTED** means the information could not be read (the coverage section says why), while \"none\" or a count of 0 means it was read and nothing is configured.\n\n")
	if rep.Options.IncludePolicyBodies {
		w("`report.json` contains the text of the ACL and password policies. Policy bodies are free text written by the cluster's administrators: they are scrubbed for recognisable secrets and for the literal values of `allowed_parameters` and `denied_parameters`, " +
			"but they can contain comments and path names that this tool cannot judge. Review them before sharing the report, or run with `-include-policy-bodies=false`.\n\n")
	}
	if rep.Coverage.Aborted != "" {
		w("**INCOMPLETE REPORT:** %s\n\n", md(rep.Coverage.Aborted))
	}
	cluster := coverageLookup(rep, "root")

	w("## Run\n\n")
	table(&b, []string{"Item", "Value"}, [][]string{
		{"Collected at (UTC)", rep.CollectedAt},
		{"Duration", fmt.Sprintf("%.1f seconds", rep.DurationSeconds)},
		{"Target address", rep.Target.Address},
		{"Start namespace", rep.Target.StartNamespace},
		{"Token policies", strings.Join(rep.Target.Token.Policies, ", ")},
		{"Report schema version", rep.SchemaVersion},
		{"KV detail", rep.Options.KVDetail},
		{"Policy bodies included in report.json", yesNo(rep.Options.IncludePolicyBodies)},
		{"Names hashed (-redact-names)", yesNo(rep.Options.RedactNames)},
		{"TLS certificate verification", tlsText(rep)},
		{"HTTP proxy", orWord(rep.Options.Proxy, "none (requests were sent directly; proxy environment variables are ignored unless -use-env-proxy is given)")},
		{"Limits", fmt.Sprintf("max-list %d, max-detail-reads %d, max-kv-secrets %d, max-lease-requests %d, rate limit %g requests/second",
			rep.Options.MaxList, rep.Options.MaxDetailReads, rep.Options.MaxKVSecrets, rep.Options.MaxLeaseRequests, rep.Options.RateLimit)},
		{"Skipped areas", orWord(strings.Join(rep.Options.Skip, ", "), "none")},
		{"HTTP requests sent", fmt.Sprint(rep.Coverage.Requests.Total)},
	})

	w("## Migration complexity summary\n\n")
	w("The summary counts findings and inventory. It is deliberately not a score.\n\n")
	w("Severity labels: **[BLOCKER]** cannot be carried over by copying configuration through the API and needs a decision; **[WARN]** needs manual work or verification; **[INFO]** is context for planning.\n\n")
	sev := rep.Summary.FindingsBySeverity
	table(&b, []string{"Severity", "Findings"}, [][]string{
		{"[BLOCKER]", fmt.Sprint(sev[discovery.SeverityBlocker])},
		{"[WARN]", fmt.Sprint(sev[discovery.SeverityWarn])},
		{"[INFO]", fmt.Sprint(sev[discovery.SeverityInfo])},
	})
	var rows [][]string
	for _, cs := range rep.Summary.Categories {
		rows = append(rows, []string{cs.Category, fmt.Sprint(cs.Blocker), fmt.Sprint(cs.Warn), fmt.Sprint(cs.Info)})
	}
	table(&b, []string{"Category", "[BLOCKER]", "[WARN]", "[INFO]"}, rows)
	rows = nil
	for _, k := range sortedKeys(rep.Summary.Inventory) {
		rows = append(rows, []string{strings.ReplaceAll(k, "_", " "), inventoryText(rep, k)})
	}
	w("In the inventory, \"at least N\" marks a lower bound (a collector that feeds the number was cut short or failed in places), and NOT COLLECTED marks a number that could not be read at all. The coverage section gives the reasons.\n\n")
	table(&b, []string{"Inventory item", "Count"}, rows)
	table(&b, []string{"Secrets engine type", "Mounts"}, countRows(rep.Summary.SecretMountsByType))
	table(&b, []string{"Auth method type", "Mounts"}, countRows(rep.Summary.AuthMountsByType))

	w("## Findings\n\n")
	if len(rep.Findings) == 0 {
		w("No findings.\n\n")
	}
	for _, f := range rep.Findings {
		w("### [%s] %s: %s\n\n", f.Severity, f.ID, md(f.Title))
		w("Category: %s\n\n%s\n\n", f.Category, md(f.Detail))
		if len(f.Evidence) > 0 {
			w("Evidence:\n\n")
			for _, e := range f.Evidence {
				w("- %s\n", md(e))
			}
			w("\n")
		}
		w("Recommendation: %s\n\n", md(f.Recommendation))
	}

	w("## Cluster\n\n")
	table(&b, []string{"Item", "Value"}, [][]string{
		{"OpenBao version", orNotCollected(c.Version)},
		{"Build date", orNotCollected(c.BuildDate)},
		{"Cluster name", orNotCollected(c.ClusterName)},
		{"Cluster ID", orNotCollected(c.ClusterID)},
		{"Storage type", orNotCollected(c.StorageType)},
		{"Seal type", orNotCollected(c.SealType)},
		{"HA enabled", cluster.text(yesNo(c.HAEnabled), "cluster.leader")},
		{"Nodes (sys/ha-status)", cluster.count(c.NodeCount, "cluster.ha_status")},
		{"Raft peers", cluster.count(c.RaftPeers, "cluster.raft_configuration")},
		{"Entities (cluster counter)", countOrDash(c.EntityCount)},
		{"Service tokens (cluster counter)", countOrDash(c.ServiceTokenCount)},
		{"Replication", c.Replication},
	})
	rows = nil
	for _, d := range c.AuditDevices {
		rows = append(rows, []string{d.Path + "/", d.Type, yesNo(d.Local), d.Description})
	}
	w("### Audit devices\n\n")
	tableOrStatus(&b, []string{"Path", "Type", "Local", "Description"}, rows, cluster.collectors["cluster.audit_devices"])
	rows = nil
	builtin := 0
	for _, p := range c.Plugins {
		if p.Builtin {
			builtin++
			continue
		}
		rows = append(rows, []string{p.Name, p.Type, p.Version, "EXTERNAL"})
	}
	w("### Plugin catalogue\n\n")
	if cluster.collectors["cluster.plugin_catalog"] != discovery.StatusNotCollected {
		w("%s registered. External plugins:\n\n", discovery.Plural(builtin, "built-in plugin is", "built-in plugins are"))
	}
	tableOrStatus(&b, []string{"Name", "Type", "Version", "Origin"}, rows, cluster.collectors["cluster.plugin_catalog"])
	rows = nil
	for _, q := range c.RateLimitQuotas {
		rows = append(rows, []string{fmt.Sprint(q["name"]), fmt.Sprint(q["path"]), fmt.Sprint(q["rate"]), fmt.Sprint(q["interval"])})
	}
	w("### Rate-limit quotas\n\n")
	if c.RateLimitQuotaCount > len(c.RateLimitQuotas) {
		w("%s; the first %d %s read (the limit is -max-detail-reads).\n\n", discovery.Plural(c.RateLimitQuotaCount, "quota exists", "quotas exist"), len(c.RateLimitQuotas), discovery.Pick(len(c.RateLimitQuotas), "was", "were"))
	}
	tableOrStatus(&b, []string{"Name", "Path", "Rate", "Interval (seconds)"}, rows, cluster.collectors["cluster.rate_limit_quotas"])

	w("## Namespaces\n\n")
	for _, ns := range rep.Namespaces {
		w("### Namespace: %s\n\n", md(displayNS(ns.Path)))
		if ns.Unavailable != "" {
			w("**NOT COLLECTED:** %s\n\n", md(ns.Unavailable))
			continue
		}
		if ns.NotReached {
			w("**NOT COLLECTED:** the run stopped before this namespace was reached.\n\n")
			continue
		}
		status := coverageLookup(rep, displayNS(ns.Path))
		rows = nil
		for _, m := range ns.SecretMounts {
			rows = append(rows, []string{m.Path + "/", mountType(m), origin(m), m.Accessor, detailSummary(m, status.mount(m.Path))})
		}
		w("Secrets engines:\n\n")
		tableOrStatus(&b, []string{"Mount", "Type", "Plugin origin", "Accessor", "Collected"}, rows, status.collectors["mounts.secrets"])
		rows = nil
		for _, m := range ns.AuthMounts {
			rows = append(rows, []string{m.Path + "/", m.Type, origin(m), m.Accessor, detailSummary(m, status.mount(m.Path))})
		}
		w("Auth methods:\n\n")
		tableOrStatus(&b, []string{"Mount", "Type", "Plugin origin", "Accessor", "Collected"}, rows, status.collectors["mounts.auth"])

		rows = nil
		for _, m := range ns.SecretMounts {
			if m.Detail == nil || m.Detail.KV == nil {
				continue
			}
			k := m.Detail.KV
			complete := "COMPLETE"
			switch {
			case status.mount(m.Path) == discovery.StatusNotCollected:
				complete = "NOT COLLECTED (the numbers in this row are not counts)"
			case k.Truncated || k.FoldersNotListed > 0 || k.MetadataUnavailable > 0 || status.mount(m.Path) == discovery.StatusPartial:
				complete = "PARTIAL (the numbers in this row are lower bounds)"
			}
			if k.Version == 1 {
				// KV version 1 has no versions, no deletion states and no
				// metadata; a zero in those columns would read as a fact.
				const na = "not applicable"
				rows = append(rows, []string{m.Path + "/", "1", fmt.Sprint(k.SecretCount), na, fmt.Sprint(k.MaxDepth), na, na, na, na, complete})
				continue
			}
			rows = append(rows, []string{m.Path + "/", fmt.Sprint(k.Version), fmt.Sprint(k.SecretCount), fmt.Sprint(k.TotalVersions), fmt.Sprint(k.MaxDepth),
				fmt.Sprint(k.DeletedVersions), fmt.Sprint(k.ScheduledDeletionVersions), fmt.Sprint(k.DestroyedVersions), fmt.Sprint(k.SecretsWithCustomMetadata), complete})
		}
		if len(rows) > 0 {
			w("KV mounts (no secret values were read). \"Scheduled for deletion\" counts live versions with a deletion time in the future, set by delete_version_after:\n\n")
			table(&b, []string{"Mount", "KV version", "Secrets", "Stored versions", "Max depth", "Soft-deleted versions", "Scheduled for deletion", "Destroyed versions", "With custom metadata", "Walk"}, rows)
		}

		sudo, templated := 0, 0
		for _, p := range ns.Policies {
			if p.Analysis != nil && p.Analysis.GrantsSudo {
				sudo++
			}
			if p.Analysis != nil && p.Analysis.UsesTemplating {
				templated++
			}
		}
		id := ns.Identity
		table(&b, []string{"Item", "Count"}, [][]string{
			{"ACL policies (including the built-in root and default)", status.count(len(ns.Policies), "policies.acl")},
			{"ACL policies granting sudo", status.text(fmt.Sprint(sudo), "policies.acl")},
			{"ACL policies using identity templating", status.text(fmt.Sprint(templated), "policies.acl")},
			{"Password policies", status.count(len(ns.PasswordPolicies), "policies.password")},
			{"Entities", status.count(id.EntityCount, "identity.entities")},
			{"Entity aliases", status.count(id.EntityAliasCount, "identity.entities")},
			{"Groups", status.count(id.GroupCount, "identity.groups")},
			{"Groups by type", groupTypes(id, status.collectors["identity.groups"])},
			{"Group aliases", status.count(id.GroupAliasCount, "identity.groups")},
			{"OIDC clients", status.count(count(id.OIDC.Clients), "identity.oidc")},
			{"Login MFA methods", status.count(count(id.MFA.Methods), "identity.mfa")},
			{"Leases counted", status.count(ns.Leases.Total, "leases")},
			{"External key configurations", status.count(ns.ExternalKeyConfigs, "external_keys")},
		})
	}

	w("## Coverage\n\n")
	ok, partial, missing := coverageCounts(rep)
	w("%s OK, %d PARTIAL, %d NOT COLLECTED.\n\n", discovery.Plural(ok, "collector", "collectors"), partial, missing)
	if len(rep.Coverage.NotCollected) > 0 {
		w("Gaps:\n\n")
		for _, g := range rep.Coverage.NotCollected {
			w("- %s\n", md(g))
		}
		w("\n")
	}
	notes := false
	for _, e := range rep.Coverage.Collectors {
		for _, n := range e.Notes {
			if !notes {
				w("Notes (these do not reduce coverage):\n\n")
				notes = true
			}
			where := e.Namespace
			if e.Mount != "" {
				where += ", mount " + e.Mount
			}
			w("- %s (namespace %s): %s\n", md(e.Collector), md(where), md(n))
		}
	}
	if notes {
		w("\n")
	}
	rows = nil
	for _, e := range rep.Coverage.Collectors {
		rows = append(rows, []string{e.Collector, e.Namespace, orWord(e.Mount, "(not mount-specific)"), e.Status, fmt.Sprint(e.Requests), fmt.Sprint(e.Failed)})
	}
	table(&b, []string{"Collector", "Namespace", "Mount", "Status", "Requests", "Failed"}, rows)
	rows = nil
	for _, k := range sortedKeys(rep.Coverage.Requests.ByStatus) {
		rows = append(rows, []string{k, fmt.Sprint(rep.Coverage.Requests.ByStatus[k])})
	}
	w("HTTP responses by status code:\n\n")
	table(&b, []string{"HTTP status", "Requests"}, rows)
	return b.String()
}

// mdEscaper neutralises everything in a value that Markdown or an HTML
// renderer would act on. Mount paths, descriptions, policy names and error
// messages come from the server and are chosen by whoever can configure it,
// so a value such as "<img src=...>" or "[text](http://...)" must reach the
// reader as the characters it consists of, and a "|" must not start a new
// table cell. The backslash comes first so that the escapes themselves are
// not escaped again.
var mdEscaper = strings.NewReplacer(
	"\\", "\\\\", "&", "&amp;", "<", "&lt;", ">", "&gt;",
	"|", "\\|", "[", "\\[", "]", "\\]", "`", "\\`", "*", "\\*",
	"\r\n", " ", "\n", " ", "\r", " ",
)

// md escapes one value for use in running Markdown text or a table cell.
// Every value in report.md passes through it, also those that the tool
// produced itself, so that no call site has to decide whether a string is
// trustworthy.
func md(s string) string {
	return mdEscaper.Replace(s)
}

// table writes a Markdown table. Every cell is escaped with md.
func table(b *strings.Builder, header []string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	esc := md
	b.WriteString("|")
	for _, h := range header {
		b.WriteString(" " + esc(h) + " |")
	}
	b.WriteString("\n|")
	for range header {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	for _, r := range rows {
		b.WriteString("|")
		for _, cell := range r {
			b.WriteString(" " + esc(cell) + " |")
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

// tableOrStatus is table for a list whose collector has the given coverage
// status. "None." is only written when the list was read and is empty; a
// list that could not be read says NOT COLLECTED, and a list that was cut
// short says so above its rows.
func tableOrStatus(b *strings.Builder, header []string, rows [][]string, status string) {
	switch {
	case status == discovery.StatusNotCollected:
		b.WriteString("NOT COLLECTED (see the coverage section).\n\n")
		return
	case status == discovery.StatusPartial:
		b.WriteString("PARTIAL: this list is incomplete (see the coverage section).\n\n")
	}
	if len(rows) == 0 {
		if status != discovery.StatusPartial {
			b.WriteString("None.\n\n")
		}
		return
	}
	table(b, header, rows)
}

// inventoryText renders one inventory number with its completeness.
func inventoryText(rep *discovery.Report, key string) string {
	n := rep.Summary.Inventory[key]
	switch rep.Summary.InventoryStatus[key] {
	case discovery.StatusNotCollected:
		return "NOT COLLECTED"
	case discovery.StatusPartial:
		// The word PARTIAL is reserved for the status of a collector, so
		// that it means one thing wherever it appears. A zero is not
		// dressed up as "at least 0": nothing was found in the part that
		// was collected, and that is what the text says.
		if n == 0 {
			return "none found (collection incomplete)"
		}
		return fmt.Sprintf("at least %d", n)
	}
	return fmt.Sprint(n)
}

// groupTypes renders how the groups of a namespace divide into internal and
// external ones, and says how many were not read, so that the two figures
// are not mistaken for a breakdown of all groups.
func groupTypes(id discovery.Identity, status string) string {
	if status == discovery.StatusNotCollected {
		return "NOT COLLECTED"
	}
	text := fmt.Sprintf("%d internal, %d external", id.InternalGroupCount, id.ExternalGroupCount)
	if unread := id.GroupCount - id.InternalGroupCount - id.ExternalGroupCount; unread > 0 {
		text += fmt.Sprintf(", %d not read (type unknown)", unread)
	}
	return text
}

// tlsText describes whether the server certificate was verified.
func tlsText(rep *discovery.Report) string {
	if !rep.Options.TLSSkipVerify {
		return "enabled"
	}
	return "DISABLED by " + orWord(rep.Options.TLSSkipVerifySource, "configuration") + ": the identity of the server was not checked"
}

func countRows(m map[string]int) [][]string {
	var rows [][]string
	for _, k := range sortedKeys(m) {
		rows = append(rows, []string{k, fmt.Sprint(m[k])})
	}
	return rows
}

// detailSummary describes in a few words what was collected for a mount.
//
// status is the coverage status of the mount's collector ("" when no
// collector ran). The words distinguish three cases that a dash would hide:
// nothing was attempted because the mount type has nothing to collect, the
// attempt failed, and the attempt succeeded and found nothing.
func detailSummary(m *discovery.Mount, status string) string {
	d := m.Detail
	switch {
	case status == discovery.StatusNotCollected:
		return "NOT COLLECTED (see the coverage section)"
	case d == nil && status == "":
		return "mount entry only (nothing further is collected for this mount)"
	case d == nil:
		return "mount entry only"
	}
	suffix := ""
	if status == discovery.StatusPartial {
		suffix = " (PARTIAL: see the coverage section)"
	}
	var parts []string
	if d.KV != nil {
		parts = append(parts, fmt.Sprintf("secrets: %d", d.KV.SecretCount))
	}
	for _, name := range sortedKeys(d.Collections) {
		// "name: count" reads correctly for every count, including 1.
		parts = append(parts, fmt.Sprintf("%s: %d", strings.ReplaceAll(name, "_", " "), d.Collections[name].Count))
	}
	if d.Collector == "generic" {
		parts = append(parts, "mount entry only (no type-specific collector)")
	}
	if len(parts) == 0 {
		return "configuration only" + suffix
	}
	return strings.Join(parts, ", ") + suffix
}

// coverage answers "was this actually read?" for one namespace, so that a
// count of zero is never shown for something that could not be collected.
type coverage struct {
	collectors map[string]string // collector name -> status
	counts     map[string]string // collector name -> status of its counts
	mounts     map[string]string // mount path -> worst status of its collectors
}

func coverageLookup(rep *discovery.Report, namespace string) coverage {
	c := coverage{collectors: map[string]string{}, counts: map[string]string{}, mounts: map[string]string{}}
	rank := map[string]int{discovery.StatusOK: 1, discovery.StatusPartial: 2, discovery.StatusNotCollected: 3}
	for _, e := range rep.Coverage.Collectors {
		if e.Namespace != namespace {
			continue
		}
		if e.Mount == "" {
			c.collectors[e.Collector] = e.Status
			c.counts[e.Collector] = e.CountStatus()
			continue
		}
		if rank[e.Status] > rank[c.mounts[e.Mount]] {
			c.mounts[e.Mount] = e.Status
		}
	}
	return c
}

func (c coverage) mount(path string) string { return c.mounts[path] }

// text appends the coverage status of a collector to a value when the
// collector did not complete.
func (c coverage) text(value, collector string) string {
	switch c.collectors[collector] {
	case discovery.StatusNotCollected:
		return "NOT COLLECTED"
	case discovery.StatusPartial:
		return value + " (PARTIAL: lower bound)"
	}
	return value
}

// count renders the number of objects a collector listed. The number is
// exact when only -max-detail-reads cut the collector short: everything was
// listed, just not everything was read.
func (c coverage) count(n int, collector string) string {
	switch c.counts[collector] {
	case discovery.StatusNotCollected:
		return "NOT COLLECTED"
	case discovery.StatusPartial:
		return fmt.Sprintf("%d (PARTIAL: lower bound)", n)
	}
	return fmt.Sprint(n)
}

func mountType(m *discovery.Mount) string {
	if m.Type == "kv" {
		v := "1"
		if s, _ := m.Options["version"].(string); s == "2" {
			v = "2"
		}
		return "kv (version " + v + ")"
	}
	return m.Type
}

func origin(m *discovery.Mount) string {
	if m.External {
		return "EXTERNAL"
	}
	return "built-in"
}

func count(c *discovery.Collection) int {
	if c == nil {
		return 0
	}
	return c.Count
}

func displayNS(path string) string {
	if path == "" {
		return "root"
	}
	return path
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// orNotCollected and orWord replace an empty value by words. A bare dash
// is never used, because it cannot tell "nothing is configured" from "this
// could not be read".
func orNotCollected(s string) string {
	return orWord(s, "NOT COLLECTED")
}

func orWord(s, word string) string {
	if s == "" {
		return word
	}
	return s
}

func countOrDash(n int) string {
	if n < 0 {
		return "NOT COLLECTED"
	}
	return fmt.Sprint(n)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
