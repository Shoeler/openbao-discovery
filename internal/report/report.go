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
	"os"
	"runtime"
	"sort"
	"strings"

	"openbao-discovery/internal/discovery"
)

// WriteFile writes data to path with owner-only permissions. The report can
// describe a production system in detail, so it should not be readable by
// other users of the machine.
//
// The mode passed to os.WriteFile applies only when the file is created, so
// a file left over from an earlier run with wider permissions is tightened
// explicitly before anything is written to it.
func WriteFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		f.Close()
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
	inv := rep.Summary.Inventory
	fmt.Fprintf(&b, "Inventory:   %d namespaces, %d secrets mounts, %d auth mounts, %d ACL policies, %d KV secrets, %d entities\n",
		inv["namespaces"], inv["secret_mounts"], inv["auth_mounts"], inv["acl_policies"], inv["kv_secrets"], inv["entities"])
	sev := rep.Summary.FindingsBySeverity
	fmt.Fprintf(&b, "Findings:    %d [BLOCKER], %d [WARN], %d [INFO]\n", sev[discovery.SeverityBlocker], sev[discovery.SeverityWarn], sev[discovery.SeverityInfo])
	ok, partial, missing := coverageCounts(rep)
	fmt.Fprintf(&b, "Coverage:    %d collectors OK, %d PARTIAL, %d NOT COLLECTED\n", ok, partial, missing)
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
		w("**INCOMPLETE REPORT:** %s\n\n", rep.Coverage.Aborted)
	}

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
		rows = append(rows, []string{strings.ReplaceAll(k, "_", " "), fmt.Sprint(rep.Summary.Inventory[k])})
	}
	table(&b, []string{"Inventory item", "Count"}, rows)
	table(&b, []string{"Secrets engine type", "Mounts"}, countRows(rep.Summary.SecretMountsByType))
	table(&b, []string{"Auth method type", "Mounts"}, countRows(rep.Summary.AuthMountsByType))

	w("## Findings\n\n")
	if len(rep.Findings) == 0 {
		w("No findings.\n\n")
	}
	for _, f := range rep.Findings {
		w("### [%s] %s: %s\n\n", f.Severity, f.ID, f.Title)
		w("Category: %s\n\n%s\n\n", f.Category, f.Detail)
		if len(f.Evidence) > 0 {
			w("Evidence:\n\n")
			for _, e := range f.Evidence {
				w("- %s\n", e)
			}
			w("\n")
		}
		w("Recommendation: %s\n\n", f.Recommendation)
	}

	w("## Cluster\n\n")
	table(&b, []string{"Item", "Value"}, [][]string{
		{"OpenBao version", orNotCollected(c.Version)},
		{"Build date", orNotCollected(c.BuildDate)},
		{"Cluster name", orNotCollected(c.ClusterName)},
		{"Cluster ID", orNotCollected(c.ClusterID)},
		{"Storage type", orNotCollected(c.StorageType)},
		{"Seal type", orNotCollected(c.SealType)},
		{"HA enabled", yesNo(c.HAEnabled)},
		{"Nodes (sys/ha-status)", fmt.Sprint(c.NodeCount)},
		{"Raft peers", fmt.Sprint(c.RaftPeers)},
		{"Entities (cluster counter)", countOrDash(c.EntityCount)},
		{"Service tokens (cluster counter)", countOrDash(c.ServiceTokenCount)},
		{"Replication", c.Replication},
	})
	rows = nil
	for _, d := range c.AuditDevices {
		rows = append(rows, []string{d.Path + "/", d.Type, yesNo(d.Local), d.Description})
	}
	w("### Audit devices\n\n")
	tableOrNone(&b, []string{"Path", "Type", "Local", "Description"}, rows)
	rows = nil
	builtin := 0
	for _, p := range c.Plugins {
		if p.Builtin {
			builtin++
			continue
		}
		rows = append(rows, []string{p.Name, p.Type, p.Version, "EXTERNAL"})
	}
	w("### Plugin catalogue\n\n%d built-in plugins are registered. External plugins:\n\n", builtin)
	tableOrNone(&b, []string{"Name", "Type", "Version", "Origin"}, rows)
	rows = nil
	for _, q := range c.RateLimitQuotas {
		rows = append(rows, []string{fmt.Sprint(q["name"]), fmt.Sprint(q["path"]), fmt.Sprint(q["rate"]), fmt.Sprint(q["interval"])})
	}
	w("### Rate-limit quotas\n\n")
	tableOrNone(&b, []string{"Name", "Path", "Rate", "Interval (seconds)"}, rows)

	w("## Namespaces\n\n")
	for _, ns := range rep.Namespaces {
		w("### Namespace: %s\n\n", displayNS(ns.Path))
		if ns.Unavailable != "" {
			w("**NOT COLLECTED:** %s\n\n", ns.Unavailable)
			continue
		}
		status := coverageLookup(rep, displayNS(ns.Path))
		rows = nil
		for _, m := range ns.SecretMounts {
			rows = append(rows, []string{m.Path + "/", mountType(m), origin(m), m.Accessor, detailSummary(m, status.mount(m.Path))})
		}
		w("Secrets engines:\n\n")
		tableOrNone(&b, []string{"Mount", "Type", "Plugin origin", "Accessor", "Collected"}, rows)
		rows = nil
		for _, m := range ns.AuthMounts {
			rows = append(rows, []string{m.Path + "/", m.Type, origin(m), m.Accessor, detailSummary(m, status.mount(m.Path))})
		}
		w("Auth methods:\n\n")
		tableOrNone(&b, []string{"Mount", "Type", "Plugin origin", "Accessor", "Collected"}, rows)

		rows = nil
		for _, m := range ns.SecretMounts {
			if m.Detail == nil || m.Detail.KV == nil {
				continue
			}
			k := m.Detail.KV
			complete := "COMPLETE"
			if k.Truncated || k.FoldersNotListed > 0 {
				complete = "PARTIAL"
			}
			rows = append(rows, []string{m.Path + "/", fmt.Sprint(k.Version), fmt.Sprint(k.SecretCount), fmt.Sprint(k.TotalVersions), fmt.Sprint(k.MaxDepth),
				fmt.Sprint(k.DeletedVersions), fmt.Sprint(k.DestroyedVersions), fmt.Sprint(k.SecretsWithCustomMetadata), complete})
		}
		if len(rows) > 0 {
			w("KV mounts (no secret values were read):\n\n")
			table(&b, []string{"Mount", "KV version", "Secrets", "Stored versions", "Max depth", "Soft-deleted versions", "Destroyed versions", "With custom metadata", "Walk"}, rows)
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
			{"ACL policies", status.count(len(ns.Policies), "policies.acl")},
			{"ACL policies granting sudo", status.count(sudo, "policies.acl")},
			{"ACL policies using identity templating", status.count(templated, "policies.acl")},
			{"Password policies", status.count(len(ns.PasswordPolicies), "policies.password")},
			{"Entities", status.count(id.EntityCount, "identity.entities")},
			{"Entity aliases", status.count(id.EntityAliasCount, "identity.entities")},
			{"Groups (internal / external)", status.text(fmt.Sprintf("%d (%d / %d)", id.GroupCount, id.InternalGroupCount, id.ExternalGroupCount), "identity.groups")},
			{"Group aliases", status.count(id.GroupAliasCount, "identity.groups")},
			{"OIDC clients", status.count(count(id.OIDC.Clients), "identity.oidc")},
			{"Login MFA methods", status.count(count(id.MFA.Methods), "identity.mfa")},
			{"Leases counted", status.text(fmt.Sprintf("%d%s", ns.Leases.Total, map[bool]string{true: " (truncated, lower bound)", false: ""}[ns.Leases.Truncated]), "leases")},
			{"External key configurations", status.count(ns.ExternalKeyConfigs, "external_keys")},
		})
	}

	w("## Coverage\n\n")
	ok, partial, missing := coverageCounts(rep)
	w("%d collectors OK, %d PARTIAL, %d NOT COLLECTED.\n\n", ok, partial, missing)
	if len(rep.Coverage.NotCollected) > 0 {
		w("Gaps:\n\n")
		for _, g := range rep.Coverage.NotCollected {
			w("- %s\n", g)
		}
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

// table writes a Markdown table. Cell text is escaped so that a "|" or a
// line break inside a value cannot break the layout.
func table(b *strings.Builder, header []string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	esc := func(s string) string {
		s = strings.ReplaceAll(s, "|", "\\|")
		return strings.ReplaceAll(s, "\n", " ")
	}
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

// tableOrNone is table, but writes "None." when there are no rows.
func tableOrNone(b *strings.Builder, header []string, rows [][]string) {
	if len(rows) == 0 {
		b.WriteString("None.\n\n")
		return
	}
	table(b, header, rows)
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
		parts = append(parts, fmt.Sprintf("%d secrets", d.KV.SecretCount))
	}
	for _, name := range sortedKeys(d.Collections) {
		parts = append(parts, fmt.Sprintf("%d %s", d.Collections[name].Count, strings.ReplaceAll(name, "_", " ")))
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
	mounts     map[string]string // mount path -> worst status of its collectors
}

func coverageLookup(rep *discovery.Report, namespace string) coverage {
	c := coverage{collectors: map[string]string{}, mounts: map[string]string{}}
	rank := map[string]int{discovery.StatusOK: 1, discovery.StatusPartial: 2, discovery.StatusNotCollected: 3}
	for _, e := range rep.Coverage.Collectors {
		if e.Namespace != namespace {
			continue
		}
		if e.Mount == "" {
			c.collectors[e.Collector] = e.Status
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

func (c coverage) count(n int, collector string) string {
	return c.text(fmt.Sprint(n), collector)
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
