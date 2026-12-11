package discovery

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"openbao-discovery/internal/bao"
)

// preflight verifies that the server is reachable, unsealed, and accepts the
// token. These are the only conditions that abort a run.
func (r *run) preflight(ctx context.Context) error {
	s := r.scope("cluster.health", "", "")
	health, err := s.getE(ctx, epHealth)
	if err != nil {
		if bao.StatusOf(err) == 0 {
			return &FatalError{fmt.Errorf("cannot connect to %s: %w", r.rep.Target.Address, err)}
		}
		return &FatalError{fmt.Errorf("the server did not answer the health check: %w", err)}
	}
	if init, ok := health["initialized"].(bool); ok && !init {
		return &FatalError{errors.New("the server is not initialized")}
	}
	if boolean(health, "sealed") {
		return &FatalError{errors.New("the server is sealed; discovery needs an unsealed node")}
	}
	c := &r.rep.Cluster
	c.Health = SanitizeMap(health)
	c.Version = str(health, "version")
	c.ClusterName = str(health, "cluster_name")
	c.ClusterID = str(health, "cluster_id")

	// The token is checked in the namespace the run starts in, because a
	// token created in a child namespace is not valid in the root namespace.
	ts := r.scope("cluster.token", r.opts.StartNamespace, "")
	self, err := ts.getE(ctx, epLookupSelf)
	if err != nil {
		if bao.StatusOf(err) == 0 {
			return &FatalError{fmt.Errorf("cannot connect to %s: %w", r.rep.Target.Address, err)}
		}
		return &FatalError{fmt.Errorf("the token was rejected, or it may not read auth/token/lookup-self "+
			"(allowed by the built-in \"default\" policy and by policies/bao-discovery.hcl): %w", err)}
	}
	// Only non-secret properties are copied. The response also contains the
	// token ID and accessor, which are deliberately not touched.
	info := TokenInfo{
		Type:          str(self, "type"),
		TTLSeconds:    int64(integer(self, "ttl")),
		Orphan:        boolean(self, "orphan"),
		NamespacePath: str(self, "namespace_path"),
		Policies:      []string{},
	}
	if ps, ok := self["policies"].([]any); ok {
		for _, p := range ps {
			if name, ok := p.(string); ok {
				info.Policies = append(info.Policies, name)
			}
		}
	}
	r.rep.Target.Token = info
	return nil
}

// collectCluster gathers cluster-wide facts. Every call is independent: a
// failure of one does not prevent the others.
func (r *run) collectCluster(ctx context.Context) {
	c := &r.rep.Cluster
	c.EntityCount, c.ServiceTokenCount = -1, -1
	c.Replication = "OpenBao has no replication subsystem (performance or disaster-recovery replication are Vault Enterprise features), so no replication state was collected."
	c.AuditDevices = []AuditDevice{}
	c.Plugins = []Plugin{}
	c.RateLimitQuotas = []map[string]any{}
	c.UIHeaderNames = []string{}

	if d := r.scope("cluster.seal_status", "", "").get(ctx, epSealStatus); d != nil {
		c.SealStatus = SanitizeMap(d)
		c.SealType = str(d, "type")
		c.StorageType = str(d, "storage_type")
		c.BuildDate = str(d, "build_date")
		if c.BuildDate == "" {
			c.BuildDate = str(d, "commit_date")
		}
		if c.Version == "" {
			c.Version = str(d, "version")
		}
	}
	if d := r.scope("cluster.leader", "", "").get(ctx, epLeader); d != nil {
		c.Leader = SanitizeMap(d)
		c.HAEnabled = boolean(d, "ha_enabled")
	}
	if d := r.scope("cluster.ha_status", "", "").get(ctx, epHAStatus); d != nil {
		c.HAStatus = SanitizeMap(d)
		if nodes, ok := d["nodes"].([]any); ok {
			c.NodeCount = len(nodes)
		}
	}
	if d := r.scope("cluster.raft_configuration", "", "").get(ctx, epRaftConfig); d != nil {
		c.RaftConfiguration = SanitizeMap(d)
		if servers, ok := object(d, "config")["servers"].([]any); ok {
			c.RaftPeers = len(servers)
		}
	}
	if d := r.scope("cluster.raft_autopilot", "", "").get(ctx, epRaftAutopilot); d != nil {
		c.RaftAutopilot = SanitizeMap(d)
	}
	if d := r.scope("cluster.sanitized_config", "", "").get(ctx, epSanitized); d != nil {
		c.SanitizedConfig = SanitizeMap(d)
		if c.StorageType == "" {
			c.StorageType = str(object(d, "storage"), "type")
		}
		// The seal stanza is authoritative for auto-unseal types; the
		// seal-status type is used when the stanza is absent.
		if seals, ok := d["seals"].([]any); ok && c.SealType == "" && len(seals) > 0 {
			if first, ok := seals[0].(map[string]any); ok {
				c.SealType = str(first, "type")
			}
		}
	}
	if r.skip["host-info"] {
		r.scope("cluster.host_info", "", "").note("skipped by -skip")
	} else if d := r.scope("cluster.host_info", "", "").get(ctx, epHostInfo); d != nil {
		c.HostInfo = summariseHostInfo(d)
	}
	if lr := r.scope("cluster.version_history", "", "").list(ctx, epVersionHist); lr != nil && len(lr.Keys) > 0 {
		c.VersionHistory = map[string]any{"versions": lr.Keys, "details": SanitizeMap(lr.KeyInfo)}
	}
	if d := r.scope("cluster.key_status", "", "").get(ctx, epKeyStatus); d != nil {
		c.KeyStatus = SanitizeMap(d)
	}
	counters := r.scope("cluster.counters", "", "")
	if d := counters.get(ctx, epCountEntities); d != nil {
		c.EntityCount = integer(object(object(d, "counters"), "entities"), "total")
	}
	if d := counters.get(ctx, epCountTokens); d != nil {
		c.ServiceTokenCount = integer(object(object(d, "counters"), "service_tokens"), "total")
	}

	r.collectAudit(ctx)
	r.collectPlugins(ctx)
	r.collectQuotas(ctx)

	ui := r.scope("cluster.cors_and_ui_headers", "", "")
	if d := ui.get(ctx, epCORS); d != nil {
		c.CORS = SanitizeMap(d)
	}
	if lr := ui.list(ctx, epUIHeaders); lr != nil {
		c.UIHeaderNames = append(c.UIHeaderNames, lr.Keys...)
	}
}

// summariseHostInfo keeps the sizing-relevant parts of sys/host-info and
// drops hostnames, host IDs, CPU flags and per-partition details.
func summariseHostInfo(d map[string]any) map[string]any {
	out := map[string]any{}
	host := object(d, "host")
	for _, k := range []string{"os", "platform", "platformFamily", "platformVersion", "kernelVersion", "kernelArch", "virtualizationSystem", "virtualizationRole"} {
		if v := str(host, k); v != "" {
			out[k] = v
		}
	}
	if cpus, ok := d["cpu"].([]any); ok {
		out["cpu_count"] = len(cpus)
		if len(cpus) > 0 {
			if first, ok := cpus[0].(map[string]any); ok {
				out["cpu_model"] = str(first, "modelName")
			}
		}
	}
	if mem := object(d, "memory"); mem != nil {
		out["memory_total_bytes"] = mem["total"]
		out["memory_available_bytes"] = mem["available"]
	}
	if disks, ok := d["disk"].([]any); ok {
		var summary []any
		for _, raw := range disks {
			if disk, ok := raw.(map[string]any); ok {
				summary = append(summary, map[string]any{
					"path": disk["path"], "fstype": disk["fstype"], "total_bytes": disk["total"], "used_bytes": disk["used"],
				})
			}
		}
		out["disks"] = summary
	}
	return out
}

// collectAudit reads the enabled audit devices.
func (r *run) collectAudit(ctx context.Context) {
	s := r.scope("cluster.audit_devices", "", "")
	c := &r.rep.Cluster
	if d := s.get(ctx, epAudit); d != nil {
		for _, path := range sortedKeys(d) {
			dev, ok := d[path].(map[string]any)
			if !ok {
				continue
			}
			c.AuditDevices = append(c.AuditDevices, AuditDevice{
				Path:        strings.TrimSuffix(path, "/"),
				Type:        str(dev, "type"),
				Description: str(dev, "description"),
				Local:       boolean(dev, "local"),
				Options:     auditOptions(object(dev, "options")),
			})
		}
	}
	if d := s.get(ctx, epAuditHeaders); d != nil {
		c.AuditRequestHeaders = SanitizeMap(object(d, "headers"))
	}
}

// collectPlugins reads the plugin catalogue and marks external plugins.
func (r *run) collectPlugins(ctx context.Context) {
	d := r.scope("cluster.plugin_catalog", "", "").get(ctx, epPluginCatalog)
	if d == nil {
		return
	}
	c := &r.rep.Cluster
	detailed, _ := d["detailed"].([]any)
	for _, raw := range detailed {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		c.Plugins = append(c.Plugins, Plugin{
			Name:              str(p, "name"),
			Type:              str(p, "type"),
			Version:           str(p, "version"),
			Builtin:           boolean(p, "builtin"),
			KnownInVault:      knownInVault(str(p, "type"), str(p, "name")),
			DeprecationStatus: str(p, "deprecation_status"),
		})
	}
	sort.Slice(c.Plugins, func(i, j int) bool {
		if c.Plugins[i].Type != c.Plugins[j].Type {
			return c.Plugins[i].Type < c.Plugins[j].Type
		}
		return c.Plugins[i].Name < c.Plugins[j].Name
	})
}

// collectQuotas reads rate-limit quota definitions.
func (r *run) collectQuotas(ctx context.Context) {
	s := r.scope("cluster.rate_limit_quotas", "", "")
	c := &r.rep.Cluster
	if d := s.get(ctx, epQuotaConfig); d != nil {
		c.QuotaConfig = SanitizeMap(d)
	}
	lr := s.list(ctx, epQuotaList)
	if lr == nil {
		return
	}
	for i, name := range lr.Keys {
		if i >= r.opts.MaxDetailReads {
			break
		}
		if d := s.get(ctx, epQuotaRead, name); d != nil {
			c.RateLimitQuotas = append(c.RateLimitQuotas, SanitizeMap(d))
		}
	}
}
