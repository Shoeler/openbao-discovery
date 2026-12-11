package discovery

import (
	"context"
	"strings"
)

// internalMountTypes are the mounts every namespace has. They hold no
// migratable configuration of their own, so no type-specific collector runs
// for them. Type names prefixed with "ns_" are used inside namespaces.
var internalMountTypes = set("system", "identity", "cubbyhole", "ns_system", "ns_identity", "ns_cubbyhole")

// collectMounts reads the secrets and auth mount tables of a namespace.
func (r *run) collectMounts(ctx context.Context, ns *Namespace) {
	ns.SecretMounts = []*Mount{}
	ns.AuthMounts = []*Mount{}

	s := r.scope("mounts.secrets", ns.Path, "")
	if d := s.get(ctx, epMounts); d != nil {
		for _, path := range sortedKeys(d) {
			info, ok := d[path].(map[string]any)
			if !ok {
				continue
			}
			m := newMount(strings.TrimSuffix(path, "/"), info, "secret")
			if !internalMountTypes[m.Type] {
				m.Tune = SanitizeMap(s.get(ctx, epMountTune, m.Path))
			}
			ns.SecretMounts = append(ns.SecretMounts, m)
		}
	}

	a := r.scope("mounts.auth", ns.Path, "")
	if d := a.get(ctx, epAuthMounts); d != nil {
		for _, path := range sortedKeys(d) {
			info, ok := d[path].(map[string]any)
			if !ok {
				continue
			}
			m := newMount("auth/"+strings.TrimSuffix(path, "/"), info, "auth")
			m.Tune = SanitizeMap(a.get(ctx, epAuthTune, m.Path))
			ns.AuthMounts = append(ns.AuthMounts, m)
		}
	}
}

// newMount converts one entry of sys/mounts or sys/auth into a Mount.
func newMount(path string, info map[string]any, pluginType string) *Mount {
	m := &Mount{
		Path:                 path,
		Type:                 str(info, "type"),
		Accessor:             str(info, "accessor"),
		Description:          str(info, "description"),
		Local:                boolean(info, "local"),
		SealWrap:             boolean(info, "seal_wrap"),
		ExternalEntropy:      boolean(info, "external_entropy_access"),
		PluginVersion:        str(info, "plugin_version"),
		RunningPluginVersion: str(info, "running_plugin_version"),
		RunningSHA256:        str(info, "running_sha256"),
		Options:              SanitizeMap(object(info, "options")),
		Config:               SanitizeMap(object(info, "config")),
	}
	// Built-in plugins report a version ending in "+builtin" (optionally
	// followed by a vendor suffix such as ".bao") and no binary checksum.
	// Anything else is an externally registered plugin binary.
	m.External = m.RunningSHA256 != "" ||
		(m.RunningPluginVersion != "" && !strings.Contains(m.RunningPluginVersion, "+builtin"))
	m.KnownInVault = knownInVault(pluginType, baseType(m.Type))
	return m
}

// baseType strips the "ns_" prefix OpenBao puts on the type of the built-in
// mounts of a child namespace (for example "ns_token"), so that they are
// handled like their root-namespace counterparts.
func baseType(mountType string) string {
	return strings.TrimPrefix(mountType, "ns_")
}
