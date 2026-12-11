package discovery

import (
	"context"

	"openbao-discovery/internal/bao"
)

// collectSecretsMount runs the collector that matches the type of a secrets
// mount. Internal mounts are skipped; unknown types are recorded with their
// mount information only.
func (r *run) collectSecretsMount(ctx context.Context, ns *Namespace, m *Mount) {
	if internalMountTypes[m.Type] {
		return
	}
	if m.Type == "kv" {
		r.collectKV(ctx, ns, m)
		return
	}
	if m.Type == "pki" {
		r.collectPKI(ctx, ns, m)
		return
	}

	s := r.scope("secrets."+m.Type, ns.Path, m.Path)
	d := &Detail{Collector: m.Type, Config: map[string]any{}, Collections: map[string]*Collection{}}
	m.Detail = d
	put := func(name string, c *Collection) {
		if c != nil {
			d.Collections[name] = c
		}
	}

	switch m.Type {
	case "transit":
		if c := s.get(ctx, epTransitConfig, m.Path); c != nil {
			d.Config["keys"] = r.config(c)
		}
		// Only key configuration is read. The per-version entries of the
		// response hold creation times and, for asymmetric keys, public
		// keys; they are reduced to a count.
		put("keys", s.collection(ctx, epTransitKeys, epTransitKeyRead, itemSpec{
			keep: []string{
				"type", "exportable", "allow_plaintext_backup", "derived", "convergent_encryption",
				"auto_rotate_period", "latest_version", "min_decryption_version", "min_encryption_version",
				"min_available_version", "deletion_allowed", "imported_key", "soft_deleted", "version_count",
				"supports_encryption", "supports_decryption", "supports_signing", "supports_derivation",
			},
			drop: []string{"keys"},
			derive: func(raw, attrs map[string]any) {
				attrs["version_count"] = transitVersionCount(raw)
			},
		}))

	case "database":
		// The server never returns the connection password, and creds/ is
		// never called. Sanitize additionally redacts any password that is
		// embedded in a connection URL.
		put("connections", s.collection(ctx, epDBConnList, epDBConnRead, itemSpec{
			keep: []string{"plugin_name", "plugin_version", "password_policy"},
		}))
		put("roles", s.collection(ctx, epDBRoleList, epDBRoleRead, itemSpec{
			keep: []string{"credential_type", "default_ttl", "max_ttl"},
		}))
		put("static_roles", s.collection(ctx, epDBStaticList, epDBStaticRead, itemSpec{
			keep: []string{"credential_type", "rotation_period", "rotation_schedule"},
		}))

	case "ssh":
		put("roles", s.collection(ctx, epSSHRoles, epSSHRoleRead, itemSpec{
			keep: []string{"key_type", "algorithm_signer", "ttl", "max_ttl", "allow_user_certificates", "allow_host_certificates"},
		}))
		// Only the existence of a CA matters; its public key is not kept.
		// A mount without a CA answers with an error (HTTP 400 or an empty
		// 404), which is expected and therefore not a coverage gap.
		_, err := s.tryGet(ctx, epSSHCA, m.Path)
		switch {
		case err == nil:
			d.Config["ca_configured"] = true
		case bao.IsAbsent(err) || bao.StatusOf(err) == 400:
			d.Config["ca_configured"] = false
		default:
			d.Config["ca_configured"] = "unknown"
			s.fail(s.shown(epSSHCA, []string{m.Path}), err)
		}
		if lr := s.optionalList(ctx, epSSHIssuers, m.Path); lr != nil {
			d.Collections["issuers"] = &Collection{Count: len(lr.Keys), Truncated: lr.Truncated}
		}

	case "totp":
		put("keys", s.countOnly(ctx, epTOTPKeys))

	case "kubernetes":
		if c := s.get(ctx, epK8sSecConfig, m.Path); c != nil {
			d.Config["config"] = r.config(c)
		}
		put("roles", s.collection(ctx, epK8sSecRoles, epK8sSecRole, itemSpec{
			keep: []string{"kubernetes_role_type", "token_default_ttl", "token_max_ttl"},
		}))

	case "rabbitmq":
		if c := s.get(ctx, epRabbitLease, m.Path); c != nil {
			d.Config["lease"] = r.config(c)
		}
		put("roles", s.collection(ctx, epRabbitRoles, epRabbitRole, itemSpec{}))

	case "ldap", "openldap":
		if c := s.get(ctx, epLDAPSecConfig, m.Path); c != nil {
			d.Config["config"] = r.config(c)
		}
		put("static_roles", s.collection(ctx, epLDAPSecStatic, nil, itemSpec{}))
		put("dynamic_roles", s.collection(ctx, epLDAPSecRoles, nil, itemSpec{}))
		put("library_sets", s.collection(ctx, epLDAPSecLib, nil, itemSpec{}))

	default:
		d.Collector = "generic"
		d.Notes = append(d.Notes, "No type-specific collector exists for secrets engine type \""+m.Type+"\"; only the mount table entry was recorded.")
	}
	tidy(d)
}

// transitVersionCount returns the number of key versions a transit key
// holds, which is the number that has to be moved in a migration.
//
// The count comes from the highest version number and the lowest version
// still available (min_available_version; 0 means nothing was trimmed). The
// "keys" map of the response is not used for it: it lists only the versions
// from min_decryption_version upwards, so a key whose minimum decryption
// version was raised still holds its older, archived versions although the
// map hides them, and HMAC keys have no such map at all. The map is the
// fallback when the server reports no latest version. When neither is
// present the answer is the word "unknown" rather than a zero that would
// read as a fact.
func transitVersionCount(raw map[string]any) any {
	latest := integer(raw, "latest_version")
	if latest <= 0 {
		if n := len(object(raw, "keys")); n > 0 {
			return n
		}
		return "unknown"
	}
	first := integer(raw, "min_available_version")
	if first < 1 {
		first = 1
	}
	if first > latest {
		return "unknown"
	}
	return latest - first + 1
}
