package discovery

import "context"

// Settings of a role that describe how tokens are issued. They are kept even
// with -redact-names because they identify nobody.
var tokenSettings = []string{
	"token_policies", "token_ttl", "token_max_ttl", "token_period", "token_type",
	"token_explicit_max_ttl", "token_num_uses", "token_no_default_policy",
}

// collectAuthMount runs the collector that matches the type of an auth
// mount. Unknown types are recorded with their mount information only; the
// tool does not guess at paths of plugins it does not know.
func (r *run) collectAuthMount(ctx context.Context, ns *Namespace, m *Mount) {
	if ctx.Err() != nil {
		return
	}
	kind := baseType(m.Type)
	s := r.scope("auth."+kind, ns.Path, m.Path)
	d := &Detail{Collector: kind, Config: map[string]any{}, Collections: map[string]*Collection{}}
	m.Detail = d

	// config reads the mount's configuration endpoint, if it is set.
	config := func(ep *Endpoint) {
		if c := s.get(ctx, ep, m.Path); c != nil {
			d.Config["config"] = SanitizeMap(c)
		}
	}
	// put stores a collection unless its LIST failed.
	put := func(name string, c *Collection) {
		if c != nil {
			d.Collections[name] = c
		}
	}

	switch kind {
	case "token":
		put("roles", s.collection(ctx, epTokenRoles, epTokenRoleRead, itemSpec{
			keep: append([]string{"orphan", "renewable", "allowed_policies", "disallowed_policies"}, tokenSettings...),
		}))

	case "approle":
		// Role IDs and secret IDs are credentials and are not read. The role
		// definition says whether secret IDs are in use and how long they
		// live, which is what migration planning needs.
		put("roles", s.collection(ctx, epAppRoleList, epAppRoleRead, itemSpec{
			keep: append([]string{"bind_secret_id", "secret_id_ttl", "secret_id_num_uses", "local_secret_ids"}, tokenSettings...),
		}))

	case "kubernetes":
		config(epK8sAuthConfig)
		put("roles", s.collection(ctx, epK8sAuthRoleList, epK8sAuthRoleRead, itemSpec{
			keep: append([]string{"alias_name_source"}, tokenSettings...),
		}))

	case "jwt", "oidc":
		config(epJWTConfig)
		put("roles", s.collection(ctx, epJWTRoleList, epJWTRoleRead, itemSpec{
			keep: append([]string{"role_type", "user_claim", "groups_claim", "bound_claims_type"}, tokenSettings...),
		}))
		// CEL roles exist only in OpenBao. Older versions do not have the
		// path at all, so a failure here is not a coverage gap.
		if lr := s.optionalList(ctx, epJWTCELRoles, m.Path); lr != nil {
			d.Collections["cel_roles"] = &Collection{Count: len(lr.Keys), Truncated: lr.Truncated}
		}

	case "userpass":
		// Users are counted, not read: their names are personal data and
		// their password hashes are never returned by the server anyway.
		put("users", s.countOnly(ctx, epUserpassUsers))

	case "ldap":
		config(epLDAPAuthConfig)
		put("groups", s.collection(ctx, epLDAPAuthGroups, nil, itemSpec{}))
		put("users", s.countOnly(ctx, epLDAPAuthUsers))

	case "cert":
		config(epCertAuthConfig)
		put("certs", s.collection(ctx, epCertAuthList, epCertAuthRead, itemSpec{
			keep: tokenSettings,
			drop: []string{"certificate"},
		}))

	default:
		d.Collector = "generic"
		d.Notes = append(d.Notes, "No type-specific collector exists for auth type \""+m.Type+"\"; only the mount table entry was recorded.")
	}
	tidy(d)
}

// tidy removes empty maps so that the JSON output stays compact.
func tidy(d *Detail) {
	if len(d.Config) == 0 {
		d.Config = nil
	}
	if len(d.Collections) == 0 {
		d.Collections = nil
	}
}
