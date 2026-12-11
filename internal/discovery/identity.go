package discovery

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// collectIdentity summarises the identity store of a namespace: entities,
// groups, aliases, the OIDC provider and login MFA. Entity names are not
// stored; the migration plan needs their number and how they are bound to
// auth mounts, not who they are.
func (r *run) collectIdentity(ctx context.Context, ns *Namespace) {
	id := &ns.Identity
	id.EntityAliasesByMount = []AliasCount{}
	id.GroupAliasesByMount = []AliasCount{}

	s := r.scope("identity.entities", ns.Path, "")
	if lr := s.list(ctx, epEntityList); lr != nil {
		id.EntityCount = len(lr.Keys)
		id.EntitiesTruncated = lr.Truncated
		for _, key := range lr.Keys {
			info, _ := lr.KeyInfo[key].(map[string]any)
			aliases, _ := info["aliases"].([]any)
			switch {
			case len(aliases) == 0:
				id.EntitiesWithoutAlias++
			case len(aliases) > 1:
				id.EntitiesMultipleAlias++
			}
		}
	}
	if lr := s.list(ctx, epEntityAliases); lr != nil {
		id.EntityAliasCount = len(lr.Keys)
		id.EntityAliasesByMount = aliasCounts(lr.KeyInfo)
	}

	g := r.scope("identity.groups", ns.Path, "")
	if lr := g.list(ctx, epGroupList); lr != nil {
		id.GroupCount = len(lr.Keys)
		for i, key := range lr.Keys {
			if i >= r.opts.MaxDetailReads {
				g.detailLimit(fmt.Sprintf("more groups exist than -max-detail-reads (%d) allows; the type and policies of the remaining groups are unknown", r.opts.MaxDetailReads))
				id.GroupsDetailsTruncated = true
				id.GroupTypeUnknownCount += len(lr.Keys) - i
				break
			}
			d := g.get(ctx, epGroupRead, key)
			if d == nil {
				id.GroupTypeUnknownCount++
				continue
			}
			policies, _ := d["policies"].([]any)
			members, _ := d["member_entity_ids"].([]any)
			subgroups, _ := d["member_group_ids"].([]any)
			switch str(d, "type") {
			case "external":
				id.ExternalGroupCount++
			case "internal":
				id.InternalGroupCount++
			default:
				id.GroupTypeUnknownCount++
			}
			if len(policies) > 0 {
				id.GroupsWithPolicies++
			}
			id.Groups = append(id.Groups, Item{Name: r.name(str(d, "name")), Attributes: map[string]any{
				"type":                str(d, "type"),
				"policies":            policies,
				"member_entity_count": len(members),
				"member_group_count":  len(subgroups),
				"has_alias":           len(object(d, "alias")) > 0,
			}})
		}
	}
	if lr := g.list(ctx, epGroupAliases); lr != nil {
		id.GroupAliasCount = len(lr.Keys)
		id.GroupAliasesByMount = aliasCounts(lr.KeyInfo)
	}

	o := r.scope("identity.oidc", ns.Path, "")
	if d := o.get(ctx, epOIDCConfig); d != nil {
		id.OIDC.Config = r.config(d)
	}
	id.OIDC.Providers = o.collection(ctx, epOIDCProviders, nil, itemSpec{keep: []string{"scopes_supported"}})
	// Only the list of clients is read. The list carries the client ID and
	// settings; the client secret is only returned by the per-client
	// endpoint, which this tool never calls.
	id.OIDC.Clients = o.collection(ctx, epOIDCClients, nil, itemSpec{
		keep: []string{"client_type", "id_token_ttl", "access_token_ttl", "authorization_code", "client_credentials", "key"},
		// "key" is the NAME of the signing key the client uses, which the
		// migration has to map; it is not key material. The field-name
		// redaction would remove it, so it is put back here (hashed with
		// -redact-names, like the key names in the key list).
		derive: func(raw, attrs map[string]any) {
			if name := str(raw, "key"); name != "" {
				attrs["key"] = r.name(RedactString(name))
			}
		},
	})
	id.OIDC.Keys = o.collection(ctx, epOIDCKeys, epOIDCKeyRead, itemSpec{
		keep: []string{"algorithm", "rotation_period", "verification_ttl"},
	})
	id.OIDC.Assignments = o.collection(ctx, epOIDCAssign, nil, itemSpec{})
	id.OIDC.Scopes = o.collection(ctx, epOIDCScopes, nil, itemSpec{})
	id.OIDC.Roles = o.collection(ctx, epOIDCRoles, nil, itemSpec{})

	m := r.scope("identity.mfa", ns.Path, "")
	// The MFA method LIST of a child namespace also returns methods that
	// belong to other namespaces; each method is reported only in the
	// namespace it is defined in.
	if lr := m.list(ctx, epMFAMethods); lr != nil {
		id.MFA.Methods = &Collection{Truncated: lr.Truncated}
		for _, key := range lr.Keys {
			info, _ := lr.KeyInfo[key].(map[string]any)
			if owner, ok := info["namespace_path"].(string); ok && strings.Trim(owner, "/") != ns.Path {
				continue
			}
			id.MFA.Methods.Count++
			id.MFA.Methods.Items = append(id.MFA.Methods.Items, Item{Name: r.name(key), Attributes: r.attributes(info, itemSpec{keep: []string{"type"}})})
		}
	}
	id.MFA.Enforcements = m.countOnly(ctx, epMFAEnforcement)
}

// aliasCounts groups the key_info of an alias LIST by mount accessor.
func aliasCounts(keyInfo map[string]any) []AliasCount {
	by := map[string]*AliasCount{}
	for _, raw := range keyInfo {
		info, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		acc := str(info, "mount_accessor")
		c, ok := by[acc]
		if !ok {
			c = &AliasCount{MountAccessor: acc, MountPath: str(info, "mount_path"), MountType: str(info, "mount_type")}
			by[acc] = c
		}
		c.Count++
	}
	out := make([]AliasCount, 0, len(by))
	for _, c := range by {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MountAccessor < out[j].MountAccessor })
	return out
}
