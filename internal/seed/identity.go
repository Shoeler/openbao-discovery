package seed

import (
	"fmt"
	"strings"
)

// entitySpec describes one identity entity and the aliases that tie it to
// accounts in auth methods.
type entitySpec struct {
	Name     string
	Metadata map[string]string
	Policies []string
	Disabled bool
	Aliases  []aliasSpec
}

// aliasSpec ties an entity to one account in one auth mount. For AppRole the
// alias name is the role ID, which only the server knows; AppRoleRole names
// the role whose ID is looked up.
type aliasSpec struct {
	Mount       string
	Name        string
	AppRoleRole string
}

var rootEntities = []entitySpec{
	{
		Name:     "alice-anderson",
		Metadata: map[string]string{"team": "payments", "email": "alice.anderson@lab.example.test", "employee-id": "FAKE-0001"},
		Policies: []string{"totp-user"},
		// One person, two ways to log in: the entity merges both.
		Aliases: []aliasSpec{{Mount: "userpass", Name: "alice"}, {Mount: "jwt", Name: "alice.anderson@lab.example.test"}},
	},
	{
		Name:     "bob-brown",
		Metadata: map[string]string{"team": "platform", "email": "bob.brown@lab.example.test", "employee-id": "FAKE-0002"},
		Aliases:  []aliasSpec{{Mount: "userpass", Name: "bob"}},
	},
	{
		Name:     "carol-chen",
		Metadata: map[string]string{"team": "security", "email": "carol.chen@lab.example.test", "employee-id": "FAKE-0003"},
		Aliases:  []aliasSpec{{Mount: "userpass", Name: "carol"}},
	},
	{
		Name:     "dave-diaz",
		Metadata: map[string]string{"team": "contractors", "company": "Fictional Consulting Ltd", "contract-end": "2035-12-31"},
		Aliases:  []aliasSpec{{Mount: "userpass", Name: "dave"}},
	},
	{
		Name:     "erin-evans",
		Metadata: map[string]string{"team": "platform", "email": "erin.evans@lab.example.test", "employee-id": "FAKE-0005"},
		Aliases:  []aliasSpec{{Mount: "userpass", Name: "erin"}},
	},
	{
		Name:     "frank-former-employee",
		Metadata: map[string]string{"team": "payments", "status": "left the company"},
		Disabled: true,
		Aliases:  []aliasSpec{{Mount: "userpass", Name: "frank"}},
	},
	{
		Name:     "svc-payments-api",
		Metadata: map[string]string{"team": "payments", "kind": "service"},
		Aliases:  []aliasSpec{{Mount: "approle", AppRoleRole: "payments-api"}},
	},
	{
		Name:     "svc-billing-worker",
		Metadata: map[string]string{"team": "billing", "kind": "service"},
		Aliases:  []aliasSpec{{Mount: "approle", AppRoleRole: "billing-worker"}},
	},
	{
		Name:     "ci-pipeline-payments-api",
		Metadata: map[string]string{"team": "payments", "kind": "pipeline"},
		Aliases:  []aliasSpec{{Mount: "jwt", Name: jwtLoginSubject}},
	},
	{
		// An entity nobody can log in as any more.
		Name:     "orphaned-entity-without-alias",
		Metadata: map[string]string{"note": "all aliases were removed"},
		Policies: []string{"legacy-everything-read"},
	},
}

// groupSpec describes an identity group. External groups get their members
// from an auth method at login time and are tied to it by a group alias.
type groupSpec struct {
	Name     string
	Policies []string
	Metadata map[string]string
	// Members and Subgroups are names of entities and groups defined above.
	Members   []string
	Subgroups []string
	// AliasMount and AliasName make the group external.
	AliasMount string
	AliasName  string
}

// rootInternalGroups is ordered so that subgroups come before their parents.
var rootInternalGroups = []groupSpec{
	{Name: "payments-engineers", Policies: []string{"payments-api-write", "payments-db-creds"}, Members: []string{"alice-anderson", "svc-payments-api"}, Metadata: map[string]string{"cost-center": "FAKE-CC-100"}},
	{Name: "platform-admins", Policies: []string{"platform-admin"}, Members: []string{"bob-brown", "erin-evans"}, Metadata: map[string]string{"cost-center": "FAKE-CC-200"}},
	{Name: "security-team", Policies: []string{"security-auditor"}, Members: []string{"carol-chen"}},
	{Name: "contractors", Policies: []string{"deny-production-secrets"}, Members: []string{"dave-diaz"}},
	{Name: "all-engineering", Policies: []string{"kv-self-service", "kv-team-templated"}, Subgroups: []string{"payments-engineers", "platform-admins"}},
	{Name: "empty-legacy-group", Policies: []string{"legacy-everything-read"}},
}

// rootExternalGroups are mapped to groups reported by an auth method.
var rootExternalGroups = []groupSpec{
	{Name: "ci-maintainers", Policies: []string{"ci-deploy"}, AliasMount: "jwt", AliasName: "maintainers"},
	{Name: "idp-security-admins", Policies: []string{"security-auditor", "break-glass"}, AliasMount: "oidc", AliasName: "security-admins"},
	{Name: "k8s-platform-system", Policies: []string{"kubernetes-workload"}, AliasMount: "kubernetes", AliasName: "platform-system"},
}

// seedIdentity creates entities, aliases, groups, the OIDC provider objects
// and a login MFA method in the root namespace.
func (s *Seeder) seedIdentity() {
	entityIDs := s.seedEntities(s.root, rootEntities)
	groupIDs := s.seedGroups(s.root, rootInternalGroups, entityIDs)
	if s.seedOIDCProvider(entityIDs, groupIDs) {
		s.seedOIDCAuth()
	}
	// External groups come last: one of them is tied to the OIDC auth mount
	// created just above.
	s.seedGroups(s.root, rootExternalGroups, entityIDs)
	s.seedLoginMFA(groupIDs)
}

// seedEntities creates entities and their aliases and returns the entity IDs
// by name.
func (s *Seeder) seedEntities(c *Client, entities []entitySpec) map[string]string {
	ids := map[string]string{}
	accessors := map[string]string{}
	for _, entity := range entities {
		path := "identity/entity/name/" + entity.Name
		if !s.put(c, "Identity entities", path, map[string]any{
			"metadata": entity.Metadata, "policies": entity.Policies, "disabled": entity.Disabled,
		}) {
			continue
		}
		read, err := c.Read(path)
		if err != nil {
			s.failf("Identity entities: %v", err)
			continue
		}
		ids[entity.Name] = str(read.Data, "id")

		for _, alias := range entity.Aliases {
			accessor, ok := accessors[alias.Mount]
			if !ok {
				accessor, err = s.authAccessor(c, alias.Mount)
				if err != nil {
					s.skipf("Entity alias for %s: %v.", entity.Name, err)
					continue
				}
				accessors[alias.Mount] = accessor
			}
			name := alias.Name
			if alias.AppRoleRole != "" {
				roleID, err := c.Read("auth/" + alias.Mount + "/role/" + alias.AppRoleRole + "/role-id")
				if err != nil {
					s.failf("Identity entity aliases: %v", err)
					continue
				}
				name = str(roleID.Data, "role_id")
			}
			s.ensureEntityAlias(c, ids[entity.Name], accessor, name)
		}
	}
	return ids
}

// ensureEntityAlias creates an entity alias unless one with the same name
// already exists on the same auth mount.
func (s *Seeder) ensureEntityAlias(c *Client, entityID, accessor, name string) {
	const category = "Identity entity aliases"
	found, err := c.Write("identity/lookup/entity", map[string]any{"alias_name": name, "alias_mount_accessor": accessor})
	if err != nil {
		s.failf("%s: %v", category, err)
		return
	}
	if str(found.Data, "id") != "" {
		s.sum.Add(category, false)
		return
	}
	if _, err := c.Write("identity/entity-alias", map[string]any{"name": name, "canonical_id": entityID, "mount_accessor": accessor}); err != nil {
		s.failf("%s: %v", category, err)
		return
	}
	s.sum.Add(category, true)
}

// seedGroups creates internal and external groups and returns the group IDs
// by name.
func (s *Seeder) seedGroups(c *Client, groups []groupSpec, entityIDs map[string]string) map[string]string {
	ids := map[string]string{}
	for _, group := range groups {
		body := map[string]any{"policies": group.Policies, "metadata": group.Metadata}
		category := "Identity groups (internal)"
		if group.AliasMount != "" {
			category = "Identity groups (external)"
			body["type"] = "external"
		} else {
			body["type"] = "internal"
			body["member_entity_ids"] = lookupAll(entityIDs, group.Members)
			body["member_group_ids"] = lookupAll(ids, group.Subgroups)
		}
		path := "identity/group/name/" + group.Name
		if !s.put(c, category, path, body) {
			continue
		}
		read, err := c.Read(path)
		if err != nil {
			s.failf("%s: %v", category, err)
			continue
		}
		ids[group.Name] = str(read.Data, "id")

		if group.AliasMount == "" {
			continue
		}
		accessor, err := s.authAccessor(c, group.AliasMount)
		if err != nil {
			s.skipf("Group alias for %s: %v.", group.Name, err)
			continue
		}
		// An external group has at most one alias; the group itself tells
		// whether it is already set.
		if alias, _ := read.Data["alias"].(map[string]any); str(alias, "name") != "" {
			s.sum.Add("Identity group aliases", false)
			continue
		}
		if _, err := c.Write("identity/group-alias", map[string]any{
			"name": group.AliasName, "mount_accessor": accessor, "canonical_id": ids[group.Name],
		}); err != nil {
			s.failf("Identity group aliases: %v", err)
			continue
		}
		s.sum.Add("Identity group aliases", true)
	}
	return ids
}

// lookupAll maps names to IDs and drops names without an ID.
func lookupAll(ids map[string]string, names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if id := ids[name]; id != "" {
			out = append(out, id)
		}
	}
	return out
}

// seedOIDCProvider creates the objects that make OpenBao an OpenID Connect
// identity provider: a signing key, assignments, scopes, clients and the
// provider itself, plus one identity token role.
//
// It returns false when the server has no OIDC provider support.
func (s *Seeder) seedOIDCProvider(entityIDs, groupIDs map[string]string) bool {
	if _, err := s.root.List("identity/oidc/key"); err != nil && isUnsupported(err) {
		s.skipf("The OIDC provider is not supported by this server.")
		return false
	}

	s.put(s.root, "OIDC keys", "identity/oidc/key/lab-signing-key", map[string]any{
		"algorithm": "RS256", "rotation_period": "24h", "verification_ttl": "48h", "allowed_client_ids": []string{"*"},
	})
	s.put(s.root, "OIDC keys", "identity/oidc/key/lab-workload-key", map[string]any{
		"algorithm": "ES256", "rotation_period": "168h", "verification_ttl": "336h", "allowed_client_ids": []string{"*"},
	})
	s.put(s.root, "OIDC assignments", "identity/oidc/assignment/engineering-only", map[string]any{
		"group_ids":  lookupAll(groupIDs, []string{"all-engineering"}),
		"entity_ids": lookupAll(entityIDs, []string{"carol-chen"}),
	})
	s.put(s.root, "OIDC scopes", "identity/oidc/scope/groups", map[string]any{
		"description": "Names of the groups the user belongs to",
		"template":    `{"groups": {{identity.entity.groups.names}}}`,
	})
	s.put(s.root, "OIDC scopes", "identity/oidc/scope/profile-lite", map[string]any{
		"description": "Entity name and team",
		"template":    `{"username": {{identity.entity.name}}, "team": {{identity.entity.metadata.team}}}`,
	})
	s.put(s.root, "OIDC clients", "identity/oidc/client/lab-grafana", map[string]any{
		"key":              "lab-signing-key",
		"redirect_uris":    []string{"https://grafana.lab.example.test/login/generic_oauth"},
		"assignments":      []string{"engineering-only"},
		"id_token_ttl":     "30m",
		"access_token_ttl": "1h",
		"client_type":      "confidential",
	})
	s.put(s.root, "OIDC clients", "identity/oidc/client/lab-single-page-app", map[string]any{
		"key":           "lab-signing-key",
		"redirect_uris": []string{"https://portal.lab.example.test/callback", "http://127.0.0.1:3000/callback"},
		"assignments":   []string{"allow_all"},
		"client_type":   "public",
	})
	s.put(s.root, "OIDC providers", "identity/oidc/provider/lab-provider", map[string]any{
		// A fixed issuer instead of the pod IP address, so that the OIDC
		// auth mount below can reach the provider from inside the pod.
		"issuer":             inPodAddress,
		"allowed_client_ids": []string{"*"},
		"scopes_supported":   []string{"groups", "profile-lite"},
	})
	// Identity token roles let workloads obtain signed identity tokens
	// (identity/oidc/token/<role>) without the full OIDC flow.
	s.put(s.root, "OIDC identity token roles", "identity/oidc/role/workload-identity", map[string]any{
		"key": "lab-workload-key", "ttl": "15m",
		"template": `{"team": {{identity.entity.metadata.team}}, "entity": {{identity.entity.name}}}`,
	})
	return true
}

// inPodAddress is the address under which an OpenBao server reaches its own
// API from inside its pod. It does not depend on the host port of the lab.
const inPodAddress = "http://127.0.0.1:8200"

// seedOIDCAuth enables an OIDC auth mount ("single sign-on") whose identity
// provider is the OIDC provider of this very cluster. That is circular and
// of no practical use, but it gives the lab a completely configured OIDC
// auth method (discovery URL, client ID and secret, roles) without needing
// an external identity provider.
func (s *Seeder) seedOIDCAuth() {
	if !s.hasPlugin("auth", "oidc") {
		s.skipf("Auth method \"oidc\" is not in this server's plugin catalog.")
		return
	}
	client, err := s.root.Read("identity/oidc/client/lab-grafana")
	if err != nil {
		s.failf("OIDC auth configuration: %v", err)
		return
	}
	if !s.ensureAuthMount(s.root, mountSpec{
		Path: "oidc", Type: "oidc",
		Description: "Lab: single sign-on for employees (the identity provider is this cluster's own OIDC provider)",
		Config:      map[string]any{"default_lease_ttl": "8h", "max_lease_ttl": "12h", "listing_visibility": "unauth"},
	}) {
		return
	}
	if !s.configure(s.root, "OIDC auth configuration", "auth/oidc/config", map[string]any{
		"oidc_discovery_url": inPodAddress + "/v1/identity/oidc/provider/lab-provider",
		"oidc_client_id":     str(client.Data, "client_id"),
		"oidc_client_secret": str(client.Data, "client_secret"),
		"default_role":       "employees",
	}) {
		return
	}
	roles := map[string]map[string]any{
		"employees": {
			"role_type":             "oidc",
			"user_claim":            "sub",
			"groups_claim":          "groups",
			"oidc_scopes":           []string{"groups", "profile-lite"},
			"allowed_redirect_uris": []string{"http://localhost:8250/oidc/callback", strings.TrimRight(s.cfg.Addr, "/") + "/ui/vault/auth/oidc/oidc/callback"},
			"token_policies":        []string{"kv-self-service", "kv-team-templated"},
			"token_ttl":             "8h",
		},
		"security-admins": {
			"role_type":             "oidc",
			"user_claim":            "sub",
			"groups_claim":          "groups",
			"bound_claims":          map[string]any{"groups": []string{"security-team"}},
			"allowed_redirect_uris": []string{"http://localhost:8250/oidc/callback"},
			"token_policies":        []string{"security-auditor"},
			"token_ttl":             "1h",
			"token_max_ttl":         "4h",
		},
	}
	for name, role := range roles {
		s.put(s.root, "OIDC auth roles", "auth/oidc/role/"+name, role)
	}
}

// seedLoginMFA creates a TOTP login MFA method and enforces it for the
// members of one group.
func (s *Seeder) seedLoginMFA(groupIDs map[string]string) {
	const category = "Login MFA methods"
	methods, err := s.root.List("identity/mfa/method/totp")
	if err != nil {
		if isUnsupported(err) {
			s.skipf("Login MFA is not supported by this server.")
			return
		}
		s.failf("%s: %v", category, err)
		return
	}
	var methodID string
	if len(methods) > 0 {
		methodID = methods[0]
		s.sum.Add(category, false)
	} else {
		created, err := s.root.Write("identity/mfa/method/totp", map[string]any{
			"method_name": "lab-totp", "issuer": "Lab Fake Corp", "period": 30, "key_size": 30, "algorithm": "SHA256", "digits": 6,
		})
		if err != nil {
			s.failf("%s: %v", category, err)
			return
		}
		methodID = str(created.Data, "method_id")
		s.sum.Add(category, true)
	}
	securityTeam := groupIDs["security-team"]
	if methodID == "" || securityTeam == "" {
		s.failf("Login MFA enforcements: %s", fmt.Sprintf("missing method ID (%q) or group ID (%q)", methodID, securityTeam))
		return
	}
	// Only the security team has to present a TOTP code. The seeder never
	// logs in as a member of that group, so its own logins keep working.
	s.put(s.root, "Login MFA enforcements", "identity/mfa/login-enforcement/security-team-totp", map[string]any{
		"mfa_method_ids":     []string{methodID},
		"identity_group_ids": []string{securityTeam},
	})
}
