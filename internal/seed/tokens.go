package seed

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// jwtLoginSubject is the "sub" claim of the JWT the seeder signs to log
	// in through the JWT auth method. An entity alias with the same name is
	// created in seedIdentity.
	jwtLoginSubject = "project_path:lab/payments-api:ref_type:branch:ref:main"

	// seedMetaKey marks tokens created directly by the seeder, so that a
	// later run can recognize them.
	seedMetaKey = "lab_seed_id"

	// DiscoveryPolicyName is the name under which the least-privilege
	// discovery policy is loaded.
	DiscoveryPolicyName = "bao-discovery"
	// DiscoveryTokenFile is the name of the file in the state directory that
	// holds the token for the discovery tool.
	DiscoveryTokenFile = "discovery-token"
)

// liveToken is what the seeder needs to know about an existing token.
type liveToken struct {
	DisplayName string
	Path        string
	Meta        map[string]any
}

// tokenInventory lists the service tokens that currently exist in the
// namespace of c. It is how the seeder avoids creating the same tokens again
// on every run.
func (s *Seeder) tokenInventory(c *Client) ([]liveToken, error) {
	accessors, err := c.List("auth/token/accessors")
	if err != nil {
		return nil, err
	}
	tokens := make([]liveToken, 0, len(accessors))
	for _, accessor := range accessors {
		lookup, err := c.Write("auth/token/lookup-accessor", map[string]any{"accessor": accessor})
		if err != nil {
			// The token may have expired between the list and the lookup.
			continue
		}
		meta, _ := lookup.Data["meta"].(map[string]any)
		tokens = append(tokens, liveToken{DisplayName: str(lookup.Data, "display_name"), Path: str(lookup.Data, "path"), Meta: meta})
	}
	return tokens, nil
}

func hasToken(tokens []liveToken, match func(liveToken) bool) bool {
	for _, token := range tokens {
		if match(token) {
			return true
		}
	}
	return false
}

// seedTokens creates live tokens of different kinds, performs a few logins
// (which create tokens and entity aliases the way real clients do) and
// requests dynamic database credentials (which create leases).
//
// Tokens and leases expire. When the lab has been running for a while, run
// the seeder again to bring them back.
func (s *Seeder) seedTokens() {
	inventory, err := s.tokenInventory(s.root)
	if err != nil {
		s.failf("Live tokens: cannot list existing tokens: %v", err)
		return
	}

	// --- Tokens created directly through the token auth method -----------
	direct := []struct {
		id, path string
		body     map[string]any
	}{
		{"orphan-monitoring", "auth/token/create-orphan", map[string]any{
			"display_name": "monitoring-exporter", "policies": []string{"security-auditor"}, "ttl": "720h", "renewable": true,
		}},
		{"forgotten-admin", "auth/token/create", map[string]any{
			"display_name": "temporary-admin-do-not-use", "policies": []string{"admin-full"}, "ttl": "768h", "no_default_policy": true,
		}},
		{"limited-use", "auth/token/create", map[string]any{
			"display_name": "one-off-import-job", "policies": []string{"ci-deploy"}, "ttl": "168h", "explicit_max_ttl": "336h", "num_uses": 25,
		}},
		{"periodic-service", "auth/token/create/periodic-service", map[string]any{
			"display_name": "payments-sidecar", "policies": []string{"payments-api-read"},
		}},
		{"batch-jobs-role", "auth/token/create/batch-jobs", map[string]any{
			"display_name": "nightly-billing", "policies": []string{"billing-worker"}, "ttl": "72h",
		}},
		{"entity-bound", "auth/token/create", map[string]any{
			"display_name": "bound-to-cidr", "policies": []string{"transit-encrypt-only"}, "ttl": "240h", "bound_cidrs": []string{"10.0.0.0/8", "127.0.0.0/8"},
		}},
	}
	for _, token := range direct {
		const category = "Live tokens created directly"
		if hasToken(inventory, func(t liveToken) bool { return t.Meta[seedMetaKey] == token.id }) {
			s.sum.Add(category, false)
			continue
		}
		token.body["meta"] = map[string]string{seedMetaKey: token.id, "created_by": "bao-seed"}
		if _, err := s.root.Write(token.path, token.body); err != nil {
			s.failf("%s: %v", category, err)
			continue
		}
		s.sum.Add(category, true)
	}

	// --- Logins ------------------------------------------------------------
	const loginCategory = "Live tokens from logins"
	login := func(c *Client, description, path string, body map[string]any, exists func(liveToken) bool, tokens []liveToken) {
		if hasToken(tokens, exists) {
			s.sum.Add(loginCategory, false)
			return
		}
		resp, err := c.WithToken("").Write(path, body)
		if err != nil {
			s.failf("%s: %s: %v", loginCategory, description, err)
			return
		}
		if resp.Auth == nil || resp.Auth.ClientToken == "" {
			s.failf("%s: %s: the login returned no token", loginCategory, description)
			return
		}
		s.sum.Add(loginCategory, true)
	}

	for _, user := range []string{"alice", "bob", "erin"} {
		path := "auth/userpass/login/" + user
		login(s.root, "userpass user "+user, path,
			map[string]any{"password": userpassUsers[user]["password"]},
			func(t liveToken) bool { return t.Path == path }, inventory)
	}

	for _, role := range []string{"payments-api", "billing-worker"} {
		roleName := role
		exists := func(t liveToken) bool { return t.Path == "auth/approle/login" && t.Meta["role_name"] == roleName }
		if hasToken(inventory, exists) {
			s.sum.Add(loginCategory, false)
			continue
		}
		roleID, err := s.root.Read("auth/approle/role/" + role + "/role-id")
		if err != nil {
			s.failf("%s: AppRole %s: %v", loginCategory, role, err)
			continue
		}
		secretID, err := s.root.Write("auth/approle/role/"+role+"/secret-id", map[string]any{"metadata": `{"issued_by":"bao-seed","purpose":"seeder login"}`})
		if err != nil {
			s.failf("%s: AppRole %s: %v", loginCategory, role, err)
			continue
		}
		login(s.root, "AppRole "+role, "auth/approle/login",
			map[string]any{"role_id": str(roleID.Data, "role_id"), "secret_id": str(secretID.Data, "secret_id")},
			exists, inventory)
	}

	if s.hasPlugin("auth", "jwt") {
		now := time.Now()
		token, err := signJWT(labKey(jwtKeyLabel), map[string]any{
			"iss": jwtIssuer, "aud": jwtAudience, "sub": jwtLoginSubject,
			"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(),
			"ref_protected": "true", "project_path": "lab/payments-api", "pipeline_id": "424242",
			"groups": []string{"maintainers"},
		})
		if err != nil {
			s.failf("%s: JWT: %v", loginCategory, err)
		} else {
			login(s.root, "JWT role ci-deploy", "auth/jwt/login", map[string]any{"role": "ci-deploy", "jwt": token},
				func(t liveToken) bool { return t.Path == "auth/jwt/login" }, inventory)
		}
	}

	if s.hasPlugin("auth", "kubernetes") {
		if strings.TrimSpace(s.cfg.KubernetesJWT) == "" {
			s.skipf("Login through the Kubernetes auth method: no service account token was given (lab/seed.sh passes one automatically).")
		} else {
			login(s.root, "Kubernetes role "+kubernetesLoginRole, "auth/kubernetes/login",
				map[string]any{"role": kubernetesLoginRole, "jwt": strings.TrimSpace(s.cfg.KubernetesJWT)},
				func(t liveToken) bool { return t.Path == "auth/kubernetes/login" }, inventory)
		}
	}

	// One login inside a namespace, so that tokens exist outside the root
	// namespace as well.
	if nsClient := s.root.WithNamespace("team-payments"); s.namespaceSeeded("team-payments") {
		nsInventory, err := s.tokenInventory(nsClient)
		if err != nil {
			s.failf("%s: cannot list tokens in team-payments: %v", loginCategory, err)
		} else {
			login(nsClient, "userpass user pat in namespace team-payments", "auth/userpass/login/pat",
				map[string]any{"password": "FAKE-password-pat"},
				func(t liveToken) bool { return t.Path == "auth/userpass/login/pat" }, nsInventory)
		}
	}

	s.seedDatabaseLeases()
}

func (s *Seeder) namespaceSeeded(path string) bool {
	for _, ns := range s.namespaces {
		if ns == path {
			return true
		}
	}
	return false
}

// seedDiscoveryToken prepares the token that bao-discovery uses against the
// lab and writes it to the state directory.
//
// The setup is the least-privilege workflow documented for real clusters:
// the policy is generated from the lab's mount tables (see
// GenerateDiscoveryPolicy), loaded as policy "bao-discovery", and the token
// carries that policy and nothing else (not even "default"). A copy of the
// generated policy is kept in the state directory for inspection.
func (s *Seeder) seedDiscoveryToken() {
	const category = "Discovery token"
	tokenPath := filepath.Join(s.cfg.StateDir, DiscoveryTokenFile)

	policy, remarks, err := GenerateDiscoveryPolicy(s.cfg.Addr, s.cfg.Token)
	if err != nil {
		s.failf("%s: cannot generate the discovery policy: %v", category, err)
		return
	}
	for _, remark := range remarks {
		s.warnf("Discovery policy: %s.", remark)
	}
	if err := s.writeStateFile(GeneratedPolicyFile, []byte(policy)); err != nil {
		s.failf("%s: %v", category, err)
		return
	}

	// Always (re)load the policy so that new mounts are covered.
	if !s.put(s.root, "ACL policies", "sys/policies/acl/"+DiscoveryPolicyName, map[string]any{"policy": policy}) {
		return
	}
	s.okf("Policy %q generated from the lab's mount tables (%d path rules); a copy is in %s.",
		DiscoveryPolicyName, strings.Count(policy, "\npath \""), filepath.Join(s.cfg.StateDir, GeneratedPolicyFile))

	// Reuse the token from an earlier run while it is still valid and
	// carries exactly the discovery policy.
	if existing, err := os.ReadFile(tokenPath); err == nil && strings.TrimSpace(string(existing)) != "" {
		lookup, err := s.root.WithToken(strings.TrimSpace(string(existing))).Read("auth/token/lookup-self")
		if err == nil && isOnlyPolicy(lookup.Data["policies"], DiscoveryPolicyName) && num(lookup.Data, "ttl") > 3600 {
			s.sum.Add(category, false)
			s.discoveryTokenSource = fmt.Sprintf("least-privilege token with only the %q policy", DiscoveryPolicyName)
			s.okf("The existing token in %s is still valid and limited to policy %q.", tokenPath, DiscoveryPolicyName)
			return
		}
	}

	created, err := s.root.Write("auth/token/create-orphan", map[string]any{
		"display_name":      "bao-discovery",
		"policies":          []string{DiscoveryPolicyName},
		"no_default_policy": true,
		"ttl":               "768h",
		"renewable":         false,
		"meta":              map[string]string{seedMetaKey: "discovery-token", "created_by": "bao-seed"},
	})
	if err != nil {
		s.failf("%s: %v", category, err)
		return
	}
	if created.Auth == nil || created.Auth.ClientToken == "" {
		s.failf("%s: token creation returned no token", category)
		return
	}
	if err := s.writeStateFile(DiscoveryTokenFile, []byte(created.Auth.ClientToken+"\n")); err != nil {
		s.failf("%s: %v", category, err)
		return
	}
	s.sum.Add(category, true)
	s.discoveryTokenSource = fmt.Sprintf("least-privilege token with only the %q policy", DiscoveryPolicyName)
	s.okf("Token with only the %q policy written to %s (mode 0600).", DiscoveryPolicyName, tokenPath)
}

// isOnlyPolicy reports whether a token's policy list (as decoded from JSON)
// consists of exactly the one named policy.
func isOnlyPolicy(policies any, name string) bool {
	list, ok := policies.([]any)
	return ok && len(list) == 1 && list[0] == name
}

// printSummary prints the closing summary table and pointers.
func (s *Seeder) printSummary() {
	fmt.Fprintf(s.out, "\n[STEP] Summary\n\n")
	s.sum.Render(s.out)
	fmt.Fprintln(s.out)
	if len(s.namespaces) > 0 {
		fmt.Fprintf(s.out, "  Namespaces: %s\n", strings.Join(s.namespaces, ", "))
	}
	if s.discoveryTokenSource != "" {
		fmt.Fprintf(s.out, "  Discovery token: %s\n                   stored in %s\n", s.discoveryTokenSource, filepath.Join(s.cfg.StateDir, DiscoveryTokenFile))
	}
	fmt.Fprintf(s.out, "  All values are fake. Counts include objects inside namespaces.\n")
	if s.failures == 0 {
		fmt.Fprintf(s.out, "\n[OK]   Seeding finished without failures.\n")
	} else {
		fmt.Fprintf(s.out, "\n[FAIL] Seeding finished with %d failure(s).\n", s.failures)
	}
}
