package seed

import "strings"

// Names shared between the auth, identity and token steps.
const (
	jwtIssuer   = "https://ci.lab.example.test"
	jwtAudience = "openbao-lab"
	// jwtKeyLabel selects the lab key the JWT auth method trusts.
	jwtKeyLabel = "jwt-auth-issuer"
	// kubernetesLoginRole is the Kubernetes auth role the seeder itself can
	// log in with when it is given a service account token.
	kubernetesLoginRole = "lab-default-service-account"
)

// userpassUsers are the human users of the root namespace. Passwords are
// fake and identical in shape so nobody mistakes them for real ones.
//
// Token lifetimes in the lab are longer than one would choose in production
// (a day or more instead of minutes), so that the tokens created by the
// seeder's logins are still there when discovery runs later.
var userpassUsers = map[string]map[string]any{
	"alice": {"password": "FAKE-password-alice", "token_policies": []string{"kv-self-service", "kv-team-templated", "payments-api-read", "userpass-self-password", "totp-user"}, "token_ttl": "24h"},
	"bob":   {"password": "FAKE-password-bob", "token_policies": []string{"platform-admin", "kv-self-service", "userpass-self-password"}, "token_ttl": "24h", "token_max_ttl": "72h"},
	"carol": {"password": "FAKE-password-carol", "token_policies": []string{"security-auditor"}, "token_ttl": "8h"},
	"dave":  {"password": "FAKE-password-dave", "token_policies": []string{"expiring-contractor-access", "deny-production-secrets"}, "token_ttl": "1h", "token_max_ttl": "2h", "token_bound_cidrs": []string{"127.0.0.0/8", "10.0.0.0/8"}},
	"erin":  {"password": "FAKE-password-erin", "token_policies": []string{"pki-admin", "ssh-ops-signer", "kv-self-service"}, "token_ttl": "48h", "token_num_uses": 0},
	"frank": {"password": "FAKE-password-frank", "token_policies": []string{"legacy-everything-read"}, "token_no_default_policy": true},
}

// approleRole describes one AppRole role and how many secret IDs it has.
type approleRole struct {
	Name      string
	Body      map[string]any
	SecretIDs int
}

var approleRoles = []approleRole{
	{
		Name: "payments-api",
		Body: map[string]any{
			"token_policies": []string{"payments-api-read", "payments-db-creds", "transit-encrypt-only"},
			"token_ttl":      "24h", "token_max_ttl": "72h",
			"secret_id_ttl": "0", "secret_id_num_uses": 0,
			"bind_secret_id": true,
		},
		SecretIDs: 2,
	},
	{
		Name: "billing-worker",
		Body: map[string]any{
			"token_policies":        []string{"billing-worker"},
			"token_period":          "24h",
			"secret_id_bound_cidrs": []string{"10.0.0.0/8", "127.0.0.0/8"},
			"token_bound_cidrs":     []string{"10.0.0.0/8", "127.0.0.0/8"},
		},
		SecretIDs: 1,
	},
	{
		Name: "ci-runner",
		Body: map[string]any{
			"token_policies": []string{"ci-deploy", "ci-pki-issue"},
			// Batch tokens are not stored and cannot be listed; a role that
			// issues them is still worth knowing about.
			"token_type": "batch", "token_ttl": "15m",
			"secret_id_ttl": "720h", "secret_id_num_uses": 100,
		},
		SecretIDs: 1,
	},
	{
		Name: "terraform",
		Body: map[string]any{
			"token_policies": []string{"platform-admin", "identity-manager"},
			"token_ttl":      "30m", "token_max_ttl": "2h", "token_num_uses": 50,
			"token_no_default_policy": true,
		},
		SecretIDs: 1,
	},
	{
		Name: "legacy-no-secret-id",
		Body: map[string]any{
			// Login with the role ID alone, restricted only by source
			// address. A weak configuration that a review should flag.
			"bind_secret_id":    false,
			"token_bound_cidrs": []string{"10.99.0.0/16"},
			"token_policies":    []string{"legacy-everything-read"},
			"token_ttl":         "768h",
		},
	},
}

// seedAuth enables and configures the auth methods of the root namespace.
func (s *Seeder) seedAuth() {
	s.seedUserpass()
	s.seedAppRole()
	s.seedKubernetesAuth()
	s.seedJWTAuth()
	s.seedCertAuth()
	s.seedTokenRoles()

	// OpenBao 2.7 no longer ships the LDAP, RADIUS and Kerberos auth
	// methods as builtin plugins. Naming them makes the gap visible.
	var missing []string
	for _, method := range []string{"ldap", "radius", "kerberos"} {
		if !s.hasPlugin("auth", method) {
			missing = append(missing, method)
		}
	}
	if len(missing) > 0 {
		s.skipf("Auth methods not in this server's plugin catalog, nothing to seed: %s.", strings.Join(missing, ", "))
	}
}

func (s *Seeder) seedUserpass() {
	// The mount itself was created in seedPolicies (a templated policy
	// needs its accessor); here it only has to be present.
	mounts, err := s.root.Read("sys/auth")
	if err != nil {
		s.failf("Userpass users: %v", err)
		return
	}
	if _, ok := mounts.Data[userpassMount.Path+"/"]; !ok {
		s.failf("Userpass users: the auth mount %q does not exist", userpassMount.Path)
		return
	}
	// Lock accounts after repeated failed logins.
	s.configure(s.root, "Userpass tuning", "sys/auth/userpass/tune", map[string]any{
		"user_lockout_config": map[string]any{
			"lockout_threshold":     "5",
			"lockout_duration":      "15m",
			"lockout_counter_reset": "30m",
		},
	})
	for name, user := range userpassUsers {
		s.put(s.root, "Userpass users", "auth/userpass/users/"+name, user)
	}
}

func (s *Seeder) seedAppRole() {
	if !s.ensureAuthMount(s.root, mountSpec{
		Path: "approle", Type: "approle",
		Description: "Lab: machine authentication for services",
		Config:      map[string]any{"default_lease_ttl": "1h", "max_lease_ttl": "72h"},
	}) {
		return
	}
	for _, role := range approleRoles {
		s.seedAppRoleRole(s.root, "approle", role)
	}

	// A second AppRole mount, flagged "local", as used for pipelines.
	if s.ensureAuthMount(s.root, mountSpec{
		Path: "approle-ci", Type: "approle",
		Description: "Lab: AppRole mount for build agents (mounted with local=true)",
		Local:       true,
		Config:      map[string]any{"default_lease_ttl": "15m", "max_lease_ttl": "1h", "token_type": "default-service"},
	}) {
		s.seedAppRoleRole(s.root, "approle-ci", approleRole{
			Name:      "build-agent",
			Body:      map[string]any{"token_policies": []string{"ci-deploy"}, "token_ttl": "10m", "secret_id_ttl": "24h"},
			SecretIDs: 0,
		})
	}
}

// seedAppRoleRole writes one AppRole role and tops up its secret IDs to the
// wanted number.
func (s *Seeder) seedAppRoleRole(c *Client, mount string, role approleRole) {
	base := "auth/" + mount + "/role/" + role.Name
	if !s.put(c, "AppRole roles", base, role.Body) {
		return
	}
	const category = "AppRole secret IDs"
	existing, err := c.List(base + "/secret-id")
	if err != nil {
		s.failf("%s: %v", category, err)
		return
	}
	for i := 0; i < role.SecretIDs; i++ {
		if i < len(existing) {
			s.sum.Add(category, false)
			continue
		}
		if _, err := c.Write(base+"/secret-id", map[string]any{
			"metadata": `{"issued_by":"bao-seed","purpose":"lab"}`,
		}); err != nil {
			s.failf("%s: %v", category, err)
			return
		}
		s.sum.Add(category, true)
	}
}

// seedKubernetesAuth configures the Kubernetes auth method against the
// Kubernetes cluster OpenBao runs in (the kind cluster of the lab).
func (s *Seeder) seedKubernetesAuth() {
	if !s.hasPlugin("auth", "kubernetes") {
		s.skipf("Auth method \"kubernetes\" is not in this server's plugin catalog.")
		return
	}
	if !s.ensureAuthMount(s.root, mountSpec{
		Path: "kubernetes", Type: "kubernetes",
		Description: "Lab: workloads of the kind cluster",
		Config:      map[string]any{"default_lease_ttl": "1h", "max_lease_ttl": "72h"},
	}) {
		return
	}
	// With only the host set, OpenBao validates service account tokens with
	// the token and CA certificate of its own pod. The Helm chart grants the
	// required "system:auth-delegator" role.
	s.configure(s.root, "Kubernetes auth configuration", "auth/kubernetes/config", map[string]any{
		"kubernetes_host": "https://kubernetes.default.svc:443",
	})
	roles := map[string]map[string]any{
		"payments-api": {
			"bound_service_account_names":      []string{"payments-api"},
			"bound_service_account_namespaces": []string{"payments"},
			"token_policies":                   []string{"payments-api-read", "payments-db-creds"},
			"token_ttl":                        "30m",
			"audience":                         "https://kubernetes.default.svc.cluster.local",
		},
		"platform-controllers": {
			"bound_service_account_names":      []string{"*"},
			"bound_service_account_namespaces": []string{"platform-system", "kube-system"},
			"token_policies":                   []string{"kubernetes-workload", "ci-pki-issue"},
			"token_ttl":                        "1h",
			"alias_name_source":                "serviceaccount_name",
		},
		kubernetesLoginRole: {
			"bound_service_account_names":      []string{"default"},
			"bound_service_account_namespaces": []string{"default"},
			"token_policies":                   []string{"kubernetes-workload"},
			"token_ttl":                        "24h",
			"token_max_ttl":                    "72h",
		},
	}
	for name, role := range roles {
		s.put(s.root, "Kubernetes auth roles", "auth/kubernetes/role/"+name, role)
	}
}

// seedJWTAuth configures a JWT auth mount that trusts one static public key.
func (s *Seeder) seedJWTAuth() {
	if !s.hasPlugin("auth", "jwt") {
		s.skipf("Auth method \"jwt\" is not in this server's plugin catalog.")
		return
	}
	if !s.ensureAuthMount(s.root, mountSpec{
		Path: "jwt", Type: "jwt",
		Description: "Lab: CI pipeline identities (static validation key)",
		Config:      map[string]any{"default_lease_ttl": "30m", "max_lease_ttl": "72h"},
	}) {
		return
	}
	publicKey, err := publicKeyPEM(labKey(jwtKeyLabel))
	if err != nil {
		s.failf("JWT auth configuration: %v", err)
		return
	}
	if !s.configure(s.root, "JWT auth configuration", "auth/jwt/config", map[string]any{
		"jwt_validation_pubkeys": []string{publicKey},
		"jwt_supported_algs":     []string{"EdDSA"},
		"bound_issuer":           jwtIssuer,
		"default_role":           "ci-deploy",
	}) {
		return
	}
	roles := map[string]map[string]any{
		"ci-deploy": {
			"role_type":       "jwt",
			"user_claim":      "sub",
			"groups_claim":    "groups",
			"bound_audiences": []string{jwtAudience},
			"bound_claims":    map[string]any{"ref_protected": "true"},
			"claim_mappings":  map[string]string{"project_path": "project", "pipeline_id": "pipeline"},
			"token_policies":  []string{"ci-deploy", "ci-pki-issue"},
			"token_ttl":       "24h",
			"token_max_ttl":   "72h",
		},
		"release-managers": {
			"role_type":         "jwt",
			"user_claim":        "email",
			"bound_audiences":   []string{jwtAudience},
			"bound_claims_type": "glob",
			"bound_claims":      map[string]any{"project_path": "lab/releases/*"},
			"token_policies":    []string{"transit-key-admin", "pki-web-server-issuer"},
			"token_ttl":         "15m",
			"token_num_uses":    10,
		},
	}
	for name, role := range roles {
		s.put(s.root, "JWT auth roles", "auth/jwt/role/"+name, role)
	}
}

// seedCertAuth configures the TLS certificate auth method. Nobody can log in
// through it in the lab (the listener has TLS disabled), but its trusted CA
// certificates and role bindings are configuration that discovery must find.
func (s *Seeder) seedCertAuth() {
	if !s.hasPlugin("auth", "cert") {
		s.skipf("Auth method \"cert\" is not in this server's plugin catalog.")
		return
	}
	if !s.ensureAuthMount(s.root, mountSpec{
		Path: "cert", Type: "cert",
		Description: "Lab: mutual TLS authentication for appliances",
	}) {
		return
	}
	roles := []struct {
		name, keyLabel, commonName string
		body                       map[string]any
	}{
		{"datacenter-appliances", "cert-auth-ca-appliances", "Lab Fake Appliance CA", map[string]any{
			"display_name": "appliance", "allowed_common_names": []string{"*.appliances.lab.example.test"},
			"token_policies": []string{"pki-web-server-issuer"}, "token_ttl": "1h",
		}},
		{"ops-laptops", "cert-auth-ca-laptops", "Lab Fake Device CA", map[string]any{
			"display_name": "ops-laptop", "allowed_organizational_units": []string{"Operations"},
			"token_policies": []string{"ssh-ops-signer"}, "token_ttl": "8h", "token_bound_cidrs": []string{"10.0.0.0/8"},
		}},
	}
	for _, role := range roles {
		certificate, err := labCACertificatePEM(role.keyLabel, role.commonName)
		if err != nil {
			s.failf("Cert auth roles: %v", err)
			continue
		}
		role.body["certificate"] = certificate
		s.put(s.root, "Cert auth roles", "auth/cert/certs/"+role.name, role.body)
	}
}

// seedTokenRoles creates roles of the token auth method.
func (s *Seeder) seedTokenRoles() {
	roles := map[string]map[string]any{
		"batch-jobs": {
			"allowed_policies":       []string{"billing-worker", "payments-db-creds"},
			"orphan":                 true,
			"renewable":              false,
			"token_explicit_max_ttl": "72h",
			"path_suffix":            "batch-jobs",
		},
		"periodic-service": {
			"allowed_policies": []string{"payments-api-read", "transit-encrypt-only"},
			"token_period":     "72h",
			"renewable":        true,
		},
		"ci-short-lived": {
			"allowed_policies_glob":  []string{"ci-*"},
			"disallowed_policies":    []string{"admin-full"},
			"token_explicit_max_ttl": "1h",
			"token_num_uses":         20,
			"token_type":             "default-service",
		},
	}
	for name, role := range roles {
		s.put(s.root, "Token roles", "auth/token/roles/"+name, role)
	}
}
