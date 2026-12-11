package seed

import "strings"

// seedOtherEngines mounts the remaining builtin secrets engines. Each engine
// is only mounted when the server's plugin catalog offers it, so the seeder
// keeps working across OpenBao versions that ship different sets of plugins.
func (s *Seeder) seedOtherEngines() {
	s.seedSSH()
	s.seedTOTP()
	s.seedKubernetesSecrets()
	s.seedRabbitMQ()

	// Engines that a migration inventory often contains but that this
	// server does not ship. Naming them makes the gap visible.
	var missing []string
	for _, engine := range []string{"ldap", "openldap", "aws", "consul", "nomad"} {
		if !s.hasPlugin("secret", engine) {
			missing = append(missing, engine)
		}
	}
	if len(missing) > 0 {
		s.skipf("Secrets engines not in this server's plugin catalog, nothing to seed: %s.", strings.Join(missing, ", "))
	}
}

// seedSSH configures an SSH certificate authority with user, host and
// one-time-password roles.
func (s *Seeder) seedSSH() {
	if !s.hasPlugin("secret", "ssh") {
		s.skipf("Secrets engine \"ssh\" is not in this server's plugin catalog.")
		return
	}
	if !s.ensureSecretsMount(s.root, mountSpec{
		Path: "ssh", Type: "ssh",
		Description: "Lab: SSH certificate authority for users and hosts",
		Config:      map[string]any{"default_lease_ttl": "30m", "max_lease_ttl": "12h"},
	}) {
		return
	}

	s.seedSSHIssuers()

	roles := map[string]map[string]any{
		"admin-user-cert": {
			"key_type":                "ca",
			"allow_user_certificates": true,
			"allowed_users":           "ubuntu,ec2-user,admin",
			"default_user":            "ubuntu",
			"default_extensions":      map[string]string{"permit-pty": "", "permit-port-forwarding": ""},
			"ttl":                     "30m",
			"max_ttl":                 "8h",
			"algorithm_signer":        "default",
		},
		"developer-user-cert": {
			"key_type":                 "ca",
			"allow_user_certificates":  true,
			"allowed_users":            "{{identity.entity.name}}",
			"allowed_users_template":   true,
			"default_extensions":       map[string]string{"permit-pty": ""},
			"allowed_critical_options": "source-address",
			"ttl":                      "1h",
			"max_ttl":                  "4h",
		},
		"host-cert": {
			"key_type":                "ca",
			"allow_host_certificates": true,
			"allowed_domains":         "lab.example.test,internal.lab.example.test",
			"allow_subdomains":        true,
			"ttl":                     "720h",
			"max_ttl":                 "8760h",
		},
		"otp-legacy-hosts": {
			"key_type":      "otp",
			"default_user":  "ubuntu",
			"allowed_users": "ubuntu,root",
			"cidr_list":     "10.50.0.0/16,10.60.0.0/16",
			"port":          22,
		},
	}
	for name, role := range roles {
		s.put(s.root, "SSH roles", "ssh/roles/"+name, role)
	}
}

// seedSSHIssuers creates the SSH CA keys. OpenBao supports several named
// issuers per SSH mount (Vault has exactly one CA per mount); the lab creates
// a current default issuer and an older one that is still trusted. On a
// server without multi-issuer support a single CA is generated instead.
func (s *Seeder) seedSSHIssuers() {
	const category = "SSH certificate authorities (issuers)"
	issuers := []struct {
		name string
		body map[string]any
	}{
		{"lab-ssh-ca-current", map[string]any{"generate_signing_key": true, "key_type": "ed25519"}},
		{"lab-ssh-ca-2019", map[string]any{"generate_signing_key": true, "key_type": "rsa", "key_bits": 3072}},
	}

	listing, err := s.root.Read("ssh/issuers?list=true")
	if err != nil && !IsNotFound(err) {
		if !isUnsupported(err) {
			s.failf("%s: %v", category, err)
			return
		}
		// Older servers: one unnamed CA per mount. Generating it a second
		// time fails, so check first.
		if _, err := s.root.Read("ssh/config/ca"); err == nil {
			s.sum.Add(category, false)
		} else if _, err := s.root.Write("ssh/config/ca", issuers[0].body); err != nil {
			s.failf("%s: %v", category, err)
		} else {
			s.sum.Add(category, true)
		}
		return
	}
	existing := map[string]bool{}
	if listing != nil {
		info, _ := listing.Data["key_info"].(map[string]any)
		for _, entry := range info {
			if fields, ok := entry.(map[string]any); ok {
				existing[str(fields, "issuer_name")] = true
			}
		}
	}
	for _, issuer := range issuers {
		if existing[issuer.name] {
			s.sum.Add(category, false)
			continue
		}
		if _, err := s.root.Write("ssh/issuers/import/"+issuer.name, issuer.body); err != nil {
			s.failf("%s: %v", category, err)
			continue
		}
		s.sum.Add(category, true)
	}
	s.configure(s.root, "SSH default issuer", "ssh/config/issuers", map[string]any{"default": issuers[0].name})
}

// seedTOTP creates a few time-based one-time-password keys.
func (s *Seeder) seedTOTP() {
	if !s.hasPlugin("secret", "totp") {
		s.skipf("Secrets engine \"totp\" is not in this server's plugin catalog.")
		return
	}
	if !s.ensureSecretsMount(s.root, mountSpec{Path: "totp", Type: "totp", Description: "Lab: TOTP keys for shared accounts"}) {
		return
	}
	// Writing a key again would replace its seed, so existing keys are kept.
	keys := map[string]map[string]any{
		"alice-anderson": {"generate": true, "issuer": "Lab Fake Corp", "account_name": "alice.anderson@lab.example.test"},
		"shared-cloud-console-root": {"generate": true, "issuer": "Fake Cloud Console", "account_name": "root@lab.example.test",
			"algorithm": "SHA256", "digits": 8, "period": 60, "exported": false},
		// A key imported from an existing seed. The seed is the well-known
		// RFC 6238 test value ("12345678901234567890" in base32).
		"imported-vpn-gateway": {"generate": false, "issuer": "Lab VPN", "account_name": "vpn-admin",
			"key": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"},
	}
	for name, key := range keys {
		s.create(s.root, "TOTP keys", "totp/keys/"+name, key)
	}
}

// seedKubernetesSecrets configures the Kubernetes secrets engine against the
// cluster OpenBao itself runs in. Only configuration and roles are written;
// no service account tokens are generated.
func (s *Seeder) seedKubernetesSecrets() {
	if !s.hasPlugin("secret", "kubernetes") {
		s.skipf("Secrets engine \"kubernetes\" is not in this server's plugin catalog.")
		return
	}
	if !s.ensureSecretsMount(s.root, mountSpec{
		Path: "kubernetes", Type: "kubernetes",
		Description: "Lab: short-lived Kubernetes service account tokens",
	}) {
		return
	}
	// With an empty host OpenBao uses the in-cluster configuration of its
	// own pod.
	s.configure(s.root, "Kubernetes secrets engine configuration", "kubernetes/config", map[string]any{
		"kubernetes_host": "https://kubernetes.default.svc:443",
	})
	roles := map[string]map[string]any{
		"deployer": {
			"allowed_kubernetes_namespaces": []string{"default", "payments"},
			"kubernetes_role_type":          "Role",
			"generated_role_rules":          `{"rules":[{"apiGroups":["apps"],"resources":["deployments"],"verbs":["get","list","patch"]}]}`,
			"token_default_ttl":             "10m",
			"token_max_ttl":                 "1h",
		},
		"cluster-viewer": {
			"allowed_kubernetes_namespaces": []string{"*"},
			"kubernetes_role_name":          "view",
			"kubernetes_role_type":          "ClusterRole",
			"token_default_ttl":             "15m",
		},
	}
	for name, role := range roles {
		s.put(s.root, "Kubernetes secrets engine roles", "kubernetes/roles/"+name, role)
	}
}

// seedRabbitMQ mounts the RabbitMQ secrets engine with a connection to a
// broker that does not exist. Connection verification is switched off, which
// is enough to store configuration and roles for discovery to find.
func (s *Seeder) seedRabbitMQ() {
	if !s.hasPlugin("secret", "rabbitmq") {
		s.skipf("Secrets engine \"rabbitmq\" is not in this server's plugin catalog.")
		return
	}
	if !s.ensureSecretsMount(s.root, mountSpec{
		Path: "rabbitmq", Type: "rabbitmq",
		Description: "Lab: dynamic RabbitMQ users (the broker address is fake)",
	}) {
		return
	}
	s.configure(s.root, "RabbitMQ connection", "rabbitmq/config/connection", map[string]any{
		"connection_uri":    "http://rabbitmq.lab.example.test:15672",
		"username":          "bao_admin",
		"password":          "FAKE-rabbitmq-admin-password",
		"verify_connection": false,
	})
	s.configure(s.root, "RabbitMQ lease configuration", "rabbitmq/config/lease", map[string]any{"ttl": 3600, "max_ttl": 86400})
	roles := map[string]map[string]any{
		"orders-consumer": {
			"vhosts": `{"/orders":{"configure":"","write":"","read":"^orders\\..*"}}`,
		},
		"events-publisher": {
			"tags":   "monitoring",
			"vhosts": `{"/events":{"configure":"^events\\..*","write":"^events\\..*","read":""}}`,
		},
	}
	for name, role := range roles {
		s.put(s.root, "RabbitMQ roles", "rabbitmq/roles/"+name, role)
	}
}
