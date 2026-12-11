package seed

import "time"

// kvSecret describes one KV version 2 secret and its history.
type kvSecret struct {
	Path string
	// Versions holds the data of each version, oldest first.
	Versions []map[string]any
	// CustomMetadata is attached to the secret's metadata.
	CustomMetadata map[string]string
	// Deleted lists versions that are soft-deleted after writing (they can
	// still be undeleted). Destroyed lists versions whose data is removed
	// permanently.
	Deleted   []int
	Destroyed []int
	// MaxVersions, CASRequired and DeleteVersionAfter override the mount
	// defaults for this one secret when set.
	MaxVersions        int
	CASRequired        bool
	DeleteVersionAfter string
}

// kvMount describes one KV version 2 mount, its configuration and content.
type kvMount struct {
	Mount mountSpec
	// MaxVersions, CASRequired and DeleteVersionAfter form the mount-level
	// KV configuration ("<mount>/config").
	MaxVersions        int
	CASRequired        bool
	DeleteVersionAfter string
	Secrets            []kvSecret
}

// versions builds a version history in which only the given field changes.
// It keeps the data tables below readable.
func versions(base map[string]any, field string, values ...string) []map[string]any {
	out := make([]map[string]any, 0, len(values))
	for _, value := range values {
		version := make(map[string]any, len(base)+1)
		for k, v := range base {
			version[k] = v
		}
		version[field] = value
		out = append(out, version)
	}
	return out
}

// fakePEM is a syntactically plausible but meaningless PEM block. It gives
// the lab a secret with a large multi-line value.
const fakePEM = `-----BEGIN FAKE PRIVATE KEY-----
VGhpcyBpcyBub3QgYSByZWFsIHByaXZhdGUga2V5LiBJdCBpcyBwbGFjZWhvbGRlciB0
ZXh0IGZvciB0aGUgYmFvLWRpc2NvdmVyeSB0ZXN0IGxhYi4gTm90aGluZyBoZXJlIGlz
IHNlY3JldCBhbmQgbm90aGluZyBoZXJlIHVubG9ja3MgYW55dGhpbmcuIExvcmVtIGlw
c3VtIGRvbG9yIHNpdCBhbWV0LCBjb25zZWN0ZXR1ciBhZGlwaXNjaW5nIGVsaXQuCg==
-----END FAKE PRIVATE KEY-----
`

// rootKVMounts is the KV version 2 content of the root namespace. All values
// are obviously fake.
var rootKVMounts = []kvMount{
	{
		Mount: mountSpec{
			Path: "secret", Type: "kv", Options: map[string]string{"version": "2"},
			Description: "Lab: general application secrets (KV version 2)",
		},
		MaxVersions: 10,
		Secrets: []kvSecret{
			{
				Path: "payments/api/stripe",
				Versions: versions(map[string]any{"account": "acct_FAKE0000000000", "webhook_secret": "whsec_FAKE_not_a_real_value"},
					"api_key", "sk_test_FAKE_v1", "sk_test_FAKE_v2", "sk_test_FAKE_v3", "sk_test_FAKE_v4"),
				CustomMetadata: map[string]string{"owner": "team-payments", "rotation": "quarterly", "data-classification": "confidential"},
				Deleted:        []int{2},
				Destroyed:      []int{1},
			},
			{
				Path: "payments/api/config",
				Versions: []map[string]any{{
					"endpoints": map[string]any{"primary": "https://api.payments.lab.example.test", "fallback": "https://api-b.payments.lab.example.test"},
					"retries":   3,
					"features":  []any{"refunds", "partial-capture"},
				}},
				CustomMetadata: map[string]string{"owner": "team-payments"},
			},
			{
				Path:           "payments/db/primary",
				Versions:       versions(map[string]any{"host": "pg-primary.lab.example.test", "port": "5432", "username": "payments_app"}, "password", "FAKE-old-password", "FAKE-current-password"),
				CustomMetadata: map[string]string{"owner": "team-payments", "replaced-by": "database/creds/readwrite-short"},
			},
			{
				Path:           "payments/production/signing-cert",
				Versions:       []map[string]any{{"certificate_chain": "FAKE-CHAIN", "private_key": fakePEM}},
				CustomMetadata: map[string]string{"owner": "team-payments", "environment": "production"},
				MaxVersions:    3,
			},
			{
				Path:           "platform/ci/github",
				Versions:       versions(map[string]any{"app_id": "000000"}, "token", "ghp_FAKE0001", "ghp_FAKE0002", "ghp_FAKE0003"),
				CustomMetadata: map[string]string{"owner": "team-platform", "ticket": "LAB-1042"},
			},
			{
				Path:     "platform/monitoring/grafana",
				Versions: []map[string]any{{"admin_user": "admin", "admin_password": "FAKE-grafana-password"}},
			},
			{
				Path:     "platform/dns/provider",
				Versions: versions(map[string]any{"zone": "lab.example.test"}, "api_token", "FAKE-dns-token-1", "FAKE-dns-token-2"),
				// The newest version is soft-deleted: the secret looks empty
				// to readers but its metadata and data still exist.
				Deleted: []int{2},
			},
			{
				Path:     "users/alice-anderson/notes",
				Versions: []map[string]any{{"note": "Personal scratch space, see policy kv-self-service."}},
			},
			{
				Path:     "users/bob-brown/vpn",
				Versions: []map[string]any{{"profile": "lab-vpn", "shared_secret": "FAKE-vpn-secret"}},
			},
			{
				Path:           "teams/payments/on call/pager duty",
				Versions:       []map[string]any{{"integration_key": "FAKE-pagerduty-key", "comment": "The path contains spaces on purpose."}},
				CustomMetadata: map[string]string{"owner": "team-payments"},
			},
			{
				Path:     "teams/platform/internationalisation",
				Versions: []map[string]any{{"greeting": "Grüße aus dem Labor", "currency": "€", "note": "Non-ASCII values on purpose."}},
			},
			{
				Path:           "archive/2019/decommissioned/a/b/c/d/deeply-nested",
				Versions:       []map[string]any{{"value": "FAKE-leftover", "comment": "Deep nesting on purpose."}},
				CustomMetadata: map[string]string{"status": "decommissioned"},
			},
			{
				Path:               "temporary/migration-token",
				Versions:           []map[string]any{{"token": "FAKE-temporary-token"}},
				DeleteVersionAfter: "8760h",
				CustomMetadata:     map[string]string{"expires": "automatically, one year after each write"},
			},
			{
				Path:     "k8s/default/app-config",
				Versions: []map[string]any{{"LOG_LEVEL": "info", "FEATURE_FLAGS": "a,b,c"}},
			},
		},
	},
	{
		Mount: mountSpec{
			Path: "apps", Type: "kv", Options: map[string]string{"version": "2"},
			Description: "Lab: application configuration with check-and-set required",
			Config:      map[string]any{"default_lease_ttl": "1h", "max_lease_ttl": "24h"},
		},
		MaxVersions:        5,
		CASRequired:        true,
		DeleteVersionAfter: "2160h",
		Secrets: []kvSecret{
			{
				Path:           "billing/prod/database",
				Versions:       versions(map[string]any{"dsn": "postgresql://billing@pg.lab.example.test/billing"}, "password", "FAKE-billing-1", "FAKE-billing-2", "FAKE-billing-3", "FAKE-billing-4", "FAKE-billing-5", "FAKE-billing-6", "FAKE-billing-7"),
				CustomMetadata: map[string]string{"owner": "team-billing", "environment": "prod"},
			},
			{
				Path:     "billing/staging/database",
				Versions: versions(map[string]any{"dsn": "postgresql://billing@pg-staging.lab.example.test/billing"}, "password", "FAKE-billing-staging"),
			},
			{
				Path:           "reporting/warehouse",
				Versions:       versions(map[string]any{"account": "fake-warehouse"}, "key", "FAKE-warehouse-key-1", "FAKE-warehouse-key-2"),
				CustomMetadata: map[string]string{"owner": "team-data"},
				CASRequired:    true,
			},
			{
				Path:      "reporting/smtp",
				Versions:  versions(map[string]any{"host": "smtp.lab.example.test", "username": "reports"}, "password", "FAKE-smtp-1", "FAKE-smtp-2", "FAKE-smtp-3"),
				Destroyed: []int{1, 2},
			},
			{
				Path:     "frontend/prod/session",
				Versions: versions(map[string]any{"cookie_name": "lab_session"}, "signing_secret", "FAKE-session-secret"),
			},
		},
	},
	{
		Mount: mountSpec{
			Path: "cicd", Type: "kv", Options: map[string]string{"version": "2"},
			Description: "Lab: CI/CD deployment secrets (seal-wrapped, short lease TTLs)",
			Config:      map[string]any{"default_lease_ttl": "30m", "max_lease_ttl": "4h"},
			SealWrap:    true,
		},
		MaxVersions: 3,
		Secrets: []kvSecret{
			{Path: "payments-api/production/deploy", Versions: versions(map[string]any{"registry": "registry.lab.example.test"}, "deploy_key", "FAKE-deploy-1", "FAKE-deploy-2")},
			{Path: "payments-api/staging/deploy", Versions: versions(map[string]any{"registry": "registry.lab.example.test"}, "deploy_key", "FAKE-deploy-staging")},
			{Path: "billing-worker/production/deploy", Versions: versions(map[string]any{"registry": "registry.lab.example.test"}, "deploy_key", "FAKE-deploy-billing")},
			{Path: "shared/artifact-store", Versions: versions(map[string]any{"bucket": "lab-artifacts"}, "access_key", "FAKE-AKIA0000", "FAKE-AKIA0001", "FAKE-AKIA0002", "FAKE-AKIA0003", "FAKE-AKIA0004")},
			{Path: "shared/sonar", Versions: versions(map[string]any{"url": "https://sonar.lab.example.test"}, "token", "FAKE-sonar-token")},
		},
	},
	{
		Mount: mountSpec{
			Path: "infra-local", Type: "kv", Options: map[string]string{"version": "2"},
			Description: "Lab: node-local infrastructure secrets (mounted with local=true)",
			Local:       true,
		},
		Secrets: []kvSecret{
			{Path: "backup/encryption", Versions: versions(map[string]any{"algorithm": "age"}, "passphrase", "FAKE-backup-passphrase")},
			{Path: "monitoring/agent", Versions: versions(map[string]any{"endpoint": "https://metrics.lab.example.test"}, "api_key", "FAKE-agent-key-1", "FAKE-agent-key-2")},
		},
	},
}

// kvV1Mount and kvV1Secrets are the content of the single KV version 1
// mount. Version 1 has no versioning and no metadata; it is still common in
// clusters that started many years ago.
var kvV1Mount = mountSpec{
	Path: "kv-legacy", Type: "kv", Options: map[string]string{"version": "1"},
	Description: "Lab: legacy unversioned secrets (KV version 1)",
	Config:      map[string]any{"default_lease_ttl": "768h"},
}

var kvV1Secrets = map[string]map[string]any{
	"mainframe/ftp":               {"username": "batch01", "password": "FAKE-ftp-password"},
	"mainframe/jobs/nightly":      {"schedule": "0 2 * * *", "token": "FAKE-job-token"},
	"erp/service-account":         {"username": "svc_erp", "password": "FAKE-erp-password", "ttl": "30d"},
	"erp/integration/edi":         {"partner_id": "FAKE-000123", "shared_key": "FAKE-edi-key"},
	"printers/floor-3":            {"snmp_community": "FAKE-community"},
	"old-apps/intranet/db":        {"connection": "Server=sql.lab.example.test;User Id=intranet;Password=FAKE-intranet;"},
	"old-apps/timesheet/api-keys": {"primary": "FAKE-timesheet-1", "secondary": "FAKE-timesheet-2"},
}

// seedKV creates the KV mounts and secrets of the root namespace.
func (s *Seeder) seedKV() {
	for _, mount := range rootKVMounts {
		s.seedKVv2Mount(s.root, mount)
	}
	s.seedKVv1Mount(s.root, kvV1Mount, kvV1Secrets)
}

// seedKVv2Mount creates one KV version 2 mount with its configuration and
// secrets in the namespace addressed by c.
func (s *Seeder) seedKVv2Mount(c *Client, m kvMount) {
	if !s.ensureSecretsMount(c, m.Mount) {
		return
	}
	mount := m.Mount.Path

	config := map[string]any{"max_versions": m.MaxVersions, "cas_required": m.CASRequired}
	if m.DeleteVersionAfter != "" {
		config["delete_version_after"] = m.DeleteVersionAfter
	}
	// A freshly created KV version 2 mount needs a moment to finish its
	// internal upgrade; until then it answers with an error. Retry briefly.
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		if _, err = c.Write(mount+"/config", config); err == nil || !errorContains(err, "upgrading") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		s.failf("KV v2 mount configuration: %v", err)
		return
	}

	for _, secret := range m.Secrets {
		s.seedKVv2Secret(c, mount, secret)
	}
}

// seedKVv2Secret writes one secret with its whole version history. A secret
// whose metadata already exists is left untouched: writing again would add
// versions on every run.
func (s *Seeder) seedKVv2Secret(c *Client, mount string, secret kvSecret) {
	const category = "KV v2 secrets"
	metadataPath := mount + "/metadata/" + secret.Path
	exists, err := c.Exists(metadataPath)
	if err != nil {
		s.failf("%s: cannot check %s: %v", category, c.describe(metadataPath), err)
		return
	}
	if exists {
		s.sum.Add(category, false)
		s.sum.addVersions(0, len(secret.Versions))
		return
	}

	fail := func(err error) { s.failf("%s: %v", category, err) }

	// Per-secret settings must be in place before the first version is
	// written so that max_versions applies from the start.
	metadata := map[string]any{}
	if len(secret.CustomMetadata) > 0 {
		metadata["custom_metadata"] = secret.CustomMetadata
	}
	if secret.MaxVersions > 0 {
		metadata["max_versions"] = secret.MaxVersions
	}
	if secret.CASRequired {
		metadata["cas_required"] = true
	}
	if secret.DeleteVersionAfter != "" {
		metadata["delete_version_after"] = secret.DeleteVersionAfter
	}
	if len(metadata) > 0 {
		if _, err := c.Write(metadataPath, metadata); err != nil {
			fail(err)
			return
		}
	}

	for i, data := range secret.Versions {
		// The check-and-set value is the version being replaced (0 for a
		// new secret). Sending it always satisfies mounts and secrets that
		// require check-and-set and is harmless elsewhere.
		body := map[string]any{"data": data, "options": map[string]any{"cas": i}}
		if _, err := c.Write(mount+"/data/"+secret.Path, body); err != nil {
			fail(err)
			return
		}
	}
	if len(secret.Deleted) > 0 {
		if _, err := c.Write(mount+"/delete/"+secret.Path, map[string]any{"versions": secret.Deleted}); err != nil {
			fail(err)
			return
		}
	}
	if len(secret.Destroyed) > 0 {
		if _, err := c.Write(mount+"/destroy/"+secret.Path, map[string]any{"versions": secret.Destroyed}); err != nil {
			fail(err)
			return
		}
	}
	s.sum.Add(category, true)
	s.sum.addVersions(len(secret.Versions), len(secret.Versions))
}

// seedKVv1Mount creates one KV version 1 mount and writes its secrets.
// Version 1 writes simply replace the value, so they are safe to repeat.
func (s *Seeder) seedKVv1Mount(c *Client, mount mountSpec, secrets map[string]map[string]any) {
	if !s.ensureSecretsMount(c, mount) {
		return
	}
	for path, data := range secrets {
		s.put(c, "KV v1 secrets", mount.Path+"/"+path, data)
	}
}

// addVersions records KV version 2 secret versions in the summary without
// going through Add once per version.
func (s *Summary) addVersions(created, present int) {
	const category = "KV v2 secret versions written"
	row, ok := s.rows[category]
	if !ok {
		row = &summaryRow{}
		s.rows[category] = row
		s.order = append(s.order, category)
	}
	row.present += present
	row.created += created
}
