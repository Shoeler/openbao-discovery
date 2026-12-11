package seed

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// namespaceSpec describes one namespace and what the seeder puts inside it.
// Namespaces exist in OpenBao 2.3 and later; in HashiCorp Vault they are an
// Enterprise feature, which is why they matter for migration planning.
type namespaceSpec struct {
	// Path is the full path of the namespace, for example
	// "team-platform/sandbox".
	Path           string
	CustomMetadata map[string]string

	// OwnSeal creates the namespace with its own Shamir seal (2 of 3 key
	// shares). Such a namespace starts sealed and has to be unsealed
	// separately from the cluster. The key shares are saved in the state
	// directory.
	OwnSeal bool
	// APILock locks the namespace's API after its content is written. A
	// locked namespace rejects all requests until it is unlocked with the
	// unlock key, which is saved in the state directory.
	APILock bool

	KV        []kvMount
	KVv1      map[string]map[string]any
	Transit   []transitKey
	Policies  []aclPolicy
	Users     map[string]map[string]any
	AppRoles  []approleRole
	Entities  []entitySpec
	Groups    []groupSpec
	TokenRole string
	// QuotaRate, when set, creates a rate-limit quota (requests per second)
	// for the whole namespace, inherited by its child namespaces.
	QuotaRate float64
}

// labNamespaces is ordered so that parents come before their children.
var labNamespaces = []namespaceSpec{
	{
		Path:           "team-payments",
		CustomMetadata: map[string]string{"owner": "payments@lab.example.test", "cost-center": "FAKE-CC-100", "environment": "production"},
		KV: []kvMount{{
			Mount:       mountSpec{Path: "secret", Type: "kv", Options: map[string]string{"version": "2"}, Description: "Payments team secrets"},
			MaxVersions: 5,
			Secrets: []kvSecret{
				{Path: "gateway/acquirer", Versions: versions(map[string]any{"merchant_id": "FAKE-MERCHANT-01"}, "api_key", "FAKE-acq-1", "FAKE-acq-2", "FAKE-acq-3"), CustomMetadata: map[string]string{"pci-scope": "yes"}},
				{Path: "gateway/3ds", Versions: versions(map[string]any{"directory": "https://3ds.lab.example.test"}, "password", "FAKE-3ds")},
				{Path: "ledger/db", Versions: versions(map[string]any{"username": "ledger"}, "password", "FAKE-ledger-1", "FAKE-ledger-2"), Deleted: []int{1}},
			},
		}},
		Transit: []transitKey{
			{Name: "card-tokenization", Create: map[string]any{"type": "aes256-gcm96", "derived": true}, Versions: 3, Config: map[string]any{"min_decryption_version": 2}},
			{Name: "settlement-signing", Create: map[string]any{"type": "ecdsa-p256"}},
		},
		Policies: []aclPolicy{
			{Name: "payments-admin", Rules: `
path "secret/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "transit/*" {
  capabilities = ["create", "read", "update", "list"]
}
path "sys/mounts/*" {
  capabilities = ["create", "read", "update", "delete", "sudo"]
}
`},
			{Name: "gateway-read", Rules: `
path "secret/data/gateway/*" {
  capabilities = ["read"]
}
path "transit/encrypt/card-tokenization" {
  capabilities = ["update"]
}
`},
			{Name: "ledger-rotate", Rules: `
path "secret/data/ledger/*" {
  capabilities = ["create", "update"]
}
path "secret/metadata/ledger/*" {
  capabilities = ["read", "list"]
}
`},
		},
		Users: map[string]map[string]any{
			"pat":  {"password": "FAKE-password-pat", "token_policies": []string{"payments-admin"}},
			"quin": {"password": "FAKE-password-quin", "token_policies": []string{"gateway-read"}},
		},
		AppRoles: []approleRole{
			{Name: "gateway", Body: map[string]any{"token_policies": []string{"gateway-read"}, "token_ttl": "30m"}, SecretIDs: 1},
		},
		Entities: []entitySpec{
			{Name: "pat-payments-lead", Metadata: map[string]string{"team": "payments"}, Aliases: []aliasSpec{{Mount: "userpass", Name: "pat"}}},
			{Name: "svc-gateway", Metadata: map[string]string{"kind": "service"}, Aliases: []aliasSpec{{Mount: "approle", AppRoleRole: "gateway"}}},
		},
		Groups:    []groupSpec{{Name: "payments-leads", Policies: []string{"payments-admin"}, Members: []string{"pat-payments-lead"}}},
		TokenRole: "payments-automation",
		QuotaRate: 1000,
	},
	{
		Path:           "team-platform",
		CustomMetadata: map[string]string{"owner": "platform@lab.example.test", "cost-center": "FAKE-CC-200"},
		KV: []kvMount{{
			Mount:       mountSpec{Path: "kv", Type: "kv", Options: map[string]string{"version": "2"}, Description: "Platform team secrets"},
			CASRequired: true,
			Secrets: []kvSecret{
				{Path: "clusters/prod-eu/kubeconfig", Versions: versions(map[string]any{"server": "https://k8s-eu.lab.example.test"}, "token", "FAKE-kube-1", "FAKE-kube-2")},
				{Path: "clusters/prod-us/kubeconfig", Versions: versions(map[string]any{"server": "https://k8s-us.lab.example.test"}, "token", "FAKE-kube-us")},
				{Path: "registry/pull-secret", Versions: versions(map[string]any{"registry": "registry.lab.example.test"}, "auth", "FAKE-pull-secret")},
			},
		}},
		Policies: []aclPolicy{
			{Name: "platform-operators", Rules: `
path "kv/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
# Operators may also manage the sandbox child namespace.
path "sandbox/*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
`},
			{Name: "cluster-credentials-read", Rules: `
path "kv/data/clusters/+/kubeconfig" {
  capabilities = ["read"]
}
`},
		},
		Users: map[string]map[string]any{
			"rita": {"password": "FAKE-password-rita", "token_policies": []string{"platform-operators"}},
		},
		Entities: []entitySpec{
			{Name: "rita-platform", Metadata: map[string]string{"team": "platform"}, Aliases: []aliasSpec{{Mount: "userpass", Name: "rita"}}},
		},
		Groups:    []groupSpec{{Name: "platform-operators", Policies: []string{"platform-operators"}, Members: []string{"rita-platform"}}},
		QuotaRate: 500,
	},
	{
		// A nested namespace: a child of team-platform.
		Path:           "team-platform/sandbox",
		CustomMetadata: map[string]string{"owner": "platform@lab.example.test", "environment": "sandbox", "expires": "never cleaned up"},
		KV: []kvMount{{
			Mount: mountSpec{Path: "scratch", Type: "kv", Options: map[string]string{"version": "2"}, Description: "Sandbox scratch space"},
			Secrets: []kvSecret{
				{Path: "experiments/feature-x", Versions: versions(map[string]any{"enabled": "true"}, "token", "FAKE-exp-1", "FAKE-exp-2", "FAKE-exp-3", "FAKE-exp-4")},
				{Path: "experiments/abandoned", Versions: versions(map[string]any{}, "value", "FAKE-abandoned"), Deleted: []int{1}},
			},
		}},
		Policies: []aclPolicy{{Name: "sandbox-anything", Rules: `
path "*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
`}},
		Users: map[string]map[string]any{
			"sam": {"password": "FAKE-password-sam", "token_policies": []string{"sandbox-anything"}},
		},
	},
	{
		Path:           "tenant-acme",
		CustomMetadata: map[string]string{"customer": "ACME Fictional Corp", "contract": "FAKE-CONTRACT-7781", "tier": "gold"},
		KV: []kvMount{{
			Mount:              mountSpec{Path: "secret", Type: "kv", Options: map[string]string{"version": "2"}, Description: "Tenant secrets (KV version 2)"},
			MaxVersions:        2,
			DeleteVersionAfter: "4320h",
			Secrets: []kvSecret{
				{Path: "integrations/crm", Versions: versions(map[string]any{"url": "https://crm.acme.example.test"}, "api_key", "FAKE-crm-1", "FAKE-crm-2", "FAKE-crm-3")},
				{Path: "integrations/erp", Versions: versions(map[string]any{"url": "https://erp.acme.example.test"}, "api_key", "FAKE-erp-1")},
			},
		}},
		KVv1: map[string]map[string]any{
			"imported/from-old-system": {"value": "FAKE-imported", "imported_at": "2019-04-01"},
			"imported/batch-user":      {"username": "batch", "password": "FAKE-batch"},
		},
		Policies: []aclPolicy{
			{Name: "tenant-admin", Rules: `
path "secret/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "legacy/*" {
  capabilities = ["read", "list"]
}
`},
			{Name: "tenant-readonly", Rules: `
path "secret/data/*" {
  capabilities = ["read"]
}
path "secret/metadata/*" {
  capabilities = ["list"]
}
`},
		},
		Users: map[string]map[string]any{
			"acme-admin":  {"password": "FAKE-password-acme-admin", "token_policies": []string{"tenant-admin"}},
			"acme-viewer": {"password": "FAKE-password-acme-viewer", "token_policies": []string{"tenant-readonly"}},
		},
		AppRoles: []approleRole{
			{Name: "crm-sync", Body: map[string]any{"token_policies": []string{"tenant-readonly"}, "token_ttl": "10m", "secret_id_ttl": "2160h"}, SecretIDs: 2},
		},
		Entities: []entitySpec{
			{Name: "acme-admin", Metadata: map[string]string{"tenant": "acme"}, Aliases: []aliasSpec{{Mount: "userpass", Name: "acme-admin"}}},
		},
		Groups:    []groupSpec{{Name: "acme-administrators", Policies: []string{"tenant-admin"}, Members: []string{"acme-admin"}}},
		QuotaRate: 250,
	},
	{
		// A namespace with its own seal: OpenBao encrypts its data with a
		// separate key that is split into its own unseal key shares.
		Path:           "tenant-sealed",
		CustomMetadata: nil,
		OwnSeal:        true,
		KV: []kvMount{{
			Mount: mountSpec{Path: "secret", Type: "kv", Options: map[string]string{"version": "2"}, Description: "Secrets of a tenant with a dedicated seal"},
			Secrets: []kvSecret{
				{Path: "vault/master-record", Versions: versions(map[string]any{"classification": "restricted"}, "value", "FAKE-restricted-1", "FAKE-restricted-2")},
			},
		}},
		Policies: []aclPolicy{{Name: "sealed-tenant-read", Rules: `
path "secret/data/*" {
  capabilities = ["read"]
}
`}},
	},
	{
		// A namespace whose API is locked after seeding. Discovery cannot
		// look inside and has to report exactly that.
		Path:           "tenant-frozen",
		CustomMetadata: map[string]string{"status": "API locked during a fictional legal hold", "locked-by": "bao-seed"},
		APILock:        true,
		KV: []kvMount{{
			Mount: mountSpec{Path: "secret", Type: "kv", Options: map[string]string{"version": "2"}, Description: "Secrets frozen behind an API lock"},
			Secrets: []kvSecret{
				{Path: "frozen/record", Versions: versions(map[string]any{}, "value", "FAKE-frozen")},
			},
		}},
	},
}

// seedNamespaces creates the namespaces and their content.
func (s *Seeder) seedNamespaces() {
	if _, err := s.root.List("sys/namespaces"); err != nil {
		if isUnsupported(err) {
			s.skipf("Namespaces are not supported by this server (they need OpenBao 2.3 or later).")
			return
		}
		s.failf("Namespaces: %v", err)
		return
	}
	for _, ns := range labNamespaces {
		s.seedNamespace(ns)
	}
}

func (s *Seeder) seedNamespace(ns namespaceSpec) {
	const category = "Namespaces"
	// A namespace is created through its parent: "sandbox" inside
	// "team-platform" is a write to sys/namespaces/sandbox in team-platform.
	parent, name := "", ns.Path
	if i := strings.LastIndex(ns.Path, "/"); i >= 0 {
		parent, name = ns.Path[:i], ns.Path[i+1:]
	}
	parentClient := s.root.WithNamespace(parent)
	path := "sys/namespaces/" + name

	createdNow := false
	existing, err := parentClient.Read(path)
	switch {
	case err == nil:
		s.sum.Add(category, false)
		s.namespaces = append(s.namespaces, ns.Path)
		if locked, _ := existing.Data["locked"].(bool); locked {
			// Content was written before the lock was applied in an
			// earlier run; nothing can or needs to be done now.
			s.sum.Add("Namespaces with a locked API (OpenBao-specific)", false)
			return
		}
	case IsNotFound(err):
		body := map[string]any{}
		if len(ns.CustomMetadata) > 0 {
			body["custom_metadata"] = ns.CustomMetadata
		}
		if ns.OwnSeal {
			body["seal"] = `seal "shamir" {
  shares    = 3
  threshold = 2
}`
		}
		created, err := parentClient.Write(path, body)
		if err != nil {
			s.failf("%s: %v", category, err)
			return
		}
		s.sum.Add(category, true)
		createdNow = true
		s.namespaces = append(s.namespaces, ns.Path)
		if ns.OwnSeal {
			// The key shares are returned exactly once, at creation.
			if err := s.saveState(stateFileName("namespace", ns.Path, "seal-keys.json"), created.Data); err != nil {
				s.failf("%s: cannot save the seal keys of %s: %v", category, ns.Path, err)
				return
			}
		}
	default:
		s.failf("%s: %v", category, err)
		return
	}

	if ns.OwnSeal && !s.unsealNamespace(parentClient, name, ns.Path, createdNow) {
		return
	}

	c := s.root.WithNamespace(ns.Path)
	for _, mount := range ns.KV {
		s.seedKVv2Mount(c, mount)
	}
	if len(ns.KVv1) > 0 {
		s.seedKVv1Mount(c, mountSpec{Path: "legacy", Type: "kv", Options: map[string]string{"version": "1"}, Description: "Unversioned secrets imported from an older system"}, ns.KVv1)
	}
	if len(ns.Transit) > 0 {
		s.seedTransitMount(c, mountSpec{Path: "transit", Type: "transit", Description: "Namespace-local encryption keys"}, ns.Transit)
	}
	for _, policy := range ns.Policies {
		s.writePolicy(c, policy, "")
	}
	if len(ns.Users) > 0 && s.ensureAuthMount(c, mountSpec{Path: "userpass", Type: "userpass", Description: "Namespace users"}) {
		for user, body := range ns.Users {
			s.put(c, "Userpass users", "auth/userpass/users/"+user, body)
		}
	}
	if len(ns.AppRoles) > 0 && s.ensureAuthMount(c, mountSpec{Path: "approle", Type: "approle", Description: "Namespace services"}) {
		for _, role := range ns.AppRoles {
			s.seedAppRoleRole(c, "approle", role)
		}
	}
	entityIDs := s.seedEntities(c, ns.Entities)
	s.seedGroups(c, ns.Groups, entityIDs)
	if ns.TokenRole != "" {
		s.put(c, "Token roles", "auth/token/roles/"+ns.TokenRole, map[string]any{
			"allowed_policies": policyNames(ns.Policies), "orphan": true, "token_period": "24h",
		})
	}
	// Quotas are managed in the root namespace only; a quota for a whole
	// namespace names the namespace in its path.
	if ns.QuotaRate > 0 {
		s.put(s.root, "Rate-limit quotas", "sys/quotas/rate-limit/namespace-"+strings.ReplaceAll(ns.Path, "/", "-"), map[string]any{
			"path": ns.Path + "/", "rate": ns.QuotaRate, "interval": "1s", "inheritable": true,
		})
	}

	if ns.APILock {
		s.lockNamespace(ns.Path)
	}
}

func policyNames(policies []aclPolicy) []string {
	names := make([]string, 0, len(policies))
	for _, p := range policies {
		names = append(names, p.Name)
	}
	return names
}

// unsealNamespace unseals a namespace that has its own seal, using the key
// shares saved when the namespace was created. Such a namespace is sealed
// again whenever the OpenBao pods restart; running the seeder again unseals
// it.
func (s *Seeder) unsealNamespace(parent *Client, name, fullPath string, createdNow bool) bool {
	const category = "Namespaces with their own seal (OpenBao-specific)"
	status, err := parent.Read("sys/namespaces/" + name + "/seal-status")
	if err != nil {
		s.failf("%s: %v", category, err)
		return false
	}
	sealed, _ := status.Data["sealed"].(bool)
	if !sealed {
		s.sum.Add(category, false)
		return true
	}
	file := filepath.Join(s.cfg.StateDir, stateFileName("namespace", fullPath, "seal-keys.json"))
	raw, err := os.ReadFile(file)
	if err != nil {
		s.failf("%s: namespace %s is sealed and its key shares cannot be read from %s: %v", category, fullPath, file, err)
		return false
	}
	var saved struct {
		KeyShares    []string `json:"key_shares"`
		KeyThreshold int      `json:"key_threshold"`
	}
	if err := json.Unmarshal(raw, &saved); err != nil || len(saved.KeyShares) < saved.KeyThreshold || saved.KeyThreshold == 0 {
		s.failf("%s: %s does not contain usable key shares", category, file)
		return false
	}
	for _, share := range saved.KeyShares[:saved.KeyThreshold] {
		if _, err := parent.Write("sys/namespaces/"+name+"/unseal", map[string]any{"key": share}); err != nil {
			s.failf("%s: %v", category, err)
			return false
		}
	}
	s.sum.Add(category, createdNow)
	if !createdNow {
		s.okf("Namespace %s was sealed (the OpenBao pods restarted) and has been unsealed with its saved key shares.", fullPath)
	}
	return true
}

// lockNamespace locks the API of a namespace and saves the unlock key.
func (s *Seeder) lockNamespace(path string) {
	const category = "Namespaces with a locked API (OpenBao-specific)"
	locked, err := s.root.Write("sys/namespaces/api-lock/lock/"+path, nil)
	if err != nil {
		if isUnsupported(err) || IsNotFound(err) {
			s.skipf("Namespace API locks are not supported by this server.")
			return
		}
		s.failf("%s: %v", category, err)
		return
	}
	if err := s.saveState(stateFileName("namespace", path, "unlock-key.json"), locked.Data); err != nil {
		s.failf("%s: cannot save the unlock key of %s: %v", category, path, err)
		return
	}
	s.sum.Add(category, true)
}

// stateFileName builds a file name such as
// "namespace-team-platform-sandbox-seal-keys.json".
func stateFileName(prefix, namespacePath, suffix string) string {
	return fmt.Sprintf("%s-%s-%s", prefix, strings.ReplaceAll(strings.Trim(namespacePath, "/"), "/", "-"), suffix)
}

// saveState writes value as JSON to a file in the state directory, readable
// by the current user only.
func (s *Seeder) saveState(name string, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return s.writeStateFile(name, append(encoded, '\n'))
}

// writeStateFile writes raw content to a file in the state directory with
// mode 0600, creating the directory (mode 0700) when needed.
func (s *Seeder) writeStateFile(name string, content []byte) error {
	if err := os.MkdirAll(s.cfg.StateDir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(s.cfg.StateDir, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return err
	}
	// WriteFile keeps the mode of an existing file, so set it explicitly.
	return os.Chmod(path, 0o600)
}
