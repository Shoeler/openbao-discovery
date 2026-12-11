package seed

import "fmt"

// transitKey describes one transit key.
type transitKey struct {
	Name string
	// Create is the body of the key creation request (type, exportable,
	// derived, and so on).
	Create map[string]any
	// Config is written to "keys/<name>/config" after creation (minimum
	// versions, deletion_allowed).
	Config map[string]any
	// Versions is the number of key versions the key should have. Values
	// above 1 cause rotations.
	Versions int
	// SoftDelete marks the key as soft-deleted after creation (an
	// OpenBao-only feature: the key is hidden but can be restored).
	SoftDelete bool
}

// rootTransitMount is the main transit mount.
var rootTransitMount = mountSpec{
	Path: "transit", Type: "transit",
	Description: "Lab: encryption as a service",
	Config:      map[string]any{"default_lease_ttl": "1h", "max_lease_ttl": "24h"},
}

// rootTransitKeys covers the properties that decide how a key can be moved
// to another system: its type, whether the key material can be exported or
// backed up, whether it is derived or convergent, and how many versions are
// still needed for decryption.
var rootTransitKeys = []transitKey{
	{
		Name:     "orders-aes256",
		Create:   map[string]any{"type": "aes256-gcm96"},
		Config:   map[string]any{"min_decryption_version": 2, "min_encryption_version": 3},
		Versions: 4,
	},
	{
		Name:   "customer-pii",
		Create: map[string]any{"type": "aes256-gcm96", "derived": true, "convergent_encryption": true},
	},
	{
		Name:     "session-chacha",
		Create:   map[string]any{"type": "chacha20-poly1305", "auto_rotate_period": "720h"},
		Versions: 2,
	},
	{
		// XChaCha20-Poly1305 is offered by OpenBao but not by Vault.
		Name:   "stream-xchacha",
		Create: map[string]any{"type": "xchacha20-poly1305"},
	},
	{
		Name:     "backup-exportable-aes128",
		Create:   map[string]any{"type": "aes128-gcm96", "exportable": true, "allow_plaintext_backup": true},
		Versions: 3,
	},
	{
		Name:     "jwt-signing-rsa2048",
		Create:   map[string]any{"type": "rsa-2048"},
		Versions: 2,
	},
	{
		Name:   "document-signing-rsa3072",
		Create: map[string]any{"type": "rsa-3072", "exportable": true},
	},
	{
		Name:     "release-signing-ed25519",
		Create:   map[string]any{"type": "ed25519", "exportable": true},
		Versions: 2,
	},
	{
		Name:   "tenant-derived-ed25519",
		Create: map[string]any{"type": "ed25519", "derived": true},
	},
	{
		Name:   "device-identity-p256",
		Create: map[string]any{"type": "ecdsa-p256"},
	},
	{
		Name:   "firmware-signing-p384",
		Create: map[string]any{"type": "ecdsa-p384", "auto_rotate_period": "2160h"},
	},
	{
		Name:     "webhook-hmac",
		Create:   map[string]any{"type": "hmac", "key_size": 32},
		Versions: 2,
	},
	{
		Name:   "decommissioned-app",
		Create: map[string]any{"type": "aes256-gcm96"},
		Config: map[string]any{"deletion_allowed": true},
	},
	{
		// Soft-deleted: still stored and listed, but unusable until restored.
		Name:       "soft-deleted-key",
		Create:     map[string]any{"type": "aes256-gcm96"},
		Config:     map[string]any{"deletion_allowed": true},
		SoftDelete: true,
	},
}

// seedTransit creates the transit mount and keys of the root namespace.
func (s *Seeder) seedTransit() {
	s.seedTransitMount(s.root, rootTransitMount, rootTransitKeys)
}

// seedTransitMount creates one transit mount and its keys in the namespace
// addressed by c.
func (s *Seeder) seedTransitMount(c *Client, mount mountSpec, keys []transitKey) {
	if !s.ensureSecretsMount(c, mount) {
		return
	}
	for _, key := range keys {
		s.seedTransitKey(c, mount.Path, key)
	}
}

func (s *Seeder) seedTransitKey(c *Client, mount string, key transitKey) {
	const category = "Transit keys"
	path := mount + "/keys/" + key.Name

	existing, err := c.Read(path)
	switch {
	case err == nil:
		s.sum.Add(category, false)
	case IsNotFound(err):
		if _, err := c.Write(path, key.Create); err != nil {
			s.failf("%s: %v", category, err)
			return
		}
		s.sum.Add(category, true)
		if existing, err = c.Read(path); err != nil {
			s.failf("%s: %v", category, err)
			return
		}
	default:
		s.failf("%s: cannot check %s: %v", category, c.describe(path), err)
		return
	}

	// A soft-deleted key cannot be changed any more; it is complete.
	if deleted, _ := existing.Data["soft_deleted"].(bool); deleted {
		return
	}

	// Rotate until the key has the wanted number of versions. On a second
	// run the key already has them and nothing happens.
	for version := num(existing.Data, "latest_version"); version < key.Versions; version++ {
		if _, err := c.Write(path+"/rotate", nil); err != nil {
			s.failf("%s: %v", category, err)
			return
		}
	}
	if len(key.Config) > 0 {
		s.configure(c, fmt.Sprintf("Transit key %s configuration", key.Name), path+"/config", key.Config)
	}
	if key.SoftDelete {
		// Soft deletion is a DELETE request on a dedicated sub-path.
		if err := c.Delete(path + "/soft-delete"); err != nil {
			if isUnsupported(err) || IsNotFound(err) {
				s.skipf("Transit key %s: this server does not support soft deletion of transit keys.", key.Name)
				return
			}
			s.failf("%s: %v", category, err)
		}
	}
}
