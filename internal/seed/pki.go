package seed

import "strings"

// PKI layout of the lab:
//
//	pki-root/   offline-style root CA; two root issuers (a current one and a
//	            newer generation), no roles, long CRL lifetime
//	pki-int/    issuing CA signed by the root; roles, issued certificates,
//	            one revoked certificate, ACME enabled, automatic tidy
//
// Key material is generated inside OpenBao ("internal"), so it cannot be
// exported. That is the normal case and the one a migration has to plan for.

const (
	pkiRootMount = "pki-root"
	pkiIntMount  = "pki-int"
	// pkiDomain is the fake DNS domain used in certificate names.
	pkiDomain = "lab.example.test"
)

// pkiRoles are the roles on the intermediate CA.
var pkiRoles = map[string]map[string]any{
	"web-server": {
		"allowed_domains":    []string{pkiDomain, "internal." + pkiDomain},
		"allow_subdomains":   true,
		"allow_bare_domains": false,
		"key_type":           "ec",
		"key_bits":           256,
		"max_ttl":            "720h",
		"ttl":                "168h",
		"server_flag":        true,
		"client_flag":        false,
		"organization":       []string{"Lab Fake Corp"},
	},
	"client-auth": {
		"allowed_domains":   []string{"clients." + pkiDomain},
		"allow_subdomains":  true,
		"server_flag":       false,
		"client_flag":       true,
		"key_type":          "rsa",
		"key_bits":          2048,
		"max_ttl":           "2160h",
		"enforce_hostnames": false,
		"allowed_uri_sans":  []string{"spiffe://" + pkiDomain + "/*"},
	},
	"short-lived": {
		"allowed_domains":  []string{"ci." + pkiDomain},
		"allow_subdomains": true,
		"key_type":         "ed25519",
		"ttl":              "1h",
		"max_ttl":          "4h",
		// Certificates of this role are not stored, so they never show up
		// in the certificate list. Discovery can only see the role.
		"no_store": true,
	},
	"legacy-any-name": {
		// A role that allows any name is a finding in most reviews.
		"allow_any_name":    true,
		"enforce_hostnames": false,
		"key_type":          "any",
		"max_ttl":           "8760h",
	},
}

// pkiCertificates are issued from the intermediate CA on the first run.
var pkiCertificates = []struct {
	Role   string
	Body   map[string]any
	Revoke bool
}{
	{Role: "web-server", Body: map[string]any{"common_name": "www." + pkiDomain, "alt_names": "shop." + pkiDomain, "ttl": "720h"}},
	{Role: "web-server", Body: map[string]any{"common_name": "api.internal." + pkiDomain, "ip_sans": "10.20.30.40", "ttl": "168h"}},
	{Role: "web-server", Body: map[string]any{"common_name": "retired." + pkiDomain, "ttl": "168h"}, Revoke: true},
	{Role: "client-auth", Body: map[string]any{"common_name": "billing-worker.clients." + pkiDomain, "ttl": "2160h"}},
	{Role: "legacy-any-name", Body: map[string]any{"common_name": "Some Device 0042", "ttl": "8760h", "key_type": "rsa", "key_bits": 2048}},
}

// seedPKI creates both certificate authorities.
func (s *Seeder) seedPKI() {
	base := strings.TrimRight(s.cfg.Addr, "/") + "/v1/"

	// --- Root CA ----------------------------------------------------------
	if !s.ensureSecretsMount(s.root, mountSpec{
		Path: pkiRootMount, Type: "pki",
		Description: "Lab: root certificate authority",
		Config:      map[string]any{"max_lease_ttl": "87600h", "default_lease_ttl": "8760h"},
	}) {
		return
	}
	rootIssuers, err := s.root.List(pkiRootMount + "/issuers")
	if err != nil {
		s.failf("PKI issuers: %v", err)
		return
	}
	if len(rootIssuers) > 0 {
		for range rootIssuers {
			s.sum.Add("PKI issuers", false)
		}
	} else {
		for _, issuer := range []map[string]any{
			{"issuer_name": "lab-root-g1", "key_name": "lab-root-g1-key", "common_name": "Lab Fake Root CA G1", "organization": "Lab Fake Corp", "key_type": "ec", "key_bits": 384, "ttl": "87600h"},
			{"issuer_name": "lab-root-g2", "key_name": "lab-root-g2-key", "common_name": "Lab Fake Root CA G2", "organization": "Lab Fake Corp", "key_type": "rsa", "key_bits": 3072, "ttl": "87600h"},
		} {
			if _, err := s.root.Write(pkiRootMount+"/issuers/generate/root/internal", issuer); err != nil {
				s.failf("PKI issuers: %v", err)
				return
			}
			s.sum.Add("PKI issuers", true)
		}
	}
	s.configure(s.root, "PKI root default issuer", pkiRootMount+"/config/issuers", map[string]any{"default": "lab-root-g1"})
	s.configure(s.root, "PKI root URLs", pkiRootMount+"/config/urls", map[string]any{
		"issuing_certificates":    []string{base + pkiRootMount + "/ca"},
		"crl_distribution_points": []string{base + pkiRootMount + "/crl"},
	})
	s.configure(s.root, "PKI root CRL configuration", pkiRootMount+"/config/crl", map[string]any{"expiry": "8760h", "disable": false})

	// --- Intermediate CA --------------------------------------------------
	if !s.ensureSecretsMount(s.root, mountSpec{
		Path: pkiIntMount, Type: "pki",
		Description: "Lab: issuing certificate authority (intermediate), ACME enabled",
		Config: map[string]any{
			"max_lease_ttl": "43800h", "default_lease_ttl": "720h",
			// ACME clients need these headers to pass through the mount.
			"passthrough_request_headers": []string{"If-Modified-Since"},
			"allowed_response_headers":    []string{"Last-Modified", "Location", "Replay-Nonce", "Link"},
		},
	}) {
		return
	}
	intIssuers, err := s.root.List(pkiIntMount + "/issuers")
	if err != nil {
		s.failf("PKI issuers: %v", err)
		return
	}
	if len(intIssuers) > 0 {
		s.sum.Add("PKI issuers", false)
	} else if !s.createIntermediate() {
		return
	}

	s.configure(s.root, "PKI intermediate URLs", pkiIntMount+"/config/urls", map[string]any{
		"issuing_certificates":    []string{base + pkiIntMount + "/ca"},
		"crl_distribution_points": []string{base + pkiIntMount + "/crl"},
		"ocsp_servers":            []string{base + pkiIntMount + "/ocsp"},
	})
	s.configure(s.root, "PKI intermediate CRL configuration", pkiIntMount+"/config/crl", map[string]any{
		"expiry": "72h", "auto_rebuild": true, "auto_rebuild_grace_period": "12h", "enable_delta": true, "delta_rebuild_interval": "15m",
	})
	s.configure(s.root, "PKI intermediate automatic tidy", pkiIntMount+"/config/auto-tidy", map[string]any{
		"enabled": true, "interval_duration": "12h", "tidy_cert_store": true, "tidy_revoked_certs": true, "safety_buffer": "72h",
	})
	for name, role := range pkiRoles {
		s.put(s.root, "PKI roles", pkiIntMount+"/roles/"+name, role)
	}

	// ACME needs to know the externally visible address of the mount, and
	// the roles it refers to must already exist.
	if s.configure(s.root, "PKI intermediate cluster address", pkiIntMount+"/config/cluster", map[string]any{
		"path": base + pkiIntMount, "aia_path": base + pkiIntMount,
	}) {
		s.configure(s.root, "PKI intermediate ACME configuration", pkiIntMount+"/config/acme", map[string]any{
			"enabled": true, "allowed_roles": []string{"web-server"}, "allowed_issuers": []string{"*"},
			"default_directory_policy": "role:web-server", "eab_policy": "not-required",
		})
	}

	// A CEL role is an OpenBao-only way to define issuance rules as a
	// Common Expression Language program. Vault has no equivalent.
	celPath := pkiIntMount + "/cel/roles/lab-cel-internal-names"
	celExists, celErr := s.root.Exists(celPath)
	if celErr == nil || IsNotFound(celErr) {
		if _, err := s.root.Write(celPath, map[string]any{"cel_program": map[string]any{
			"variables": []map[string]any{
				{"name": "cn", "expression": "request.common_name"},
				{"name": "allowed", "expression": "cn.endsWith('.internal." + pkiDomain + "')"},
			},
			"expression": "allowed",
		}}); err != nil {
			if isUnsupported(err) || IsNotFound(err) {
				s.skipf("PKI CEL roles are not supported by this server.")
			} else {
				s.failf("PKI CEL roles: %v", err)
			}
		} else {
			s.sum.Add("PKI CEL roles (OpenBao-specific)", !celExists)
		}
	} else if isUnsupported(celErr) {
		s.skipf("PKI CEL roles are not supported by this server.")
	} else {
		s.failf("PKI CEL roles: %v", celErr)
	}

	s.issueCertificates()
}

// createIntermediate generates the intermediate key inside pki-int, has the
// root CA sign the certificate request and installs the signed certificate.
func (s *Seeder) createIntermediate() bool {
	const category = "PKI issuers"
	csr, err := s.root.Write(pkiIntMount+"/intermediate/generate/internal", map[string]any{
		"common_name": "Lab Fake Issuing CA 1", "organization": "Lab Fake Corp", "key_type": "ec", "key_bits": 256, "key_name": "lab-issuing-1-key",
	})
	if err != nil {
		s.failf("%s: %v", category, err)
		return false
	}
	signed, err := s.root.Write(pkiRootMount+"/issuer/lab-root-g1/sign-intermediate", map[string]any{
		"csr": str(csr.Data, "csr"), "format": "pem_bundle", "ttl": "43800h", "max_path_length": 0,
	})
	if err != nil {
		s.failf("%s: %v", category, err)
		return false
	}
	installed, err := s.root.Write(pkiIntMount+"/intermediate/set-signed", map[string]any{"certificate": str(signed.Data, "certificate")})
	if err != nil {
		s.failf("%s: %v", category, err)
		return false
	}
	// Give the imported issuer a readable name instead of only a UUID.
	if imported, _ := installed.Data["imported_issuers"].([]any); len(imported) > 0 {
		if id, _ := imported[0].(string); id != "" {
			s.configure(s.root, "PKI intermediate issuer name", pkiIntMount+"/issuer/"+id, map[string]any{"issuer_name": "lab-issuing-1"})
		}
	}
	s.sum.Add(category, true)
	return true
}

// issueCertificates issues the sample certificates once. The certificate
// list of the mount tells whether an earlier run already did so.
func (s *Seeder) issueCertificates() {
	const category = "PKI certificates issued"
	existing, err := s.root.List(pkiIntMount + "/certs")
	if err != nil {
		s.failf("%s: %v", category, err)
		return
	}
	if len(existing) >= len(pkiCertificates) {
		for range pkiCertificates {
			s.sum.Add(category, false)
		}
		for _, cert := range pkiCertificates {
			if cert.Revoke {
				s.sum.Add("PKI certificates revoked", false)
			}
		}
		return
	}
	for _, cert := range pkiCertificates {
		issued, err := s.root.Write(pkiIntMount+"/issue/"+cert.Role, cert.Body)
		if err != nil {
			s.failf("%s: %v", category, err)
			continue
		}
		s.sum.Add(category, true)
		if cert.Revoke {
			if _, err := s.root.Write(pkiIntMount+"/revoke", map[string]any{"serial_number": str(issued.Data, "serial_number")}); err != nil {
				s.failf("PKI certificates revoked: %v", err)
				continue
			}
			s.sum.Add("PKI certificates revoked", true)
		}
	}
}
