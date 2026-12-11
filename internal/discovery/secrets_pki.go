package discovery

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"time"
)

// pkiConfigSections are the read-only configuration endpoints of a PKI
// mount, read as {mount}/config/<section>.
var pkiConfigSections = []string{"urls", "crl", "acme", "cluster", "issuers", "keys", "auto-tidy"}

// collectPKI inventories a PKI mount: issuers, keys (type only), roles and
// configuration. Private keys cannot be read through any of these paths.
// Issuer certificates are public; they are parsed for subject, validity and
// key algorithm and then dropped from the report.
func (r *run) collectPKI(ctx context.Context, ns *Namespace, m *Mount) {
	s := r.scope("secrets.pki", ns.Path, m.Path)
	d := &Detail{Collector: "pki", Config: map[string]any{}, Collections: map[string]*Collection{}}
	m.Detail = d
	put := func(name string, c *Collection) {
		if c != nil {
			d.Collections[name] = c
		}
	}

	put("issuers", s.collection(ctx, epPKIIssuers, epPKIIssuerRead, itemSpec{
		keep: []string{
			"key_id", "has_key_in_mount", "usage", "revoked", "is_root", "is_ca", "not_before", "not_after",
			"public_key_algorithm", "signature_algorithm", "leaf_not_after_behavior",
		},
		drop: []string{"certificate", "ca_chain"},
		derive: func(raw, attrs map[string]any) {
			// An issuer without a key ID is a certificate that was imported
			// without its private key (for example an offline root).
			attrs["has_key_in_mount"] = str(raw, "key_id") != ""
			describeCertificate(str(raw, "certificate"), attrs)
		},
	}))
	put("keys", s.collection(ctx, epPKIKeys, epPKIKeyRead, itemSpec{
		keep: []string{"key_type", "key_bits", "managed_key_id", "managed_key_name"},
	}))
	put("roles", s.collection(ctx, epPKIRoles, epPKIRoleRead, itemSpec{
		keep: []string{"key_type", "key_bits", "ttl", "max_ttl", "no_store", "issuer_ref", "generate_lease"},
	}))
	// CEL roles exist only in OpenBao; older versions lack the path.
	if lr := s.optionalList(ctx, epPKICELRoles, m.Path); lr != nil {
		d.Collections["cel_roles"] = &Collection{Count: len(lr.Keys), Truncated: lr.Truncated}
	}
	for _, section := range pkiConfigSections {
		if c := s.get(ctx, epPKIConfig, m.Path, section); c != nil {
			cfg := r.config(c)
			if name, ok := cfg["default"].(string); ok && name != "" && (section == "issuers" || section == "keys") {
				// The default issuer or key is a reference to an item of
				// the mount, hashed like the item names with -redact-names.
				cfg["default"] = r.name(name)
			}
			d.Config[section] = cfg
		}
	}
	// Certificate serial numbers are only counted. The LIST is capped by
	// -max-list, so the count is a lower bound on very large mounts.
	put("stored_certificates", s.countOnly(ctx, epPKICerts))
	put("revoked_certificates", s.countOnly(ctx, epPKIRevoked))
	tidy(d)
}

// describeCertificate parses a PEM certificate and adds non-sensitive facts
// about it to attrs. Parse failures are ignored: the facts are a
// convenience, not something later steps depend on.
func describeCertificate(pemText string, attrs map[string]any) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	attrs["subject"] = cert.Subject.String()
	attrs["is_ca"] = cert.IsCA
	// A certificate whose issuer equals its subject is self-signed: a root.
	attrs["is_root"] = cert.Issuer.String() == cert.Subject.String()
	attrs["not_before"] = cert.NotBefore.UTC().Format(time.RFC3339)
	attrs["not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
	attrs["public_key_algorithm"] = cert.PublicKeyAlgorithm.String()
	attrs["signature_algorithm"] = cert.SignatureAlgorithm.String()
}
