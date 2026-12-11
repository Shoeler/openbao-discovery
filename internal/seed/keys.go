package seed

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"
)

// The lab needs a few key pairs of its own: a public key that the JWT auth
// method trusts (and the matching private key to sign a login token with),
// and CA certificates for the TLS certificate auth method.
//
// These keys are derived from a constant published in this source file. They
// are therefore reproducible, which keeps the seeder idempotent, and they are
// worthless as secrets, which is the point: nothing in the lab is protected
// by them.

// labKeySeedPrefix is the public constant all lab keys are derived from.
const labKeySeedPrefix = "bao-discovery test lab, publicly known fake key: "

// labKey returns the Ed25519 private key for the given label. The same label
// always produces the same key.
func labKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(labKeySeedPrefix + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// publicKeyPEM encodes the public half of key in PEM ("PUBLIC KEY") form.
func publicKeyPEM(key ed25519.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return "", fmt.Errorf("encode public key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// labCACertificatePEM returns a self-signed CA certificate for the lab key
// with the given label. Serial number and validity are fixed, and Ed25519
// signatures are deterministic, so the certificate is byte-for-byte the same
// on every run.
func labCACertificatePEM(label, commonName string) (string, error) {
	key := labKey(label)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(20250101),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Lab Fake Corp"}},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return "", fmt.Errorf("create lab CA certificate %q: %w", commonName, err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// signJWT returns a compact JSON Web Token with the given claims, signed
// with the EdDSA algorithm (RFC 8037).
func signJWT(key ed25519.PrivateKey, claims map[string]any) (string, error) {
	encode := func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(raw), nil
	}
	header, err := encode(map[string]string{"alg": "EdDSA", "typ": "JWT"})
	if err != nil {
		return "", fmt.Errorf("encode JWT header: %w", err)
	}
	payload, err := encode(claims)
	if err != nil {
		return "", fmt.Errorf("encode JWT claims: %w", err)
	}
	signingInput := header + "." + payload
	signature := ed25519.Sign(key, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
