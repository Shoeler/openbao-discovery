package seed

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func TestLabKeyIsDeterministicPerLabel(t *testing.T) {
	if !labKey("a").Equal(labKey("a")) {
		t.Error("the same label produced different keys")
	}
	if labKey("a").Equal(labKey("b")) {
		t.Error("different labels produced the same key")
	}
}

func TestLabCACertificateIsStableAndValid(t *testing.T) {
	first, err := labCACertificatePEM("ca", "Lab Test CA")
	if err != nil {
		t.Fatal(err)
	}
	second, err := labCACertificatePEM("ca", "Lab Test CA")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Error("the CA certificate differs between calls; the seeder would not be idempotent")
	}
	block, _ := pem.Decode([]byte(first))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("not a PEM certificate: %q", first)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.IsCA || cert.Subject.CommonName != "Lab Test CA" {
		t.Errorf("unexpected certificate: IsCA=%v CN=%q", cert.IsCA, cert.Subject.CommonName)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Errorf("the certificate is not correctly self-signed: %v", err)
	}
}

func TestSignJWTProducesVerifiableToken(t *testing.T) {
	key := labKey("jwt")
	token, err := signJWT(key, map[string]any{"sub": "repo:lab/app", "aud": "openbao"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), signature) {
		t.Error("signature does not verify")
	}
	var header map[string]string
	raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if err := json.Unmarshal(raw, &header); err != nil || header["alg"] != "EdDSA" {
		t.Errorf("unexpected header %v (error %v)", header, err)
	}
	var claims map[string]any
	raw, _ = base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(raw, &claims); err != nil || claims["sub"] != "repo:lab/app" {
		t.Errorf("unexpected claims %v (error %v)", claims, err)
	}

	pemText, err := publicKeyPEM(key)
	if err != nil || !strings.Contains(pemText, "BEGIN PUBLIC KEY") {
		t.Errorf("publicKeyPEM = %q, %v", pemText, err)
	}
}
