// Package agetest makes signing files for tests, so no key is kept in the repo.
package agetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// SigningFiles writes a fresh P-256 key and a self-signed certificate for it.
func SigningFiles(t testing.TB) (keyPath, chainPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "go-passport-issuer-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	keyPath, chainPath = filepath.Join(dir, "signing.key"), filepath.Join(dir, "signing.pem")
	write(t, keyPath, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDer})
	write(t, chainPath, &pem.Block{Type: "CERTIFICATE", Bytes: cert})
	return keyPath, chainPath
}

func write(t testing.TB, path string, block *pem.Block) {
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}
