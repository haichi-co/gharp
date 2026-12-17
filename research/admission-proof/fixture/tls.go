package fixture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// CA is a synthetic private certificate authority for loopback tests.
type CA struct {
	Pool *x509.CertPool
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func NewCA(t testing.TB) CA {
	t.Helper()
	key, cert := certificate(t, &x509.Certificate{Subject: pkix.Name{CommonName: "synthetic-ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, nil)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return CA{pool, cert, key}
}

// Leaf issues a certificate for one DNS name, usable as client or server.
func (c CA) Leaf(t testing.TB, name string) tls.Certificate {
	t.Helper()
	key, cert := certificate(t, &x509.Certificate{DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}, c.cert, c.key)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
}

// ClientOnlyLeaf is a current leaf that may not serve TLS.
func (c CA) ClientOnlyLeaf(t testing.TB, name string) tls.Certificate {
	t.Helper()
	key, cert := certificate(t, &x509.Certificate{DNSNames: []string{name}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, c.cert, c.key)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
}

// ExpiredLeaf is a leaf whose validity has ended.
func (c CA) ExpiredLeaf(t testing.TB, name string) tls.Certificate {
	t.Helper()
	key, cert := certificate(t, &x509.Certificate{DNSNames: []string{name}, NotAfter: time.Now().Add(-time.Minute)}, c.cert, c.key)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
}

// Write stores a leaf, its key and the CA as PEM files in dir.
func (c CA) Write(t testing.TB, dir, prefix string, leaf tls.Certificate) (certPath, keyPath, caPath string) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, caPath = filepath.Join(dir, prefix+"-cert.pem"), filepath.Join(dir, prefix+"-key.pem"), filepath.Join(dir, prefix+"-ca.pem")
	for path, block := range map[string]*pem.Block{certPath: {Type: "CERTIFICATE", Bytes: leaf.Certificate[0]},
		keyPath: {Type: "PRIVATE KEY", Bytes: der}, caPath: {Type: "CERTIFICATE", Bytes: c.cert.Raw}} {
		if err = os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath, caPath
}

// certificate self-signs when parent is nil.
func certificate(t testing.TB, template, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = serial
	template.NotBefore = time.Now().Add(-time.Hour)
	if template.NotAfter.IsZero() {
		template.NotAfter = time.Now().Add(time.Hour)
	}
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}
