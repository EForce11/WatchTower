package fakecore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

// authority is the CA of one fake Core. It exists only in memory.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func template(name string) *x509.Certificate {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // crypto/rand does not fail
	}
	return &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
}

func newAuthority(t testing.TB) authority {
	t.Helper()
	key := newKey(t)
	tmpl := template("fake Core CA")
	tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
	tmpl.KeyUsage = x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return authority{cert: cert, key: key}
}

func (a authority) sign(tmpl *x509.Certificate, pub crypto.PublicKey) ([]byte, error) {
	return x509.CreateCertificate(rand.Reader, tmpl, a.cert, pub, a.key)
}

func serverTemplate() *x509.Certificate {
	tmpl := template("fake Core")
	tmpl.DNSNames = []string{"localhost"}
	tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	return tmpl
}

const agentURI = "urn:watchtower:agent:"

func agentTemplate(id string) *x509.Certificate {
	tmpl := template(id)
	tmpl.URIs = []*url.URL{{Scheme: "urn", Opaque: "watchtower:agent:" + id}}
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	return tmpl
}

// CA returns the CA certificate in DER form.
func (c *Core) CA() []byte { return c.ca.cert.Raw }

// Fingerprint is the SHA-256 of the CA certificate in DER form.
func (c *Core) Fingerprint() [32]byte { return sha256.Sum256(c.ca.cert.Raw) }

// Issue signs an agent certificate for pub with the CA of this Core. change, if
// not nil, may spoil it first.
func (c *Core) Issue(pub crypto.PublicKey, agentID string, change func(*x509.Certificate)) ([]byte, error) {
	tmpl := agentTemplate(agentID)
	if change != nil {
		change(tmpl)
	}
	return c.ca.sign(tmpl, pub)
}
