// gencerts writes the throwaway test certificates and keys used by the TLS tests.
// The keys are generated for tests only and protect nothing. They are written to work/fixtures, never committed.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

var out string
var serial int64 = 100

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func writePEM(name, typ string, der []byte) {
	f, err := os.Create(filepath.Join(out, name))
	must(err)
	defer f.Close()
	must(pem.Encode(f, &pem.Block{Type: typ, Bytes: der}))
}

func appendPEM(name string, der []byte) {
	f, err := os.OpenFile(filepath.Join(out, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	must(err)
	defer f.Close()
	must(pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type key struct {
	priv crypto.Signer
}

func newKey(kind string) crypto.Signer {
	if kind == "ed25519" {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		return k
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	return k
}

func saveKey(name string, k crypto.Signer) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	must(err)
	writePEM(name, "PRIVATE KEY", der)
}

func mk(subject string, signer crypto.Signer, pub crypto.PublicKey, parent *x509.Certificate, tmpl *x509.Certificate) (*x509.Certificate, []byte) {
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	tmpl.Subject = pkix.Name{CommonName: subject}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Date(2055, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	p := parent
	if p == nil {
		p = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p, pub, signer)
	must(err)
	c, err := x509.ParseCertificate(der)
	must(err)
	return c, der
}

func ca(name string, kind string) (*x509.Certificate, crypto.Signer) {
	k := newKey(kind)
	c, der := mk(name, k, k.Public(), nil, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign})
	writePEM(name+".pem", "CERTIFICATE", der)
	return c, k
}

func inter(name string, kind string, parent *x509.Certificate, pk crypto.Signer) (*x509.Certificate, crypto.Signer, []byte) {
	k := newKey(kind)
	c, der := mk(name, pk, k.Public(), parent, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign})
	return c, k, der
}

func leaf(name string, kind string, parent *x509.Certificate, pk crypto.Signer, dns []string, notBefore, notAfter time.Time, client bool) ([]byte, crypto.Signer) {
	k := newKey(kind)
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if client {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	t := &x509.Certificate{DNSNames: dns, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku, BasicConstraintsValid: true, NotBefore: notBefore, NotAfter: notAfter}
	if !client {
		t.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	_, der := mk(dns[0], pk, k.Public(), parent, t)
	writePEM(name+".pem", "CERTIFICATE", der)
	saveKey(name+".key", k)
	return der, k
}

func main() {
	out = os.Args[1]
	must(os.MkdirAll(out, 0o755))
	var zero time.Time
	for _, kind := range []string{"p256", "ed25519"} {
		k := kind
		if kind == "p256" {
			k = "ecdsa"
		}
		root, rk := ca("ca_"+kind, k)
		leaf("server_"+kind, k, root, rk, []string{"localhost"}, zero, zero, false)
		leaf("client_"+kind, k, root, rk, []string{"tigr-client"}, zero, zero, true)
		// three level chain: root -> intermediate -> leaf, leaf file holds leaf + intermediate
		ic, ik, ider := inter("inter_"+kind, k, root, rk)
		ld, lk := leaf("chain_leaf_"+kind, k, ic, ik, []string{"localhost"}, zero, zero, false)
		_ = lk
		os.Remove(filepath.Join(out, "chain_"+kind+".pem"))
		appendPEM("chain_"+kind+".pem", ld)
		appendPEM("chain_"+kind+".pem", ider)
		// bad leaves signed by the trusted root
		leaf("expired_"+kind, k, root, rk, []string{"localhost"}, time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), false)
		leaf("wronghost_"+kind, k, root, rk, []string{"other.example"}, zero, zero, false)
		// an unrelated root that signs a leaf for localhost
		orot, ork := ca("other_ca_"+kind, k)
		leaf("untrusted_"+kind, k, orot, ork, []string{"localhost"}, zero, zero, false)
	}
	// mixed: an Ed25519 root signing a P-256 leaf, and a P-256 root signing an Ed25519 leaf
	er, ek := ca("ca_mixed_ed", "ed25519")
	leaf("server_p256_by_ed", "ecdsa", er, ek, []string{"localhost"}, zero, zero, false)
	pr, pk := ca("ca_mixed_p256", "ecdsa")
	leaf("server_ed_by_p256", "ed25519", pr, pk, []string{"localhost"}, zero, zero, false)
	webpki()
	fmt.Println("wrote", out)
}