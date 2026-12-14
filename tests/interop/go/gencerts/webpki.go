// RSA and P-384 fixtures: certificate chains with such issuers, and CertificateVerify style
// signatures over a fixed message (valid ones and ones a client must reject).
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"os"
	"path/filepath"
	"time"
)

func rsaKey(bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	must(err)
	return k
}

func ecKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	must(err)
	return k
}

func authority(file string, k crypto.Signer, alg x509.SignatureAlgorithm) *x509.Certificate {
	c, der := mk(file, k, k.Public(), nil, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SignatureAlgorithm: alg})
	writePEM(file+".pem", "CERTIFICATE", der)
	return c
}

func server(cn string, pub crypto.PublicKey, parent *x509.Certificate, pk crypto.Signer, alg x509.SignatureAlgorithm, host string, from, to time.Time) []byte {
	_, der := mk(cn, pk, pub, parent, &x509.Certificate{DNSNames: []string{host}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, NotBefore: from, NotAfter: to, SignatureAlgorithm: alg})
	return der
}

// p256Leaf writes <file>.pem and <file>.key: a leaf the Tigr test server can sign with.
func p256Leaf(file string, parent *x509.Certificate, pk crypto.Signer, alg x509.SignatureAlgorithm, host string, from, to time.Time, breakSignature bool) {
	k := ecKey(elliptic.P256())
	der := server("localhost", k.Public(), parent, pk, alg, host, from, to)
	if breakSignature {
		// The last byte belongs to the signature value, so the certificate still parses.
		der[len(der)-1] ^= 1
	}
	writePEM(file+".pem", "CERTIFICATE", der)
	saveKey(file+".key", k)
}

func write(name string, data []byte) {
	must(os.WriteFile(filepath.Join(out, name), data, 0o644))
}

func digest(h crypto.Hash, data []byte) []byte {
	d := h.New()
	d.Write(data)
	return d.Sum(nil)
}

func webpki() {
	var zero time.Time
	old := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	r2 := rsaKey(2048)
	r4 := rsaKey(4096)
	e3 := ecKey(elliptic.P384())
	rsaRoot := authority("ca_rsa", r2, x509.SHA256WithRSA)
	rsa4Root := authority("ca_rsa4096", r4, x509.SHA512WithRSA)
	ecRoot := authority("ca_p384", e3, x509.ECDSAWithSHA384)
	// a second RSA root with the same name as ca_rsa but another key
	other := rsaKey(2048)
	_, otherDer := mk("ca_rsa", other, other.Public(), nil, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	writePEM("ca_rsa_impostor.pem", "CERTIFICATE", otherDer)

	p256Leaf("leaf_rsa256", rsaRoot, r2, x509.SHA256WithRSA, "localhost", zero, zero, false)
	p256Leaf("leaf_rsa384", rsaRoot, r2, x509.SHA384WithRSA, "localhost", zero, zero, false)
	p256Leaf("leaf_rsa4096", rsa4Root, r4, x509.SHA512WithRSA, "localhost", zero, zero, false)
	p256Leaf("leaf_p384", ecRoot, e3, x509.ECDSAWithSHA384, "localhost", zero, zero, false)
	p256Leaf("leaf_rsapss", rsaRoot, r2, x509.SHA256WithRSAPSS, "localhost", zero, zero, false)
	for _, issuer := range []struct {
		name string
		cert *x509.Certificate
		key  crypto.Signer
		alg  x509.SignatureAlgorithm
	}{{"rsa", rsaRoot, r2, x509.SHA256WithRSA}, {"p384", ecRoot, e3, x509.ECDSAWithSHA384}} {
		p256Leaf("expired_by_"+issuer.name, issuer.cert, issuer.key, issuer.alg, "localhost", old, past, false)
		p256Leaf("wronghost_by_"+issuer.name, issuer.cert, issuer.key, issuer.alg, "other.example", zero, zero, false)
		p256Leaf("badsig_by_"+issuer.name, issuer.cert, issuer.key, issuer.alg, "localhost", zero, zero, true)
	}

	// RSA root -> P-384 intermediate -> P-256 leaf
	ik := ecKey(elliptic.P384())
	inter, _, interDer := func() (*x509.Certificate, crypto.Signer, []byte) {
		c, der := mk("inter_webpki", r2, ik.Public(), rsaRoot, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SignatureAlgorithm: x509.SHA256WithRSA})
		return c, ik, der
	}()
	p256Leaf("chain_webpki", inter, ik, x509.ECDSAWithSHA384, "localhost", zero, zero, false)
	appendPEM("chain_webpki.pem", interDer)

	// leaves with RSA and P-384 keys, and signatures made by them
	rk := rsaKey(2048)
	lk := ecKey(elliptic.P384())
	writePEM("key_rsa.pem", "CERTIFICATE", server("localhost", rk.Public(), rsaRoot, r2, x509.SHA256WithRSA, "localhost", zero, zero))
	writePEM("key_p384.pem", "CERTIFICATE", server("localhost", lk.Public(), ecRoot, e3, x509.ECDSAWithSHA384, "localhost", zero, zero))
	message := []byte("tigr-tls CertificateVerify test message")
	pss := func(file string, h crypto.Hash, salt int) {
		sig, err := rsa.SignPSS(rand.Reader, rk, h, digest(h, message), &rsa.PSSOptions{SaltLength: salt, Hash: h})
		must(err)
		write(file, sig)
	}
	pss("sig_pss256.bin", crypto.SHA256, rsa.PSSSaltLengthEqualsHash)
	pss("sig_pss384.bin", crypto.SHA384, rsa.PSSSaltLengthEqualsHash)
	pss("sig_pss512.bin", crypto.SHA512, rsa.PSSSaltLengthEqualsHash)
	pss("sig_pss256_salt20.bin", crypto.SHA256, 20)
	sig, err := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest(crypto.SHA256, message))
	must(err)
	write("sig_pkcs1.bin", sig)
	sig, err = ecdsa.SignASN1(rand.Reader, lk, digest(crypto.SHA384, message))
	must(err)
	write("sig_p384.bin", sig)
	sig, err = ecdsa.SignASN1(rand.Reader, lk, digest(crypto.SHA256, message))
	must(err)
	write("sig_p384_sha256.bin", sig)
	// written last: its presence means the set is complete
	write("webpki_message.bin", message)
}