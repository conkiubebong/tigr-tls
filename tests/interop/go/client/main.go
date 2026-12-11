// TLS client (Go crypto/tls) used to test the Tigr server.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func vers(s string) uint16 {
	if s == "12" {
		return tls.VersionTLS12
	}
	return tls.VersionTLS13
}

func pattern(n, salt int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + salt + (i >> 8))
	}
	return b
}

func once(addr string, cfg *tls.Config, n int, label string, wantResume bool) int {
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		fmt.Println("HSFAIL", err)
		return 3
	}
	defer c.Close()
	st := c.ConnectionState()
	fmt.Printf("OK %s version=%x suite=%s alpn=%s resumed=%v\n", label, st.Version, tls.CipherSuiteName(st.CipherSuite), st.NegotiatedProtocol, st.DidResume)
	data := pattern(n, 1)
	if _, err := c.Write(data); err != nil {
		fmt.Println("FAIL write", err)
		return 2
	}
	got := make([]byte, n)
	if _, err := io.ReadFull(c, got); err != nil {
		fmt.Println("FAIL read", err)
		return 2
	}
	if !bytes.Equal(got, data) {
		fmt.Println("FAIL echo mismatch")
		return 2
	}
	fmt.Println("ECHO ok", n)
	if wantResume && !st.DidResume {
		fmt.Println("FAIL did not resume")
		return 5
	}
	c.CloseWrite()
	rest, err := io.ReadAll(c)
	if err != nil || len(rest) != 0 {
		fmt.Println("CLOSE unclean", err, len(rest))
	} else {
		fmt.Println("CLOSE clean")
	}
	return 0
}

func main() {
	addr := flag.String("addr", "", "host:port")
	sni := flag.String("sni", "localhost", "server name")
	roots := flag.String("roots", "", "root CA PEM")
	alpn := flag.String("alpn", "", "ALPN protocols")
	cert := flag.String("cert", "", "client certificate PEM")
	key := flag.String("key", "", "client key PEM")
	n := flag.Int("bytes", 11, "bytes to echo")
	resume := flag.Bool("resume", false, "connect twice and expect resumption")
	insecure := flag.Bool("insecure", false, "skip verification")
	curves := flag.String("curves", "", "x25519,p256")
	maxv := flag.String("maxver", "13", "12 or 13")
	flag.Parse()
	cfg := &tls.Config{ServerName: *sni, MinVersion: tls.VersionTLS12, MaxVersion: vers(*maxv), InsecureSkipVerify: *insecure}
	if *roots != "" {
		pem, _ := os.ReadFile(*roots)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		cfg.RootCAs = pool
	}
	if *alpn != "" {
		cfg.NextProtos = strings.Split(*alpn, ",")
	}
	if *curves != "" {
		for _, c := range strings.Split(*curves, ",") {
			switch c {
			case "x25519":
				cfg.CurvePreferences = append(cfg.CurvePreferences, tls.X25519)
			case "p256":
				cfg.CurvePreferences = append(cfg.CurvePreferences, tls.CurveP256)
			}
		}
	}
	if *cert != "" {
		kp, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			fmt.Println("LOADFAIL", err)
			os.Exit(1)
		}
		cfg.Certificates = []tls.Certificate{kp}
	}
	if *resume {
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	}
	rc := once(*addr, cfg, *n, "first", false)
	if rc == 0 && *resume {
		rc = once(*addr, cfg, *n, "second", true)
	}
	os.Exit(rc)
}