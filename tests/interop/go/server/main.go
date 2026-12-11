// Echo server over TLS (Go crypto/tls) used to test the Tigr client.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

func vers(s string) uint16 {
	switch s {
	case "12":
		return tls.VersionTLS12
	}
	return tls.VersionTLS13
}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	cert := flag.String("cert", "", "certificate chain PEM")
	key := flag.String("key", "", "private key PEM")
	portFile := flag.String("portfile", "port.txt", "file that receives the port")
	alpn := flag.String("alpn", "", "ALPN protocols")
	clientAuth := flag.String("clientauth", "", "CA PEM: require client certificates")
	count := flag.Int("count", 1, "connections to serve")
	maxv := flag.String("maxver", "13", "12 or 13")
	minv := flag.String("minver", "12", "12 or 13")
	curves := flag.String("curves", "", "x25519,p256")
	flag.Parse()
	kp, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		fmt.Println("LOADFAIL", err)
		os.Exit(1)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: vers(*minv), MaxVersion: vers(*maxv)}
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
	if *clientAuth != "" {
		pem, _ := os.ReadFile(*clientAuth)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Println("LISTENFAIL", err)
		os.Exit(1)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	os.WriteFile(*portFile, []byte(fmt.Sprint(port)), 0o644)
	fmt.Println("LISTENING", port)
	for i := 0; i < *count; i++ {
		raw, err := ln.Accept()
		if err != nil {
			fmt.Println("ACCEPTFAIL", err)
			os.Exit(1)
		}
		c := tls.Server(raw, cfg)
		if err := c.Handshake(); err != nil {
			fmt.Println("HSFAIL", err)
			c.Close()
			continue
		}
		st := c.ConnectionState()
		fmt.Printf("OK version=%x suite=%s alpn=%s sni=%s resumed=%v peercerts=%d\n", st.Version, tls.CipherSuiteName(st.CipherSuite), st.NegotiatedProtocol, st.ServerName, st.DidResume, len(st.PeerCertificates))
		n, err := io.Copy(c, c)
		if err != nil {
			fmt.Println("SERVED error", err, "bytes", n)
		} else {
			fmt.Println("SERVED clean bytes", n)
		}
		c.Close()
	}
}