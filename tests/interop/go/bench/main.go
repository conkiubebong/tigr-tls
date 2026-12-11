// Reference timings for Go crypto/tls on this machine: handshakes and record throughput over net.Pipe.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	fx := os.Args[1]
	kp, err := tls.LoadX509KeyPair(fx+"/server_p256.pem", fx+"/server_p256.key")
	if err != nil {
		panic(err)
	}
	pem, _ := os.ReadFile(fx + "/ca_p256.pem")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	scfg := &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS13}
	ccfg := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	const n = 300
	t0 := time.Now()
	for i := 0; i < n; i++ {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() { s := tls.Server(b, scfg); done <- s.Handshake() }()
		c := tls.Client(a, ccfg)
		if err := c.Handshake(); err != nil {
			panic(err)
		}
		<-done
		a.Close()
		b.Close()
	}
	per := time.Since(t0) / n
	fmt.Printf("go handshake | P-256 certificate, X25519, default suite | %.2f ms (client and server)\n", float64(per.Microseconds())/1000)
	a, b := net.Pipe()
	done := make(chan *tls.Conn, 1)
	go func() { s := tls.Server(b, scfg); s.Handshake(); done <- s }()
	c := tls.Client(a, ccfg)
	c.Handshake()
	s := <-done
	total := 256 << 20
	go func() {
		buf := make([]byte, 16384)
		for sent := 0; sent < total; sent += len(buf) {
			c.Write(buf)
		}
		c.Close()
	}()
	t1 := time.Now()
	got, _ := io.Copy(io.Discard, s)
	el := time.Since(t1)
	fmt.Printf("go record | %s | %.0f MB/s (%d MiB, seal + open)\n", tls.CipherSuiteName(s.ConnectionState().CipherSuite), float64(got)/el.Seconds()/1e6, got>>20)
}