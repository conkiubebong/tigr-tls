// evil: hostile TLS peers for robustness tests.
//
//	evil fakeserver -mode M -portfile F   a server that answers a ClientHello with something wrong
//	evil rawclient  -addr A -mode M       a client that sends something wrong to a server
//	evil proxy -listen A -target B -flip-s2c N -flip-c2s N   a relay that flips one bit at a stream offset
//
// Each prints what the other side sent back as hex ("REPLY <hex>"), so the tests can check the alert.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func record(typ byte, body []byte) []byte {
	out := []byte{typ, 3, 3, byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func hs(typ byte, body []byte) []byte {
	out := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func readRecord(c net.Conn) ([]byte, error) {
	h := make([]byte, 5)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, err
	}
	n := int(h[3])<<8 | int(h[4])
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return append(h, b...), nil
}

func fakeServer(args []string) {
	fs := flag.NewFlagSet("fakeserver", flag.ExitOnError)
	mode := fs.String("mode", "downgrade", "behaviour")
	portFile := fs.String("portfile", "port.txt", "port file")
	fs.Parse(args)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	os.WriteFile(*portFile, []byte(fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)), 0o644)
	fmt.Println("LISTENING")
	c, _ := ln.Accept()
	rec, err := readRecord(c)
	if err != nil {
		fmt.Println("NOHELLO", err)
		return
	}
	// session id of the ClientHello: record header 5, handshake header 4, version 2, random 32, then len + id
	sid := rec[5+4+2+32+1 : 5+4+2+32+1+int(rec[5+4+2+32])]
	switch *mode {
	case "downgrade", "tls12":
		random := make([]byte, 32)
		for i := range random {
			random[i] = byte(i + 1)
		}
		if *mode == "downgrade" {
			copy(random[24:], []byte("DOWNGRD\x01"))
		}
		body := append([]byte{3, 3}, random...)
		body = append(body, byte(len(sid)))
		body = append(body, sid...)
		body = append(body, 0xc0, 0x2f, 0)
		c.Write(record(22, hs(2, body)))
	case "garbage":
		c.Write(append([]byte{22, 3, 3, 0, 48}, make([]byte, 48)...))
	case "http":
		c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	case "alert":
		c.Write([]byte{21, 3, 3, 0, 2, 2, 40})
	case "bigrecord":
		c.Write([]byte{22, 3, 3, 0xff, 0xff})
	case "oversize-hs":
		c.Write(record(22, []byte{2, 0xff, 0xff, 0xff, 0, 0}))
	case "close":
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	rest, _ := io.ReadAll(c)
	fmt.Println("REPLY", hex.EncodeToString(rest))
	c.Close()
}

func helloTLS12() []byte {
	body := []byte{3, 3}
	for i := 0; i < 32; i++ {
		body = append(body, byte(i))
	}
	body = append(body, 0)                   // session id
	body = append(body, 0, 2, 0xc0, 0x2f)    // one TLS 1.2 suite
	body = append(body, 1, 0)                // null compression
	body = append(body, 0, 0)                // no extensions
	return record(22, hs(1, body))
}

func rawClient(args []string) {
	fs := flag.NewFlagSet("rawclient", flag.ExitOnError)
	mode := fs.String("mode", "garbage", "behaviour")
	addr := fs.String("addr", "", "host:port")
	fs.Parse(args)
	c, err := net.Dial("tcp", *addr)
	if err != nil {
		fmt.Println("DIALFAIL", err)
		os.Exit(1)
	}
	switch *mode {
	case "garbage":
		c.Write([]byte("\x47\x45\x54\x20\x2f\x20\x48\x54\x54\x50\x2f\x31\x2e\x31\r\n\r\n"))
	case "http":
		c.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
	case "bigrecord":
		c.Write([]byte{22, 3, 1, 0x50, 0x00})
	case "tls12hello":
		c.Write(helloTLS12())
	case "truncated":
		h := helloTLS12()
		c.Write(h[:20])
	case "badtype":
		c.Write([]byte{99, 3, 3, 0, 1, 0})
	case "finished-first":
		c.Write(record(22, hs(20, make([]byte, 32))))
	case "oversize-hs":
		c.Write(record(22, []byte{1, 0xff, 0xff, 0xff, 3, 3}))
	case "emptyhello":
		c.Write([]byte{22, 3, 1, 0, 0})
	case "appdata":
		c.Write([]byte{23, 3, 3, 0, 3, 1, 2, 3})
	}
	if *mode == "truncated" {
		time.Sleep(300 * time.Millisecond)
		c.Close()
		fmt.Println("REPLY closed-early")
		return
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	rest, _ := io.ReadAll(c)
	fmt.Println("REPLY", hex.EncodeToString(rest))
	c.Close()
}

func proxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:0", "listen")
	target := fs.String("target", "", "target host:port")
	flipS2C := fs.Int("flip-s2c", -1, "flip a bit at this server-to-client offset")
	flipC2S := fs.Int("flip-c2s", -1, "flip a bit at this client-to-server offset")
	portFile := fs.String("portfile", "port.txt", "port file")
	fs.Parse(args)
	ln, _ := net.Listen("tcp", *listen)
	os.WriteFile(*portFile, []byte(fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)), 0o644)
	fmt.Println("LISTENING")
	c, _ := ln.Accept()
	s, err := net.Dial("tcp", *target)
	if err != nil {
		fmt.Println("TARGETFAIL", err)
		return
	}
	pipe := func(dst, src net.Conn, flip int, name string, done chan bool) {
		buf := make([]byte, 4096)
		off := 0
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if flip >= off && flip < off+n {
					buf[flip-off] ^= 0x01
					fmt.Println("FLIPPED", name, flip)
				}
				off += n
				dst.Write(buf[:n])
			}
			if err != nil {
				dst.(*net.TCPConn).CloseWrite()
				done <- true
				return
			}
		}
	}
	done := make(chan bool, 2)
	go pipe(s, c, *flipC2S, "c2s", done)
	go pipe(c, s, *flipS2C, "s2c", done)
	<-done
	<-done
	fmt.Println("PROXYDONE")
}

func main() {
	switch os.Args[1] {
	case "fakeserver":
		fakeServer(os.Args[2:])
	case "rawclient":
		rawClient(os.Args[2:])
	case "proxy":
		proxy(os.Args[2:])
	}
}