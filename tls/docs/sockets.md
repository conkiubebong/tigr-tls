# Sockets

`tls_net` runs the engine over a `tigr_net` TCP connection. It blocks and handles one connection per object. It needs `tigr_net` (and `tigr_win32` on Windows).

On Linux, a program that imports `tigr_net` also needs the one-line `tigr_net_sys.tg` described in `tigr_net`.

## Server and client

Start the server first. It writes `server.pem`, which the client reads from the same folder, then serves one connection. Both programs take randomness and time from `tigr_win32`, so they are for Windows.

```tigr
import fs
from tigr_net import listen, err_name
from tls import ServerConfig, ed25519_key
from tls_net import tls_accept
from x509 import generate_local_tls_certificate, parse_certificate
from win32.random import random_bytes
from win32.clock import unix_millis

def main() -> None:
    now = unix_millis()
    cert = generate_local_tls_certificate(random_bytes(32), ["localhost"], now // 1000 - 3600, 30)

    cfg = ServerConfig()
    cfg.seed = random_bytes(48)
    cfg.now_ms = now
    cfg.add_certificate([cert.cert_der], ed25519_key(cert.seed), parse_certificate(cert.cert_der))

    listener = listen("127.0.0.1:8443", 16)
    if listener.err < 0:
        print("listen failed:", err_name(listener.err))
        return
    fs.write_text("server.pem", cert.cert_pem)   # the client trusts this certificate
    print("listening on 127.0.0.1:8443")

    t = tls_accept(listener.accept(), cfg, 30000)
    if t.err < 0:
        print("handshake failed:", t.error_text())
    else:
        buf: list[u8] = [u8(0)] * 4096
        n = t.read(buf, 0, 4096)
        if n > 0:
            t.write(buf, 0, n)                   # echo
            print("echoed", n, "bytes")
        t.close_and_wait(3000)
    listener.close()

main()
```

```tigr
import fs
from tls import ClientConfig
from tls_net import tls_dial
from x509 import parse_certificates_pem
from pem import decode_all
from sha2 import sha256
from win32.random import random_bytes
from win32.clock import unix_millis

def main() -> None:
    cfg = ClientConfig("localhost")
    cfg.seed = random_bytes(48)
    cfg.now_ms = unix_millis()
    cfg.pinned_certs = [sha256(decode_all(fs.read_bytes("server.pem"))[0].data)]

    t = tls_dial("127.0.0.1:8443", cfg, 30000)
    if t.err < 0:
        print("connect failed:", t.error_text())
        return
    t.write_text("hello")
    buf: list[u8] = [u8(0)] * 4096
    n = t.read(buf, 0, 4096)
    print("received", n, "bytes")
    print("clean close:", t.close_and_wait(3000))

main()
```

A server that handles several connections must give `cfg.seed` new random bytes before every `tls_accept`, see [randomness](getting-started.md#randomness-and-time).

## Results

`TlsConn` follows the `tigr_net.Conn` contract: results are ints, `>= 0` is success and `< 0` is `-NET_E_*`, or `-TLS_E_FAILED` when the handshake or the protocol failed. `err` is 0 while the connection is usable, and `error_text()` says why it is not.

| Call | Returns |
| --- | --- |
| `tls_dial(addr, cfg, timeout_ms)` | a `TlsConn` after connecting and running the handshake; check `err` |
| `tls_client(conn, cfg, timeout_ms)` | the same over an already connected `conn` |
| `tls_accept(conn, cfg, timeout_ms)` | a server `TlsConn` over an accepted `conn` |
| `t.read(buf, off, n)` | up to `n` bytes; 0 only after the peer's `close_notify`; `-NET_E_EOF` when TCP ends without one (possible truncation) |
| `t.write(buf, off, n)`, `t.write_text(text)` | the number of bytes sent, or an error |
| `t.close()` | sends `close_notify` and closes the socket |
| `t.close_and_wait(timeout_ms)` | `True` when the peer answered with its `close_notify`; then closes the socket |

`t.tls` is the underlying [`Connection`](api.md#connection), for ALPN, the cipher suite, session tickets and so on.

## Many connections

The adapter is blocking. To serve many connections, drive `Connection` yourself (it never blocks) together with `tigr_net.Poller`.
