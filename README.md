# tigr_tls

TLS 1.3 (RFC 8446) for Tigr: a sans-IO client and server, certificate checking through `tigr_x509` against the operating system's roots, your own trust store or pinned certificates, and a blocking socket adapter over `tigr_net`. TLS 1.3 only. RSA and elliptic curve certificates of public servers are verified; there is no revocation checking. Windows x64 verified; see [platforms](tls/docs/platforms.md) and [limits](tls/docs/limits.md).

> **Upgrading from 0.1.1 or older:** those releases let `pinned_spki` be bypassed and let a session ticket skip client authentication. Both are fixed in the source here, not yet in a release. Read [security notes](tls/docs/limits.md#security-notes).

## Install

`daomai install` installs one module, so install the dependencies first:

```sh
daomai install tigr_bytesutil-0.2.0
daomai install tigr_sha256-0.4.0
daomai install tigr_hmac-0.2.0
daomai install tigr_aead-0.2.0
daomai install tigr_x25519-0.2.0
daomai install tigr_p256-0.2.0
daomai install tigr_ed25519-0.2.0
daomai install tigr_asn1-0.2.0
daomai install tigr_x509-0.2.0
daomai install tigr_net-0.3.0      # for tls_net, and to choose the system trust store
daomai install tigr_win32-0.2.0    # for tls_net on Windows, and for the examples
daomai install tigr_tls
```

The list above is for the released `tigr_tls`. The source in this repository (public web support) also needs `tigr_rsa` (import `rsa`), `tigr_p384` (import `p384`) and the matching unreleased change of `tigr_x509`. None of these is released yet, so put their checkouts on the build path with `--path`.

## Connect to a public site

Leave `roots` and pins empty and the operating system's roots are used. On Windows:

```tigr
from tls import ClientConfig
from tls_net import tls_dial
from win32.random import random_bytes
from win32.clock import unix_millis

def main() -> None:
    cfg = ClientConfig("example.com")
    cfg.seed = random_bytes(48)
    cfg.now_ms = unix_millis()
    t = tls_dial("example.com:443", cfg, 15000)
    if t.err < 0:
        print(t.error_text())
        return
    t.write_text("HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    buf: list[u8] = []
    for i in range(256):
        buf.append(u8(0))
    print(t.read(buf, 0, 256))
    t.close()

main()
```

Build natively (`daomai build --release`): under `daomai run` the cryptography is far too slow.

## Quick start

A client and a server in one process, with no sockets. Randomness and the clock come from `tigr_win32`, so this program is for Windows.

```tigr
from tls import ClientConfig, ServerConfig, new_client, new_server, ed25519_key
from x509 import generate_local_tls_certificate, parse_certificate
from sha2 import sha256
from win32.random import random_bytes
from win32.clock import unix_millis

def main() -> None:
    now = unix_millis()

    # A throwaway self-signed certificate for "localhost".
    cert = generate_local_tls_certificate(random_bytes(32), ["localhost"], now // 1000 - 3600, 30)

    server_cfg = ServerConfig()
    server_cfg.seed = random_bytes(48)
    server_cfg.now_ms = now
    server_cfg.add_certificate([cert.cert_der], ed25519_key(cert.seed), parse_certificate(cert.cert_der))

    client_cfg = ClientConfig("localhost")
    client_cfg.seed = random_bytes(48)
    client_cfg.now_ms = now
    client_cfg.pinned_certs = [sha256(cert.cert_der)]

    client = new_client(client_cfg)
    server = new_server(server_cfg)
    rounds = 0
    while rounds < 8 and not (client.is_handshake_complete() and server.is_handshake_complete()):
        server.feed(client.take_output())
        client.feed(server.take_output())
        rounds = rounds + 1
    if not client.is_handshake_complete():
        print("handshake failed:", client.error_message(), server.error_message())
        return
    server.feed(client.take_output())      # the client's Finished

    client.write([104, 105])
    server.feed(client.take_output())
    print(client.cipher_suite_name(), server.read())
    client.close()
    server.feed(client.take_output())
    print("close_notify seen:", server.is_peer_closed())

main()
```

## Imports

| Import | Gives | Page |
| --- | --- | --- |
| `tls` | the engine: configurations, connections, keys, alerts | [Getting started](tls/docs/getting-started.md), [API](tls/docs/api.md) |
| `tls_net` | TLS over a `tigr_net` TCP connection | [Sockets](tls/docs/sockets.md) |

Full index: [tls/docs/README.md](tls/docs/README.md). Licence: [MIT](tls/LICENSE-MIT) or [Apache-2.0](tls/LICENSE-APACHE).
