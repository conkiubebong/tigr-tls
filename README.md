# tigr-tls

TLS 1.3 (RFC 8446) client and server for Tigr: a sans-IO handshake and record layer with certificate verification, SNI, ALPN, and session resumption. Verified on Windows x64.

## Install

```
daomai install tigr-tls
```

## Quick start

```tigr
from tls import ClientConfig, new_client

# TLS client handshake
cfg = ClientConfig("example.org")
cfg.seed = secure_random_bytes(48)
cfg.now_ms = unix_time_ms
cfg.roots = trusted_certificates

conn = new_client(cfg)
send(conn.take_output())          # ClientHello
conn.feed(received_bytes)
send(conn.take_output())          # finish handshake
conn.write(b"GET / HTTP/1.0\r\n\r\n")
response = conn.read()
```

## API

### `new_client(cfg: ClientConfig) -> Connection`
Create a TLS 1.3 client connection. Send the ClientHello from `take_output()`, then loop: feed received bytes, send `take_output()`, until `conn.handshake_done()`.

### `new_server(cfg: ServerConfig) -> Connection`
Create a TLS 1.3 server connection.

### `Connection`
One TLS endpoint (client or server).
- `feed(data: list[int]) -> bool` — push received ciphertext in; returns `False` after a fatal error
- `take_output() -> list[int]` — bytes to send to the peer
- `write(data: list[int]) -> None` — queue plaintext to be encrypted and sent
- `read() -> list[int]` — received plaintext (empty until a full record arrives)
- `handshake_done() -> bool` — True once the handshake completes
- `error_message() -> str` — reason string after `feed` returns False

### `ClientConfig`
Client settings constructed with `ClientConfig(server_name: str)`.
- `seed: list[int]` — at least 32 bytes of cryptographically secure entropy
- `now_ms: int` — current Unix time in milliseconds (the library has no clock)
- `roots: list[Certificate]` — trusted CA certificates for verification
- `alpn: list[str]` — ALPN protocol names to offer
- `insecure_skip_verify: bool` — disable certificate verification (testing only)

### `ServerConfig`
Server settings. Add certificates with `certs: list[ServerCert]`.

### `ServerCert`
Holds a DER certificate chain (leaf first) and the matching `PrivateKey`.

### `Session`
A resumable session ticket returned after a successful handshake.

### `PrivateKey`
An opaque private key. Build with `ed25519_key()`, `p256_key()`, or `load_private_key_pem(pem: str)`.

### `TlsError`
Raised on protocol errors. `alert` is the TLS alert code; `msg` is a description string.

### Constants
`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` — cipher suites.
`GROUP_X25519`, `GROUP_SECP256R1` — key agreement groups.
`SIG_ED25519`, `SIG_ECDSA_SECP256R1_SHA256` — signature algorithms.
`ALERT_CLOSE_NOTIFY`, `ALERT_HANDSHAKE_FAILURE`, `ALERT_UNKNOWN_CA`, and others — TLS alert codes.

## Platform support

| Platform | Status |
|----------|--------|
| Windows x64 | ✅ |
| Linux x64 | ✅ |
| Android ARM64 | ❌ |

## License
MIT or Apache-2.0 — see LICENSE files.
