# Module map

**tigr_tls**: TLS 1.3 (RFC 8446), sans-IO client and server, plus a blocking adapter over tigr_net.

- Distribution: `tigr_tls`. Imports: `tls` (the engine, no sockets) and `tls_net` (the socket adapter).
- Dependencies: `tigr_aead`, `tigr_x25519`, `tigr_p256`, `tigr_ed25519`, `tigr_hmac`, `tigr_sha256`, `tigr_rsa`, `tigr_p384`, `tigr_x509` (which brings `tigr_asn1`, `tigr_bytesutil`), and `tigr_net` (which uses `tigr_win32` on Windows) for `tls_net` and for `tigr_net_sys`. `tigr_rsa` and `tigr_p384` are not released.

## Capabilities

| Task | Public API | Source owner |
| --- | --- | --- |
| Start a client or server connection | `new_client(ClientConfig)`, `new_server(ServerConfig)` -> `Connection` | `tls/_conn.tg` |
| Feed bytes, take bytes, read and write plaintext | `Connection.feed`, `take_output`, `write`, `read`, `close`, `key_update` | `tls/_conn.tg` |
| Connection state | `is_handshake_complete`, `has_failed`, `error_message`, `error_alert`, `received_alert`, `alpn_protocol`, `cipher_suite`, `key_exchange_group`, `did_resume`, `peer_certificates`, `server_name`, `export_keying_material`, `take_sessions` | `tls/_conn.tg` |
| Client settings: trust store, pins, ALPN, suites, groups, resumption sessions, client certificate | `ClientConfig` | `tls/_state.tg` |
| Server settings: certificates, ALPN, suites, groups, tickets, client authentication | `ServerConfig`, `ServerCert`, `Session` | `tls/_state.tg` |
| System trust store and PEM bundles | `system_roots`, `load_roots_pem` | `tls/_roots.tg` |
| Private keys | `ed25519_key`, `p256_key`, `load_private_key_pem` (PKCS#8 Ed25519 and P-256, SEC1 `EC PRIVATE KEY`), `PrivateKey` | `tls/_sig.tg` |
| Randomness for a connection | `Entropy`, `scripted_entropy` (tests) | `tls/_rand.tg` |
| Errors and alerts | `TlsError`, `alert_name`, `ALERT_*` | `tls/_wire.tg` |
| Blocking sockets | `tls_dial`, `tls_client`, `tls_accept`, `TlsConn` (`handshake`, `read`, `write`, `write_text`, `close`, `close_and_wait`, `error_text`) | `tls_net.tg` |

## Source ownership and imports

- `tls/docs/`: user documentation, see [docs/README.md](docs/README.md).
- `tls/__init__.tg`: re-exports the public names.
- `tls/_wire.tg`: alerts, `TlsError`, big-endian writers, `Reader`. No imports.
- `tls/_ks.tg`: cipher suites, HKDF-Expand-Label, Derive-Secret, `KeySchedule`, Finished and binders. Imports `hkdf`, `hmac`, `sha2`, `subtle`.
- `tls/_record.tg`: `RecordReader`, `RecordWriter`, `CipherState` (AEAD record protection, nonces, sequence numbers). Imports `aead`.
- `tls/_msgs.tg`: handshake message and extension encoding and parsing. No crypto imports.
- `tls/_sig.tg`: `PrivateKey`, CertificateVerify signing and checking, chain verification. Imports `p256`, `p384`, `rsa`, `ed25519_api`, `x509`, `asn1`, `pem`, `sha2`.
- `tls/_roots.tg`: system trust anchors (crypt32 on Windows, PEM bundle on Linux). Imports `fs`, `mem`, `tigr_net_sys`, `pem`, `x509`.
- `tls/_rand.tg`: `Entropy`. Imports `hmac`, `sha2`.
- `tls/_state.tg`: configuration classes and the shared connection state `Conn`.
- `tls/_client.tg`, `tls/_server.tg`: the two handshake state machines. Import `x25519`, `p256`, `x509`, and for tickets `aead`.
- `tls/_conn.tg`: `Connection`, the public engine (record loop, handshake reassembly, key changes, alerts).
- `tls_net.tg`: imports `tigr_net` and `tls`.
- `tests/`: `test_rfc8448.tg`, `test_handshake.tg`, `test_protocol.tg`, `test_webpki.tg`, `test_fuzz.tg`, `live/sites.tg`, `benchmarks/bench_tls.tg`, `examples/loopback.tg`, `interop/` (Tigr, Go and rustls programs and the driver), generated throwaway test certificates in `work/fixtures`, `vectors/rfc8448.txt`.

## Dependencies

- `tigr_aead`: `new_aead` (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305).
- `tigr_x25519`: `x25519_public_key`, `x25519_shared`.
- `tigr_p256`: `public_key`, `ecdh`, `ecdsa_sign`, `ecdsa_verify`, `ecdsa_verify_message`, `sig_to_der`, `sig_from_der`.
- `tigr_ed25519`: `derive_public_key_bytes`, `sign_bytes`, `verify_bytes`.
- `tigr_hmac`: `Hmac`, `hmac_sha256`, `hkdf_extract`, `hkdf_expand`.
- `tigr_sha256`: `sha2.new_hasher`, `sha2.sha256`, `subtle.ct_eq_bytes`.
- `tigr_x509`: `parse_certificate`, `verify_chain`, `verify_hostname` (needs the unreleased version that verifies RSA and ECDSA certificate signatures).
- `tigr_rsa` (`rsa`): `verify_pss_message`.
- `tigr_p384` (`p384`): `sig_from_der`, `ecdsa_verify_message`.
- `tigr_net`: `dial`, `Conn` (`tls_net`), and `tigr_net_sys.SYS_NAME` (`tls`).