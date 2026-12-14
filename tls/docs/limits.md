# Limits and security notes

## Security notes

These follow from the code as it is now.

- **Reusing a seed is still unsafe.** Everything random in a connection comes from `cfg.seed`. A server also mixes the ClientHello and `now_ms` into it, so a reused seed does not repeat its random values for a different ClientHello. A replayed ClientHello at the same `now_ms` still gets the same answer, and anyone who learns a seed can compute the keys of every connection made with it. A client mixes in nothing: the same seed gives the same client random and ephemeral key. Set a new `seed` before every `new_server`, `tls_accept` and `new_client`.
- **`insecure_skip_verify` ignores pins** as well as roots.
- **Server name on resumption.** A server does not compare the SNI of a resumed connection with the one the ticket was issued for. Give virtual hosts that must stay apart different ticket keys.

### Fixed after 0.1.1

Releases 0.1.0 and 0.1.1 have these faults:

- `pinned_spki` matched any certificate the server sent, so appending the pinned certificate to another chain passed, and without `roots` that was enough to be accepted.
- A server with `client_auth = True` resumed a ticket issued without client authentication, when both shared `ticket_keys`.
- A client offered a stored session whatever its current settings were, including a session from a connection made with `insecure_skip_verify`.
- A reused server seed repeated the server random, the ephemeral key and possibly ticket nonces.

## What is supported

| Area | Supported |
| --- | --- |
| Protocol | TLS 1.3 only, client and server. Records fragmented to 2^14, handshake messages reassembled across records, middlebox compatibility mode (`legacy_session_id`, dummy ChangeCipherSpec), HelloRetryRequest (both roles, cookies accepted from servers), KeyUpdate (both directions, automatic after 2^22 records), NewSessionTicket, close_notify and alerts, the exporter of section 7.5 |
| Cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` (ChaCha20 first by default: it is the fastest in Tigr) |
| Key exchange | X25519 and secp256r1 |
| Signatures | `ed25519` and `ecdsa_secp256r1_sha256` in CertificateVerify, for server and client certificates |
| Certificates | Chains checked by `tigr-x509`; Ed25519 and ECDSA P-256 (SHA-256 and SHA-384) signatures on the chosen path |
| Names | SNI, certificate choice by SNI on the server, ALPN on both sides |
| Resumption | Stateless tickets, PSK with ephemeral Diffie-Hellman (`psk_dhe_ke`) |
| Client authentication | Yes |

Handshake messages above 256 KiB are rejected. At most 1 MiB of plaintext can be queued before the handshake finishes.

## Not supported

- **TLS 1.2 or lower.** A deliberate choice: there is no downgrade path.
- **RSA.** Servers with an RSA certificate or CertificateVerify cannot be verified, and the client does not offer those schemes. Most public web chains include RSA, so the module is for private PKI, pinned services and ECDSA or Ed25519 chains. P-384 and P-521 certificates are not supported either.
- 0-RTT, post-handshake client authentication, `record_size_limit`, certificate compression, OCSP stapling, Signed Certificate Timestamps, Encrypted ClientHello, post-quantum hybrid groups (rustls offers one first, which costs a HelloRetryRequest round trip).
- Protection against ticket replay beyond the lifetime check.

## Other limits

- **Chain signatures are checked in two places.** `tigr-x509` 0.1.0 verifies only Ed25519 links, so `tigr-tls` runs `verify_chain` with `allow_unverified_signatures` and then checks every signature of the chosen path itself (ECDSA with `tigr-p256`). x509 chooses the path before the ECDSA signatures are checked, so a deliberately ambiguous set of intermediates (same subject, only one validly signed) can make a valid chain fail. A bad signature on the chosen path is refused.
- **Constant time.** The record and handshake logic branches on public data only. The primitives underneath have the limits documented in `tigr-aead` (AES indexes a table by secret bytes), `tigr-p256` and `tigr-x25519`. None of it was measured on hardware.
- **Memory.** Secrets are ordinary lists and are not wiped.
- **Blocking adapter.** `tls_net` handles one connection per object, see [many connections](sockets.md#many-connections).
- **Speed.** Far below native libraries, see [performance](testing.md#performance).

## What tigr-x509 could still provide

1. ECDSA (P-256, SHA-256 and SHA-384) verification in `check_signature`, so `verify_chain` can choose paths by signature and `allow_unverified_signatures` is no longer needed.
2. `tigr-tls` depends on `tigr-x509` 0.1.0, which issues Ed25519 certificates only. Version 0.1.1 adds P-256 issuance, which many clients need; this module has not been tested with it.
3. Checking at parse time that an EC public key lies on the curve (`tigr-p256.parse_public_key` does).
4. Later, an RSA module (PKCS#1 v1.5 and PSS) and P-384, for the public web PKI.
