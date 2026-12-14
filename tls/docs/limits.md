# Limits and security notes

## Security notes

These follow from the code as it is now.

- **Reusing a seed is still unsafe.** Everything random in a connection comes from `cfg.seed`. A server also mixes the ClientHello and `now_ms` into it, so a reused seed does not repeat its random values for a different ClientHello. A replayed ClientHello at the same `now_ms` still gets the same answer, and anyone who learns a seed can compute the keys of every connection made with it. A client mixes in nothing: the same seed gives the same client random and ephemeral key. Set a new `seed` before every `new_server`, `tls_accept` and `new_client`.
- **No revocation checking.** Neither CRL nor OCSP is consulted: a revoked certificate that is still within its validity is accepted. `https://revoked-rsa-dv.ssl.com` connects.
- **Unaudited verification code.** `tigr_rsa`, `tigr_p384`, `tigr-p256` and the X.509 code have not been audited.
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
| Server CertificateVerify | `ed25519`, `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` (salt as long as the hash) |
| Client CertificateVerify, and what a Tigr server signs with | `ed25519` and `ecdsa_secp256r1_sha256` |
| Certificate signatures | Ed25519; RSA PKCS#1 v1.5 with SHA-256, 384, 512 (2048 to 4096 bit); ECDSA with P-256 (SHA-256, 384) and P-384 (SHA-256, 384, 512). Checked by `tigr-x509` |
| Trust | the operating system's roots, your own roots, leaf or public key pins |
| Names | SNI, certificate choice by SNI on the server, ALPN on both sides |
| Resumption | Stateless tickets, PSK with ephemeral Diffie-Hellman (`psk_dhe_ke`) |
| Client authentication | Yes |

Handshake messages above 256 KiB are rejected. At most 1 MiB of plaintext can be queued before the handshake finishes.

## Not supported

- **TLS 1.2 or lower.** A deliberate choice: there is no downgrade path.
- RSA-PSS or SHA-1 certificate signatures, `rsa_pss_pss_*`, P-521, RSA keys below 2048 or above 4096 bits.
- Key exchange over secp384r1, secp521r1 or FFDHE: a server that accepts nothing but those cannot be reached.
- 0-RTT, post-handshake client authentication, `record_size_limit`, certificate compression, OCSP stapling, Signed Certificate Timestamps, Encrypted ClientHello, post-quantum hybrid groups (rustls offers one first, which costs a HelloRetryRequest round trip).
- Protection against ticket replay beyond the lifetime check.

## Other limits

- **Constant time.** The record and handshake logic branches on public data only. The primitives underneath have the limits documented in `tigr-aead` (AES indexes a table by secret bytes), `tigr-p256` and `tigr-x25519`. None of it was measured on hardware.
- **Memory.** Secrets are ordinary lists and are not wiped.
- **Blocking adapter.** `tls_net` handles one connection per object, see [many connections](sockets.md#many-connections).
- **Speed.** Far below native libraries, see [performance](testing.md#performance).

## System roots

- **Windows fills its store on demand.** A root that no Windows program has needed yet can be missing, and then the server is refused with `certificate signed by unknown authority`.
- Distrust that Windows records other than as a certificate in the `Disallowed` store or a usage restriction (hash lists, "distrusted after" dates) is not applied.
- The roots are loaded once per process: a change of the system store needs a restart.
- `SSL_CERT_FILE` and `SSL_CERT_DIR` are not read.

## Not yet done

`tigr-x509` could check at parse time that an EC public key lies on the curve (`tigr-p256.parse_public_key` does).
