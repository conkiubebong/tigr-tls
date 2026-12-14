# Troubleshooting

`error_message()` (or `TlsConn.error_text()`) gives the reason.

| Message | Cause |
| --- | --- |
| `no entropy: supply at least 32 secure random bytes as the seed` | `seed` is empty or too short |
| `no trust anchors configured: set roots, pins or insecure_skip_verify` | the client has nothing to trust and `use_system_roots` is `False` |
| `no trust anchors configured: the system roots need check_hostname, ...` | `check_hostname = False` without `roots` or pins |
| `could not load the system trust store: ...` | see [system roots](certificates.md#system-roots) |
| `certificate signed by unknown authority` for a public site on Windows | the root may not be [in the store yet](limits.md#system-roots) |
| `peer sent alert protocol_version` | the server speaks only TLS 1.2 or lower |
| `certificate verification failed: ...` | the chain was refused by `tigr-x509`; the text says why. Check `now_ms`: with 0 or a wrong clock certificates look not yet valid or expired |
| `server certificate does not match any pin` | wrong pin |
| `no server certificate configured` | `add_certificate` was not called |
| `no certificate usable with the client's signature algorithms` | the client accepts neither Ed25519 nor ECDSA P-256 signatures, the only ones a Tigr server makes |
| `no cipher suite in common`, `no key exchange group in common`, `no application protocol in common` | the two sides' lists do not overlap |
| `server does not support TLS 1.3` | the peer is TLS 1.2 or lower |
| `client does not support TLS 1.3` | the same, seen by the server |
| `no client trust anchors configured` | `client_auth` without `client_roots` |
| `client did not send a certificate` | the client has none, or `has_client_cert` is not set |
| `connection closed during the handshake` | TCP ended early (`tls_net`) |
| `received fatal alert ...` | the peer refused; `received_alert()` gives the number |

**It is very slow.** Build natively with `daomai build --release`, not `daomai run`. Even then a handshake takes tens to hundreds of milliseconds, see [performance](testing.md#performance).

**`import` fails.** `daomai install tigr-tls` does not install the dependencies; follow the [install list](../../README.md#install).
