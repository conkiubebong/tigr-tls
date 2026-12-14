# API reference

Bytes are `list[int]` (0 to 255) unless a signature says `list[u8]`.

## Configuration

### ClientConfig(server_name)

| Field | Default | Meaning |
| --- | --- | --- |
| `server_name` | the argument | SNI (not sent for an IP literal) and the name checked in the certificate |
| `seed` | empty | at least 32 secure random bytes, [required](getting-started.md#randomness-and-time) |
| `now_ms` | 0 | wall clock, Unix milliseconds |
| `roots` | empty | trusted `x509.Certificate` objects; empty (and no pins) means the [system roots](certificates.md#system-roots) |
| `use_system_roots` | `True` | allow that fallback |
| `pinned_certs`, `pinned_spki` | empty | SHA-256 pins, see [trust](certificates.md#what-a-client-trusts) |
| `check_hostname` | `True` | match the certificate against `server_name` |
| `insecure_skip_verify` | `False` | accept any certificate (tests only) |
| `alpn` | empty | offered protocols, as strings |
| `suites` | `[0x1303, 0x1301, 0x1302]` | offered cipher suites, preferred first |
| `groups` | `[GROUP_X25519, GROUP_SECP256R1]` | key exchange groups; a key share is sent for the first |
| `sessions` | empty | `Session` objects to resume from |
| `client_chain`, `client_key`, `has_client_cert` | none | client certificate |

### ServerConfig()

| Field | Default | Meaning |
| --- | --- | --- |
| `seed`, `now_ms` | empty, 0 | as above; give a new `seed` for every connection |
| `add_certificate(chain_der, key, leaf)` | | add a chain (DER, leaf first), its `PrivateKey` and the parsed leaf; at least one is required |
| `certs` | empty | the list of `ServerCert(chain, key, leaf)` filled by `add_certificate` |
| `alpn` | empty | protocols, preferred first |
| `suites`, `groups` | as for the client | in the server's order of preference |
| `honor_client_suite_order` | `False` | follow the client's order of cipher suites |
| `ticket_keys` | empty | 32 byte secrets for [session tickets](connection.md#session-resumption) |
| `tickets` | 1 | tickets sent per connection |
| `ticket_lifetime_s` | 7200 | ticket lifetime in seconds |
| `client_auth` | `False` | require a client certificate |
| `client_roots` | empty | trust anchors for client certificates |

Both classes also have `test_*` fields and `use_test_entropy`. They replay the RFC 8448 traces in the tests; do not use them.

## Connection

`new_client(cfg)` and `new_server(cfg)` return a `Connection`.

| Method | Meaning |
| --- | --- |
| `feed(data) -> bool` | process received bytes; `False` once the connection failed |
| `take_output()` | bytes to send to the peer |
| `has_output()` | whether `take_output()` would return something |
| `write(data)` | queue plaintext (held until the handshake finishes) |
| `read()` | plaintext received so far; clears the buffer |
| `pending_read()` | number of bytes `read()` would return |
| `unread(data)` | put plaintext back at the front of the read buffer |
| `close()` | queue `close_notify` |
| `key_update(request_peer)` | change the sending keys |
| `set_time(now_ms)` | update the clock |
| `is_handshake_complete()`, `has_failed()`, `is_peer_closed()` | state |
| `error_message()` | why it failed |
| `error_alert()` | alert that ended the connection |
| `received_alert()` | fatal alert received from the peer, or -1 |
| `alpn_protocol()` | selected protocol, or `""` |
| `cipher_suite()`, `cipher_suite_name()` | selected suite |
| `key_exchange_group()` | selected group |
| `did_resume()` | whether a ticket was used |
| `server_name()` | on a client the configured name, on a server the SNI received |
| `peer_certificates()` | the peer's chain as DER, leaf first; empty when none |
| `take_sessions()` | `Session` objects received since the last call (client) |
| `export_keying_material(label, context, length)` | RFC 8446 section 7.5 exporter |
| `traffic_secrets()`, `resumption_master_secret()` | secrets, for tests and key logging; treat as secret |

`Session` has the fields `suite`, `secret`, `ticket`, `age_add`, `lifetime`, `created_ms`, `server_name`, `alpn`, `peer_chain` (the server's DER chain) and `verified` (whether the server proved it holds the leaf's key).

## Keys

| Name | Meaning |
| --- | --- |
| `PrivateKey` | a signing key: `kind` (`KEY_ED25519` or `KEY_P256`), `secret`, `public` |
| `ed25519_key(seed)`, `p256_key(scalar)` | make one from 32 bytes |
| `load_private_key_pem(data)` | PKCS#8 (Ed25519, P-256) or SEC1 `EC PRIVATE KEY` |

## Trust anchors

| Name | Meaning |
| --- | --- |
| `system_roots()` | the operating system's roots; raises `TlsError` when there are none |
| `load_roots_pem(data)` | the certificates of a PEM bundle; raises `TlsError` when there are none |

## Errors and constants

`TlsError` (fields `alert` and `msg`) is raised for configuration errors, and by `write`, `key_update` and `export_keying_material` when the connection cannot do that. Protocol errors do not raise out of `feed`: the connection fails, the alert is queued and `feed` returns `False`.

- `alert_name(n)` and the alerts `ALERT_CLOSE_NOTIFY`, `ALERT_UNEXPECTED_MESSAGE`, `ALERT_BAD_RECORD_MAC`, `ALERT_HANDSHAKE_FAILURE`, `ALERT_BAD_CERTIFICATE`, `ALERT_ILLEGAL_PARAMETER`, `ALERT_UNKNOWN_CA`, `ALERT_DECODE_ERROR`, `ALERT_DECRYPT_ERROR`, `ALERT_PROTOCOL_VERSION`, `ALERT_INTERNAL_ERROR`, `ALERT_NO_APPLICATION_PROTOCOL`, `ALERT_CERTIFICATE_EXPIRED`, `ALERT_CERTIFICATE_REQUIRED`.
- `suite_name(n)` and the suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`.
- Groups `GROUP_X25519`, `GROUP_SECP256R1`; signature schemes `SIG_ED25519`, `SIG_ECDSA_SECP256R1_SHA256`.
- `Entropy` and `scripted_entropy(data)`: the seed expander (HMAC-SHA256 in counter mode) and its scripted form for tests.

## tls_net

| Name | Meaning |
| --- | --- |
| `tls_dial(addr, cfg, timeout_ms)` | connect to `"host:port"` and do the handshake; the timeout applies to each step |
| `tls_client(conn, cfg, timeout_ms)` | client handshake over a `tigr_net.Conn` |
| `tls_accept(conn, cfg, timeout_ms)` | server handshake over an accepted `tigr_net.Conn` |
| `TlsConn` | fields `conn`, `tls`, `err`; methods `handshake(timeout_ms)`, `read(buf, off, n)`, `write(buf, off, n)` with `buf: list[u8]`, `write_text(text)`, `close()`, `close_and_wait(timeout_ms)`, `error_text()` |
| `TLS_E_FAILED` | 100; `-TLS_E_FAILED` means a handshake or protocol failure |

See [Sockets](sockets.md) for return values.
