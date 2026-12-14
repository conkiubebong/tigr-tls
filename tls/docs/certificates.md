# Certificates and trust

## What a client trusts

A client refuses every server until you give it something to trust.

| `ClientConfig` field | Effect |
| --- | --- |
| `roots` | list of `x509.Certificate`; the chain must lead to one of them and pass `tigr-x509`'s checks (validity, CA flags, path length, name constraints, extended key usage, host name or IP against the SANs) |
| `pinned_certs` | list of SHA-256 hashes of certificate DER; the server's **leaf** must match one |
| `pinned_spki` | list of SHA-256 hashes of public key info (SPKI); **see the warning below** |
| `check_hostname` | default `True`: compare the certificate with `server_name` |
| `insecure_skip_verify` | accept anything; for tests only |

With pins and no `roots`, the pin is the only check: validity dates and host name are not checked. With pins and `roots`, both must pass.

> **Warning: do not rely on `pinned_spki`.** It matches any certificate in the list the server sends, including one that is not part of the verified chain. An attacker who has a copy of the pinned certificate (certificates are public) can append it to his own chain. With no `roots`, the client then accepts his certificate. Use `pinned_certs`, which compares the leaf only.

`server_name` is sent as SNI (unless it is an IP literal) and is the name checked against the certificate. An empty name with `check_hostname = True` and `roots` set is refused.

## Server certificates

`cfg.add_certificate(chain_der, key, leaf)` takes the chain as DER (leaf first), the leaf's private key and the parsed leaf. Add several to serve several names: the server picks the one whose key the client can verify and whose names match the SNI, and falls back to the first usable one.

## Private keys

| Function | Input |
| --- | --- |
| `load_private_key_pem(data)` | the first `PRIVATE KEY` (PKCS#8, Ed25519 or P-256) or `EC PRIVATE KEY` (SEC1, P-256) block of a PEM file, as bytes |
| `ed25519_key(seed)` | a 32 byte seed |
| `p256_key(scalar)` | a 32 byte big-endian scalar |

RSA, P-384 and P-521 are not supported. `tigr-x509` can create Ed25519 certificates (`generate_local_tls_certificate`, `issue_certificate`); many clients, browsers among them, do not accept Ed25519 server certificates.

## Client certificates

On the server set `client_auth = True` and `client_roots`. On the client set `client_chain`, `client_key` and `has_client_cert = True`. After the handshake, `server.peer_certificates()` holds the client's chain as DER.

> **Warning:** a resumed connection does not ask for a client certificate, and the ticket does not record whether one was checked. A ticket issued by a server without `client_auth` is accepted by a server with `client_auth` that has the same `ticket_keys`. Give servers with different client requirements different ticket keys, or leave `ticket_keys` empty. On a resumed connection `peer_certificates()` is empty.

The client's certificate checks happen when the server reads them, after the client already reports a complete handshake, so check the server's side (or read from the connection) to know that the client was accepted.

## Example: client certificate

A server that requires a client certificate, in one process (Windows, because of `tigr-win32`). Both certificates are self-signed, so each is its own trust root.

```tigr
from tls import ClientConfig, ServerConfig, new_client, new_server, ed25519_key
from x509 import generate_local_tls_certificate, parse_certificate
from win32.random import random_bytes
from win32.clock import unix_millis

def main() -> None:
    now = unix_millis()
    start = now // 1000 - 3600
    server_cert = generate_local_tls_certificate(random_bytes(32), ["localhost"], start, 30)
    client_cert = generate_local_tls_certificate(random_bytes(32), ["device-1"], start, 30)

    server_cfg = ServerConfig()
    server_cfg.seed = random_bytes(48)
    server_cfg.now_ms = now
    server_cfg.add_certificate([server_cert.cert_der], ed25519_key(server_cert.seed), parse_certificate(server_cert.cert_der))
    server_cfg.client_auth = True
    server_cfg.client_roots = [parse_certificate(client_cert.cert_der)]

    client_cfg = ClientConfig("localhost")
    client_cfg.seed = random_bytes(48)
    client_cfg.now_ms = now
    client_cfg.roots = [parse_certificate(server_cert.cert_der)]
    client_cfg.client_chain = [client_cert.cert_der]
    client_cfg.client_key = ed25519_key(client_cert.seed)
    client_cfg.has_client_cert = True

    client = new_client(client_cfg)
    server = new_server(server_cfg)
    rounds = 0
    while rounds < 8:
        server.feed(client.take_output())
        client.feed(server.take_output())
        rounds = rounds + 1
    print("server handshake:", server.is_handshake_complete(), server.error_message())
    print("client certificates received:", len(server.peer_certificates()))

main()
```
