# Resumption and connection control

This program makes a connection, resumes it, compares exporter values and updates the keys. It runs in one process and uses `tigr_win32` (Windows).

```tigr
from tls import ClientConfig, ServerConfig, Connection, Session, new_client, new_server, ed25519_key
from x509 import generate_local_tls_certificate, parse_certificate
from sha2 import sha256
from win32.random import random_bytes
from win32.clock import unix_millis

def pump(a: Connection, b: Connection) -> None:
    rounds = 0
    while rounds < 8:
        b.feed(a.take_output())
        a.feed(b.take_output())
        rounds = rounds + 1

def client_config(cert_der: list[int], sessions: list[Session]) -> ClientConfig:
    cfg = ClientConfig("localhost")
    cfg.seed = random_bytes(48)
    cfg.now_ms = unix_millis()
    cfg.pinned_certs = [sha256(cert_der)]
    cfg.sessions = sessions
    return cfg

def main() -> None:
    now = unix_millis()
    cert = generate_local_tls_certificate(random_bytes(32), ["localhost"], now // 1000 - 3600, 30)

    server_cfg = ServerConfig()
    server_cfg.seed = random_bytes(48)
    server_cfg.now_ms = now
    server_cfg.add_certificate([cert.cert_der], ed25519_key(cert.seed), parse_certificate(cert.cert_der))
    server_cfg.ticket_keys = [random_bytes(32)]      # no ticket key, no tickets

    none: list[Session] = []
    client = new_client(client_config(cert.cert_der, none))
    server = new_server(server_cfg)
    pump(client, server)
    sessions = client.take_sessions()
    print("tickets:", len(sessions), "resumed:", client.did_resume())

    client = new_client(client_config(cert.cert_der, sessions))
    server_cfg.seed = random_bytes(48)               # a new seed for every connection
    server = new_server(server_cfg)
    pump(client, server)
    print("resumed:", client.did_resume(), server.did_resume())

    a = client.export_keying_material("EXPORTER-example", [], 32)
    b = server.export_keying_material("EXPORTER-example", [], 32)
    print("exporter values match:", a == b)

    client.key_update(True)                          # new keys in both directions
    pump(client, server)
    client.write([111, 107])
    server.feed(client.take_output())
    print("after KeyUpdate:", server.read())

main()
```

## Session resumption

- **Server:** set `ticket_keys` to a list of 32 byte secrets. The first key seals new tickets, all of them open tickets, so rotate by putting a new key in front. With no key the server sends no tickets. `tickets` (default 1) is how many are sent per connection, `ticket_lifetime_s` (default 7200) how long they are valid.
- **Client:** `take_sessions()` returns the `Session` objects received since the last call. Put them in `ClientConfig.sessions` of the next connection. A session is used only if its server name matches, its cipher suite is offered, it has not expired and the server certificate chain it came from passes the current `roots`, name check and pins. A session from a connection made with `insecure_skip_verify` is used only by another such configuration. If you store sessions yourself, keep `peer_chain` and `verified` too: without them the session is not offered.
- `did_resume()` tells whether it worked. A ticket that the server cannot use leads to a full handshake.

Tickets are stateless (sealed with ChaCha20-Poly1305) and use PSK with ephemeral Diffie-Hellman (`psk_dhe_ke`). There is no 0-RTT. Nothing stops a ticket from being used again within its lifetime. A `Session` holds a secret: protect it like a key.

See [client certificates](certificates.md#client-certificates) and [seeds](getting-started.md#randomness-and-time).

## KeyUpdate

`key_update(request_peer)` changes the sending keys, and with `request_peer = True` asks the peer to change its own. The connection also does it by itself after 2^22 records.

## Exporter

`export_keying_material(label, context, length)` returns the exporter of RFC 8446 section 7.5, after the handshake. Both sides get the same bytes for the same arguments.

## Closing and errors

`close()` queues `close_notify` and refuses further writes. A peer that sends a fatal alert makes `has_failed()` true and `received_alert()` returns the alert number (otherwise -1). `error_alert()` is the alert that ended the connection, ours or the peer's. `alert_name(n)` gives its name.
