# Getting started

Install the module and its dependencies as described in the [README](../../README.md#install). The [quick start](../../README.md#quick-start) there is a complete program.

## The loop

The engine in `tls` has no socket. A `Connection` is a state machine that you feed with bytes:

1. Create it with `new_client(cfg)` or `new_server(cfg)`. A client's ClientHello is ready immediately.
2. Send whatever `take_output()` returns to the peer.
3. Give what you receive to `feed(data)`. It returns `False` once the connection has failed; `error_message()` says why, and the fatal alert for the peer is already in the output, so send it.
4. When `is_handshake_complete()` is `True`, call `write(data)` to queue plaintext and `read()` to get what arrived.
5. `close()` queues `close_notify`. `is_peer_closed()` tells you that the peer sent one.

Call `take_output()` after every `feed`, `write`, `close` and `key_update`. Data written before the handshake finishes is held (up to 1 MiB) and sent afterwards.

Bytes are a `list[int]` with values 0 to 255, both for ciphertext and for plaintext.

```mermaid
flowchart LR
    app[your program] -- write --> conn[Connection]
    conn -- read --> app
    conn -- take_output --> wire[any transport]
    wire -- feed --> conn
```

For TCP, [`tls_net`](sockets.md) runs this loop for you.

## Randomness and time

Tigr has no cryptographic random source and no clock in the language, so the caller supplies both.

| Field | Value |
| --- | --- |
| `ClientConfig.seed`, `ServerConfig.seed` | at least 32 bytes from a cryptographically secure source; without it the connection refuses to start |
| `ClientConfig.now_ms`, `ServerConfig.now_ms` | wall clock in Unix milliseconds, used for certificate validity and ticket age |

The connection copies `now_ms` when it is created. Update a long-lived one with `set_time(now_ms)`.

Use a fresh seed for every connection. The server copies its configuration's seed each time `new_server` runs, so set `cfg.seed` again before each new connection.

The examples in these pages take both from `tigr_win32` (`win32.random.random_bytes`, `win32.clock.unix_millis`). On Linux, read them from the operating system in your own code (`getrandom`).

## Next

- [Certificates and trust](certificates.md)
- [Sockets](sockets.md)
