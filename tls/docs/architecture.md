# Design and origin

## Design

- **Sans-IO, like rustls' `ConnectionCommon`** (and unlike Go's `crypto/tls`, which owns a `net.Conn`). Tigr has no threads and no async, so a state machine fed with bytes is the portable core; sockets are one adapter of about 200 lines. The same engine runs over a socket, an in-memory pipe, a WebSocket or a test harness, and the RFC 8448 records are replayed through the public `feed` and `take_output`.
- **The caller supplies randomness and time.** `seed` feeds an HMAC-SHA256 counter generator that replaces its key after every request (`Entropy`); an unseeded connection refuses to start. The clock is `now_ms`.
- **One `Connection` class for both roles**, with the two handshakes in separate files (`_client.tg`, `_server.tg`). Tigr classes are not used for dispatch: the Linux back end rejected virtual calls.
- **Handshake messages are kept as transcript bytes**, and hashes are computed when needed. The hash is unknown until the ServerHello selects the suite, and a HelloRetryRequest replaces the first ClientHello by its hash (`message_hash`); with bytes this needs no special state.
- **Fail closed.** No trust anchors and no pins: handshake refused. TLS 1.2 or lower: refused, with the `DOWNGRD` sentinel recognised (`illegal_parameter`). A TCP end of stream without close_notify is an error in the adapter. Every parse goes through a bounds-checked `Reader` (a list index out of range is an uncatchable trap in Tigr).
- **Dependencies are used as their authors documented**: AEAD through `new_aead`, HKDF and HMAC through `tigr-hmac`, ECDH and ECDSA through `tigr-p256` (deterministic signing, RFC 6979, so signing needs no entropy).
- **Test hooks are explicit.** `test_client_hello`, `test_signature`, `test_extra_ee`, `test_ticket` and `scripted_entropy` exist so the RFC 8448 traces (which use an RSA certificate Tigr cannot sign) can be replayed byte for byte.

The file layout is in the [module map](../MODULE_MAP.md).

## Origin

Implemented from the specifications: RFC 8446 (TLS 1.3), RFC 8448 (example traces, used as test vectors: `tests/vectors/rfc8448.txt` is extracted from the RFC text by `tests/golden/extract_rfc8448.ps1`), RFC 7748, RFC 8032, RFC 6979 and RFC 5869 through the dependencies. The design follows [rustls](https://github.com/rustls/rustls) (version 0.23.49, Apache-2.0 OR ISC OR MIT) for the sans-IO shape and [Go](https://go.dev) `crypto/tls` (Go 1.27.4, BSD-3-Clause) for the behaviours worth matching (alert choices, downgrade handling, ticket handling). Both were used as live test oracles and their documented behaviour studied; no code was copied or translated from either. There is nothing under `LICENSE-UPSTREAM`.
