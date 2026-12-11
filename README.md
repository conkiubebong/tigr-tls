# tigr-tls

TLS 1.3 (RFC 8446) for Tigr: a sans-IO client and server (record layer, handshake state machines, key schedule, alerts, key updates, session tickets and PSK resumption), certificate chain verification through `tigr-x509` with a supplied trust store or pinned certificates, and a thin blocking socket adapter over `tigr-net`.

Imports: `tls` (the engine) and `tls_net` (sockets). The engine has no socket, no clock and no randomness of its own: you feed it received bytes, send what it returns, and give it a seed and the time.

## Install

`daomai install` installs one module; install what `tigr-tls` is built on first, in this order:

```sh
daomai install tigr-bytesutil-0.1.5
daomai install tigr-sha256
daomai install tigr-hmac
daomai install tigr-aead
daomai install tigr-x25519
daomai install tigr-p256
daomai install tigr-ed25519
daomai install tigr-asn1
daomai install tigr-x509
daomai install tigr-net        # only for tls_net
daomai install tigr-tls
```

Build natively (`daomai build --release`): under `daomai run` the cryptography is far too slow.

Targets: **windows-x64 verified.** linux-x64 passes every test (unit tests and the Go and rustls interop matrix) when `tigr-ed25519` is patched as described under [Limits](#limits); the released `tigr-ed25519` 0.1.7 does not build for Linux, so the module is not listed as verified there until that is fixed.

## Use

The engine, two connections in one process (`examples/loopback.tg`):

```python
from tls import ClientConfig, ServerConfig, new_client, new_server, load_private_key_pem

client_cfg = ClientConfig("localhost")
client_cfg.seed = secure_random(48)          # at least 32 bytes from the operating system
client_cfg.now_ms = unix_time_ms             # Unix milliseconds: certificates and tickets use it
client_cfg.roots = trusted_roots             # list[x509.Certificate]
client_cfg.alpn = ["h2", "http/1.1"]
client = new_client(client_cfg)

server_cfg = ServerConfig()
server_cfg.seed = secure_random(48)
server_cfg.now_ms = unix_time_ms
server_cfg.add_certificate(chain_der, load_private_key_pem(key_pem_bytes), leaf_certificate)
server = new_server(server_cfg)

while not client.is_handshake_complete():
    server.feed(client.take_output())        # feed returns False once the connection failed
    client.feed(server.take_output())
client.write([104, 105])                     # plaintext in ...
server.feed(client.take_output())            # ... ciphertext over any transport
data = server.read()                         # ... plaintext out
```

Over a socket, `tls_net` runs that loop for you and mirrors the `tigr_net.Conn` contract (ints, `>= 0` success, `< 0` is `-NET_E_*`; `-TLS_E_FAILED` for protocol failures with `error_text()`):

```python
from tigr_net import listen
from tls import ClientConfig
from tls_net import tls_dial, tls_accept

cfg = ClientConfig("example.org")
cfg.seed = secure_random(48)
cfg.now_ms = unix_ms()
cfg.roots = roots
t = tls_dial("example.org:443", cfg, 5000)   # connect and handshake, 5000 ms deadline per step
if t.err < 0:
    print(t.error_text())                    # e.g. "certificate verification failed: ... unknown authority"
else:
    t.write_text("hello")
    n = t.read(buf, 0, 4096)                 # 0 only after the peer's close_notify
    t.close_and_wait(3000)                   # close_notify both ways, then the socket
```

A Linux program that imports `tigr_net` needs the one-line `tigr_net_sys.tg` described in tigr-net.

## Capabilities

| Area | What is supported |
| --- | --- |
| Protocol | TLS 1.3 only, client and server. Records fragmented to 2^14, handshake messages reassembled across records, middlebox compatibility mode (`legacy_session_id`, dummy ChangeCipherSpec), HelloRetryRequest (both roles, cookies accepted from servers), post-handshake KeyUpdate (both directions, automatic after 2^22 records), NewSessionTicket, close_notify and all alerts, RFC 8446 section 7.5 exporter |
| Cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` (default preference: ChaCha20 first, because it is three times faster than AES-GCM in Tigr; the server follows its own order, or the client's with `honor_client_suite_order`) |
| Key exchange | X25519 and secp256r1 (`ClientConfig.groups`, `ServerConfig.groups`); the client offers a key share for its first group and retries after a HelloRetryRequest |
| Signatures | `ed25519` (0x0807) and `ecdsa_secp256r1_sha256` (0x0403) in CertificateVerify, for server and client certificates. No RSA: Tigr has no RSA module |
| Certificates | Chains verified by `tigr-x509` (validity, CA flags, path length, name constraints, extended key usage, host name or IP against the SANs); every signature is checked: Ed25519 by x509, ECDSA P-256 (SHA-256 and SHA-384) by `tigr-p256` inside `tigr-tls`. Supplied trust store (`roots`), pinned leaf certificates (`pinned_certs`, SHA-256 of the DER) and pinned public keys (`pinned_spki`), or both; with neither a root nor a pin the client refuses (it fails closed). `check_hostname`, `insecure_skip_verify` (tests only) |
| Server name and ALPN | SNI sent by the client unless the name is an IP literal; the server picks the certificate by SNI among several; ALPN on both sides (`no_application_protocol` when nothing matches) |
| Resumption | Server: stateless tickets sealed with ChaCha20-Poly1305 under `ticket_keys` (first key seals, all keys open), lifetime check, binder check. Client: `take_sessions()` returns the `Session` objects of received tickets; give them to `ClientConfig.sessions` for the next connection. PSK with ephemeral Diffie-Hellman only (`psk_dhe_ke`) |
| Client authentication | Server: `client_auth` with `client_roots`; client: `client_chain`, `client_key` |
| Private keys | `load_private_key_pem` reads PKCS#8 (Ed25519, P-256) and SEC1 `EC PRIVATE KEY`; `ed25519_key(seed)`, `p256_key(scalar)` |

### API (what you touch)

- `ClientConfig(server_name)`: `seed`, `now_ms`, `roots`, `pinned_certs`, `pinned_spki`, `alpn`, `suites`, `groups`, `sessions`, `client_chain`, `client_key`, `has_client_cert`, `check_hostname`, `insecure_skip_verify`.
- `ServerConfig()`: `seed`, `now_ms`, `add_certificate(chain_der, key, leaf)`, `alpn`, `suites`, `groups`, `ticket_keys`, `tickets`, `ticket_lifetime_s`, `client_auth`, `client_roots`, `honor_client_suite_order`.
- `new_client(cfg)`, `new_server(cfg)` return a `Connection`: `feed(bytes) -> bool`, `take_output()`, `write(bytes)`, `read()`, `close()`, `key_update(request_peer)`, `set_time(now_ms)`, `is_handshake_complete()`, `has_failed()`, `error_message()`, `error_alert()` (alert we sent), `received_alert()` (fatal alert received, or -1), `is_peer_closed()`, `alpn_protocol()`, `cipher_suite()`, `cipher_suite_name()`, `key_exchange_group()`, `did_resume()`, `server_name()`, `peer_certificates()` (DER), `take_sessions()`, `export_keying_material(label, context, length)`.
- `TlsError(alert, msg)` is raised for configuration errors and by `write` after a failure; protocol errors never raise out of `feed`: the connection fails, the fatal alert is queued in the output, and `feed` returns `False` from then on.

## Design

Why these choices, compared with the two libraries this port is modelled on:

- **Sans-IO, like rustls' `ConnectionCommon`** (and unlike Go's `crypto/tls`, which owns a `net.Conn`). Tigr has no threads and no async, so a state machine fed with bytes is the portable core; sockets are one 200 line adapter. The same engine runs over a socket, an in-memory pipe, a WebSocket or a test harness, and every RFC 8448 record is replayed through the public `feed` and `take_output`.
- **The caller supplies randomness and time.** Tigr has no cryptographic random source and no clock in the language. `seed` feeds an HMAC-SHA256 counter generator that replaces its key after every request (`Entropy`); an unseeded connection refuses to start. The clock is `now_ms`.
- **One `Connection` class for both roles**, with the two handshakes in separate files (`_client.tg`, `_server.tg`). Tigr classes are not used for dispatch: the Linux back end rejects virtual calls.
- **Handshake messages are kept as transcript bytes**, and hashes are computed when needed. The hash is unknown until the ServerHello selects the suite, and a HelloRetryRequest replaces the first ClientHello by its hash (`message_hash`); with bytes this needs no special state.
- **Fail closed.** No trust anchors and no pins: handshake refused. TLS 1.2 or lower: refused, with the `DOWNGRD` sentinel recognised (`illegal_parameter`). A TCP end of stream without close_notify is an error in the adapter. Every parse goes through a bounds-checked `Reader` (a list index out of range is an uncatchable trap in Tigr).
- **Three dependencies are used the way their authors documented**: AEAD through `new_aead`, HKDF and HMAC through `tigr-hmac`, ECDH and ECDSA through `tigr-p256` (deterministic signing, RFC 6979, so signing needs no entropy).
- **Test hooks are explicit.** `test_client_hello`, `test_signature`, `test_extra_ee`, `test_ticket` and `scripted_entropy` exist so the RFC 8448 traces (which use an RSA certificate Tigr cannot sign) can be replayed byte for byte. They are documented as test only.

## Verification

Run everything:

```sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1                         # Windows x64, unit tests
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1 -Interop               # plus the live interop matrix
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1 -Target linux-x64 -Interop   # WSL Debian
```

The first run installs the released dependencies into `work/env` (`daomai install`). The tests need Go once, to generate throwaway test certificates (`work/fixtures`, never committed). The interop run also needs the Go and rustls programs built, see "Interop programs" below.

| Test | What it proves | Result (Windows x64, native; Linux x64 in WSL Debian: same counts) |
| --- | --- | --- |
| `tests/test_rfc8448.tg` | RFC 8448 sections 3 (simple 1-RTT), 5 (HelloRetryRequest) and 7 (compatibility mode): the client and the server each produce every record of the trace byte for byte (ClientHello, ServerHello or HelloRetryRequest, the encrypted flight, Finished, NewSessionTicket, application data, alerts) and derive the same handshake, application and resumption secrets; section 4's PSK binder and early secret | 78 checks |
| `tests/test_handshake.tg` | In-process handshakes over Go-made certificates: Ed25519 and P-256 leaves, three level chains, P-256 leaf under an Ed25519 root and the reverse, IP literal host; failures (expired, wrong host, untrusted root, wrong root type) with the right alert | 52 checks |
| `tests/test_protocol.tg` | All suites by all groups with 40 kB of data, no common suite, ALPN match, mismatch and absence, HelloRetryRequest, pinning (leaf, public key, wrong pin), fail closed, insecure mode, SNI certificate selection, resumption (tickets, unknown ticket, expired ticket, resumption through a HelloRetryRequest), KeyUpdate by hand and automatic, close_notify, client authentication (accepted, missing, untrusted), exporter, one byte at a time, and ~20 kinds of hostile input (HTTP to a TLS port, oversized records, flipped ciphertext, replayed record, early application data, unknown content type, TLS 1.2 hello, downgrade sentinel, fatal alert) | 85 checks |
| `tests/test_fuzz.tg` | Every byte of a ClientHello mutated, every truncation, every byte of a ServerHello mutated, 600 random garbage buffers to both roles, every byte of a certificate mutated through parse and chain verification: no trap, never an accepted handshake | 912 checks |
| `tests/interop/run_interop.ps1` | Live loopback, Tigr against Go `crypto/tls` (Go 1.27.4) and rustls 0.23.49, both directions, 105 cases per platform: see below | 105 cases |

### Live interop (loopback, Windows x64 and Linux x64 in WSL Debian, 105 cases each, all pass)

Tigr client against a Go server and a rustls server, and a Go client and a rustls client against the Tigr server:

- certificates: P-256, Ed25519, three level chains of both, a P-256 leaf under an Ed25519 root and an Ed25519 leaf under a P-256 root;
- each of the three suites; X25519 and P-256 key exchange; HelloRetryRequest in both roles (rustls' default hybrid group also forces one);
- ALPN `h2`; 300000 bytes echoed in both directions; KeyUpdate requested by Tigr; session resumption (second connection resumed, checked on both ends); client certificates (Tigr as client, Tigr as server);
- failures the client must refuse: expired, wrong host name, untrusted root (P-256 and Ed25519), wrong pin, TLS 1.2 only server; failures the Tigr server must refuse: TLS 1.2 only client, no client certificate, untrusted server certificate seen from the other side;
- hostile peers (`tests/interop/go/evil`): a fake server that answers with a TLS 1.2 ServerHello carrying the `DOWNGRD` sentinel (the Tigr client sends `illegal_parameter`), without it (`protocol_version`), HTTP text, an oversized record header (`record_overflow`), a 16 MB handshake message, garbage, a fatal alert, an immediate close; raw clients that send garbage, an HTTP request, an oversized record, a TLS 1.2 ClientHello, an unknown record type, Finished first, a 16 MB handshake message, an empty handshake record, early application data and a truncated ClientHello (the server's alert byte is checked in each case); and a relay that flips one bit in the server flight, in server application data, in the client Finished and in client application data (the corruption is always detected).

### Interop programs

```sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/interop/build.ps1 [-Target linux-x64]      # tigr_client, tigr_server
cd tests/interop/go   && go build -o ../../../work/bin/go/gotls_server.exe ./server   # also ./client ./evil ./bench, GOOS=linux for WSL
cd tests/interop/rust && cargo build --release                                         # rtls_server, rtls_client, rtls_bench (copy into work/bin/rust)
```

`tests/golden/extract_rfc8448.ps1` rebuilds `tests/vectors/rfc8448.txt` from the RFC text; `tests/interop/go/gencerts` writes the throwaway test certificates and keys to `work/fixtures` (`run_tests.ps1` runs it once; it needs Go; the keys protect nothing and are never committed).

## Performance

`tests/bench_tls.tg` (`tests/interop/build.ps1 -Source tests/bench_tls.tg`), native release build, DaoMai 0.2.4, both ends in one process, so every number is client plus server work. Reference rows come from `tests/interop/go/bench` (Go 1.27.4 `crypto/tls`) and `tests/interop/rust` `rtls_bench` (rustls 0.23.49, ring), same machine, in-memory transport.

| Measure | tigr-tls Windows x64 | tigr-tls Linux x64 (WSL) | Go crypto/tls | rustls |
| --- | --- | --- | --- | --- |
| Full handshake, P-256 certificate, X25519, ChaCha20-Poly1305 | 264 ms | 177 ms | 1.04 ms (default suite) | 2.5 ms |
| Full handshake, P-256 certificate, X25519, AES-128-GCM | 265 ms | 187 ms | | 2.5 ms |
| Full handshake, P-256 certificate, P-256 key exchange | 395 ms | 286 ms | | |
| Full handshake, Ed25519 certificate | 139 ms | 135 ms | | |
| Full handshake, P-256 certificate, one intermediate | 345 ms | 222 ms | | |
| Resumed handshake (PSK with X25519) | 79 ms | 54 ms | | |
| Records, ChaCha20-Poly1305, seal + open, 16 KiB records | 5.8 MB/s | 4.1 MB/s | | 558 MB/s |
| Records, AES-128-GCM | 2.5 MB/s | 2.3 MB/s | 662 MB/s | 849 MB/s |
| Records, AES-256-GCM | 2.4 MB/s | 1.8 MB/s | | 764 MB/s |
| The AEAD alone (ChaCha20-Poly1305 / AES-256-GCM), same records | 8.4 / 3.2 MB/s | 6.5 / 2.7 MB/s | | |

Where the time goes: a P-256 handshake spends about 160 ms in the client's two ECDSA verifications (chain link and CertificateVerify, tigr-p256 verify is 79 ms), about 40 ms in the server's signature and about 30 ms in the four X25519 operations; an Ed25519 certificate is cheaper because tigr-ed25519 verifies faster than tigr-p256 here. Record throughput is the AEAD of `tigr-aead` (Tigr has no vector instructions or carry-less multiply) minus about 30 percent for copies in the record layer; `list.extend` is ten times slower than a slice in DaoMai 0.2.4, so the record layer copies with loops (see `compiler-gaps-tls.md` of the coordination repository). The numbers are two orders of magnitude below native libraries; they are fine for a phone gateway that holds a few connections and resumes them, and not for bulk transfer.

## Limits

- **TLS 1.3 only**, no TLS 1.2 fallback (a deliberate choice: no downgrade surface).
- **No RSA.** Servers whose certificate or CertificateVerify is RSA (`rsa_pss_rsae_*`) cannot be verified; the client does not offer those schemes. Most public web chains still include RSA, so the module is for private PKI, pinned services and ECDSA/Ed25519 chains until an RSA module exists. P-384 and P-521 certificates are not supported either.
- **Signature verification of certificate chains is split.** `tigr-x509` 0.1.0 verifies only Ed25519 links; `tigr-tls` runs `verify_chain` with `allow_unverified_signatures`, then checks every signature of the chosen path itself (Ed25519 by x509, ECDSA P-256 by tigr-p256) and fails if any link is bad or unsupported. The caveat: x509 chooses the path before the ECDSA signatures are checked, so a deliberately ambiguous set of intermediates (same subject, only one validly signed) can make a valid chain fail. It never accepts a bad signature.
- **No 0-RTT (early data)**, no post-handshake client authentication, no `record_size_limit`, certificate compression, OCSP stapling or Signed Certificate Timestamps, no Encrypted ClientHello, no post-quantum hybrid groups (rustls offers one first, which costs a HelloRetryRequest round trip). Tickets carry no `early_data` extension. No protection against ticket replay beyond the lifetime check (irrelevant without 0-RTT). Tickets use PSK with Diffie-Hellman only.
- **Constant time.** The record and handshake logic branch on public data only. The primitives underneath have the properties and limits documented in tigr-aead (AES indexes a table by secret bytes), tigr-p256 and tigr-x25519; nothing here makes them better, and none of it was measured on hardware.
- **Linux.** `tigr-ed25519` 0.1.7 does not build for linux-x64 (DaoMai 0.2.4 rejects `u64` rotate, shift right and division in its SHA-512). The Linux results above come from a local copy where `ed25519_impl/hash/sha512.tg` is replaced by `sha2.sha512` (`tests/deps.ps1` does that in `work/env-linux`, never in the installed module). The three line fix in the module itself is in `compiler-gaps-tls.md`. Android and macOS were not tried.
- The adapter is blocking and single connection; for many connections drive `Connection` yourself with `tigr_net.Poller` (the engine is non-blocking by construction).
- Memory: secrets are ordinary lists and are not wiped.

## What tigr-x509 still needs for this module

1. ECDSA (P-256, SHA-256 and SHA-384) signature verification in `check_signature`, using `tigr-p256`, so `verify_chain` can pick paths by signature and `allow_unverified_signatures` is no longer needed (see Limits).
2. Issuing ECDSA P-256 certificates and writing their PKCS#8 keys (`generate_local_tls_certificate` and `issue_certificate` are Ed25519 only). Browsers and many clients reject Ed25519-only server certificates, so a gateway with a self-signed certificate needs P-256 here. `tigr-tls` already reads P-256 PKCS#8 and SEC1 keys and signs with them.
3. Checking that an EC public key lies on the curve at parse time (`tigr-p256.parse_public_key` does it).
4. Later: an RSA module (PKCS#1 v1.5 and PSS) and P-384, for public web PKI.

## Origin

Implemented from the specifications: RFC 8446 (TLS 1.3), RFC 8448 (example traces, used as test vectors: the hex data in `tests/vectors/rfc8448.txt` is extracted from the RFC text by `tests/golden/extract_rfc8448.ps1`), RFC 7748, RFC 8032, RFC 6979 and RFC 5869 through the dependencies. The design follows rustls (https://github.com/rustls/rustls, version 0.23.49, Apache-2.0 OR ISC OR MIT) for the sans-IO shape and Go `crypto/tls` (https://go.dev, Go 1.27.4, BSD-3-Clause) for the behaviours worth matching (alert choices, downgrade handling, ticket handling); both were used as live test oracles and their documented behaviour studied, and no code was copied or translated from either. Written from the RFCs; there is nothing under `LICENSE-UPSTREAM`.

## Licenses

- [LICENSE-MIT](LICENSE-MIT)
- [LICENSE-APACHE](LICENSE-APACHE)