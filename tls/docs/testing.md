# Tests and performance

## Running the tests

From the repository root:

```sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1                         # Windows x64, unit tests
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1 -Interop               # plus the live interop matrix
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1 -Target linux-x64 -Interop   # WSL Debian
```

The first run installs the released dependencies into `work/env` (`daomai install`); `tigr_x509`, `tigr_rsa` and `tigr_p384` must be checked out next to this repository. The tests need Go once, to generate throwaway test certificates (`work/fixtures`, never committed). The interop run also needs the Go and rustls programs built, see below. Pass `-Daomai <path>` when `daomai` is not on `PATH`.

| Test | What it covers | Result (Windows x64 and Linux x64) |
| --- | --- | --- |
| `tests/test_rfc8448.tg` | RFC 8448 sections 3 (simple 1-RTT), 5 (HelloRetryRequest) and 7 (compatibility mode): client and server each produce every record of the trace byte for byte and derive the same secrets; the PSK binder and early secret of section 4 | 78 checks |
| `tests/test_handshake.tg` | In-process handshakes over Go-made certificates: Ed25519 and P-256 leaves, three level chains, mixed chains, IP literal host; expired, wrong host, untrusted and wrong type of root, with the right alert | 52 checks |
| `tests/test_protocol.tg` | Suites by groups with 40 kB of data, ALPN, HelloRetryRequest, pinning (verified path only), fail closed, insecure mode, SNI selection, resumption (with client authentication and the client's trust settings), KeyUpdate, close_notify, client authentication, exporter, one byte at a time, hostile input, reused server seed | 119 checks |
| `tests/test_webpki.tg` | RSA and P-384 issuers (wrong host, expired, bad signature, untrusted root), RSA-PSS and P-384 CertificateVerify signatures with their rejections, the system root fallback and when it is refused | 51 checks |
| `tests/test_fuzz.tg` | Mutated and truncated ClientHello, mutated ServerHello, random garbage to both roles, mutated certificates: no trap, never an accepted handshake | 926 checks |
| `tests/interop/run_interop.ps1` | Live loopback against Go `crypto/tls` (Go 1.27.4) and rustls 0.23.49, both directions | 105 cases |

The tests do not cover the remaining [security notes](limits.md#security-notes).

## Public servers

`tests/live/sites.tg` connects to public HTTPS servers with the default settings and then checks that wrong expectations fail (wrong name, a clock 20 years ahead, an unrelated root). It needs the network, so `run_tests.ps1` does not run it. Build it with `tests/interop/os_windows` (or `os_linux`) and `tests/interop` on the path; `@tigr HOST...` checks other hosts.

## Compiler note

DaoMai 0.2.11 miscompiles indexing a temporary list (`f()[0]` of a `list[list[int]]` traps with "use after free"); 0.2.7 does not. The tests keep such results in a variable. With `--mem-debug`, `test_protocol` built by 0.2.11 also traps (`unique value has other owners`), including with the sources from before the public web work; 0.2.7 does not.

## Interop matrix

Tigr client against a Go server and a rustls server, and a Go client and a rustls client against the Tigr server:

- certificates: P-256, Ed25519, three level chains of both, a P-256 leaf under an Ed25519 root and the reverse;
- each of the three suites, X25519 and P-256 key exchange, HelloRetryRequest in both roles;
- ALPN `h2`, 300000 bytes echoed, KeyUpdate requested by Tigr, session resumption, client certificates;
- refusals: expired, wrong host name, untrusted root, wrong pin, TLS 1.2 only peers, missing client certificate;
- hostile peers (`tests/interop/go/evil`): a TLS 1.2 ServerHello with and without the `DOWNGRD` sentinel, HTTP text, oversized records, a 16 MB handshake message, garbage, alerts, early close, malformed client messages (the alert byte is checked), and a relay that flips one bit in either direction.

## Interop programs

```sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/interop/build.ps1 [-Target linux-x64]      # tigr_client, tigr_server
cd tests/interop/go   && go build -o ../../../work/bin/go/gotls_server.exe ./server   # also ./client ./evil ./bench, GOOS=linux for WSL
cd tests/interop/rust && cargo build --release                                         # rtls_server, rtls_client, rtls_bench (copy into work/bin/rust)
```

`tests/golden/extract_rfc8448.ps1` rebuilds `tests/vectors/rfc8448.txt` from the RFC text. `tests/interop/go/gencerts` writes the throwaway certificates and keys; `run_tests.ps1` runs it once.

`tests/examples/loopback.tg` is a small client and server that uses the fixture certificates.

## Performance

`tests/benchmarks/bench_tls.tg`, built with `tests/interop/build.ps1 -Source tests/benchmarks/bench_tls.tg`. The numbers below were recorded with a native release build of DaoMai 0.2.4, both ends in one process, so each is client plus server work. Reference rows come from `tests/interop/go/bench` (Go 1.27.4) and `rtls_bench` (rustls 0.23.49, ring) on the same machine with an in-memory transport.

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

Where the time went in that measurement: a P-256 handshake spent about 160 ms in the client's two ECDSA verifications (`tigr-p256` verify was 79 ms), about 40 ms in the server's signature and about 30 ms in the four X25519 operations; an Ed25519 certificate is cheaper because `tigr-ed25519` verifies faster than `tigr-p256`. Record throughput is that of the `tigr-aead` AEAD (no vector instructions or carry-less multiply in Tigr) minus about 30 percent for copies in the record layer. `list.extend` was ten times slower than a slice in DaoMai 0.2.4, so the record layer copies with loops. These speeds suit a gateway that holds a few connections and resumes them, not bulk transfer.
