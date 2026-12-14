# Platforms

| Platform | What was run |
| --- | --- |
| Windows x64 (native) | unit tests and the interop matrix against Go and rustls, all pass |
| Linux x64 (WSL Debian) | unit tests and the interop matrix, all pass, see below |
| macOS, Android | not tried |

`update.json` lists `windows-x64` as the only verified target.

## Linux

- With DaoMai 0.2.7, the unit tests pass with the released `tigr-ed25519` 0.1.7.
- DaoMai 0.2.4 could not build `tigr-ed25519` 0.1.7 for linux-x64 (it rejected `u64` rotate, shift right and division in SHA-512). For that reason `tests/deps.ps1` replaces the SHA-512 of the local test copy in `work/env-linux` with `sha2.sha512`. The interop matrix on Linux runs with this replacement.
- A program that imports `tigr_net` (so `tls_net`) needs the one-line `tigr_net_sys.tg` described in `tigr-net`.

The Windows examples in these pages use `tigr-win32` for randomness and time. On Linux, supply your own.
