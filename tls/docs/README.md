# tigr_tls documentation

- [Getting started](getting-started.md): the sans-IO loop, randomness and the clock.
- [Sockets](sockets.md): a TLS server and client with `tls_net`.
- [Certificates and trust](certificates.md): roots, pins, server certificates, private keys, client certificates.
- [Resumption and connection control](connection.md): session tickets, KeyUpdate, exporter, closing.
- [API reference](api.md): every public name of `tls` and `tls_net`.
- [Limits and security notes](limits.md): what is supported, what is not, and known weaknesses.
- [Platforms](platforms.md): what was run where.
- [Troubleshooting](troubleshooting.md): error messages and their causes.
- [Design and origin](architecture.md): why the module is built this way.
- [Tests and performance](testing.md): running the tests, interop programs, measurements.

The [module map](../MODULE_MAP.md) lists each source file and its public names.
