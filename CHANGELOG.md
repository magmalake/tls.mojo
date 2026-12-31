# Changelog

## 0.1.1 (2026-12-30)

- `ignore_sigpipe()` declares `signal` as libc.mojo does. A program that called
  both it and `libc.signal` didn't build.

## 0.1.0 (2026-12-30)

First version: `TlsConnector`, `TlsAcceptor` and `TlsSession`, over a file
descriptor or bytes in memory; certificate and host verification, ALPN, SNI,
client certificates, TLS 1.2 and 1.3.
