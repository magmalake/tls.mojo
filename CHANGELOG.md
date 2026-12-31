# Changelog

## 0.2.3 (2026-12-31)

- OpenSSL is also looked for next to the program and in `../lib` from there,
  after `$CONDA_PREFIX/lib` and before the dynamic linker's own search. A
  program shipped together with its libraries didn't find them, or used the
  system's.

## 0.2.2 (2026-12-31)

- Less overhead for each message sent over a socket: it goes out from a buffer
  that OpenSSL doesn't zero every time. Round trips of 4 KB and 16 KB had become
  slower with 0.2.1 than with OpenSSL's own socket calls; this wins back about
  half of that, and large transfers are faster too.

## 0.2.1 (2026-12-30)

- After a `write` fails because the peer stopped receiving, `read` still returns
  what it sent before. It raised "read after an earlier failure", which hid a
  server's early answer to a large upload.
- `write` takes up to 64 KB in one call and sends it with one system call. It
  made one for each 16 KB, which was slower.
- Faster reads: large ones go to OpenSSL without a copy, up to 66 KB at a time
  once data arrives that fast, and small ones take fewer OpenSSL calls.

## 0.2.0 (2026-12-30)

- Removed `ignore_sigpipe()`: it is no longer needed. A session with `fd` sends
  and receives itself, so a peer that has gone away is an error, whatever the
  program does with `SIGPIPE`. `fd` must now be a socket, and a session reads
  ahead from it.
- New dependency: libc, for the declarations of the C socket functions.
- Calling `close()` again after it returned 0 does nothing.

## 0.1.1 (2026-12-30)

- `ignore_sigpipe()` declares `signal` as libc.mojo does. A program that called
  both it and `libc.signal` didn't build.

## 0.1.0 (2026-12-30)

First version: `TlsConnector`, `TlsAcceptor` and `TlsSession`, over a file
descriptor or bytes in memory; certificate and host verification, ALPN, SNI,
client certificates, TLS 1.2 and 1.3.
