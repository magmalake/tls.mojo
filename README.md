# tls.mojo

[![Mojo Forge](https://img.shields.io/badge/Mojo_Forge-tls-0ea5e9)](https://prefix.dev/channels/mojo-forge/packages/tls) [![CI](https://github.com/magmalake/tls.mojo/actions/workflows/ci.yml/badge.svg)](https://github.com/magmalake/tls.mojo/actions/workflows/ci.yml)

Part of [**magmalake**](https://magmalake.org): data lake building blocks in Mojo.

**TLS 1.2 and 1.3 for Mojo, client and server.** It calls the OpenSSL library
directly from Mojo: there is no C or C++ layer to build, and no async runtime to
adopt. A session works on a socket you already have, or on bytes in memory, so
it fits an event loop, a thread or a plain blocking program.

> **Before you rely on it:** this is a young library that has not had an
> independent security review. It comes with no warranty. See
> [Legal](#legal) and [SECURITY.md](SECURITY.md).

## Install

From [Mojo Forge](https://forge.mojolang.org), in a pixi project:

```sh
pixi workspace channel add https://conda.modular.com/max https://forge.mojolang.org
pixi add "mojo==1.3.0" "https://forge.mojolang.org::tls"
```

It brings in `openssl` 3.5 or later (below 4) and its CA certificates, and
[libc](https://github.com/magmalake/libc.mojo), which declares the C socket
functions so that they don't clash with other libraries' declarations. It is
tested on macOS (Apple silicon) and Linux (x86-64).

## Use

A client on a connected socket `fd`:

```mojo
from tls import TlsConnector, TlsSession

var connector = TlsConnector(alpn=["http/1.1"])  # make one, reuse it
var tls = TlsSession(connector, "example.com", fd=fd)
_ = tls.handshake()                             # raises if the certificate is bad
_ = tls.write("GET / HTTP/1.0\r\n\r\n".as_bytes())
var buf = List[UInt8](length=16384, fill=0)
var n = tls.read(buf)                           # 0 at the end
```

[`examples/https_get.mojo`](examples/https_get.mojo) is a complete program:
`pixi run https-get example.com`.

A server:

```mojo
var acceptor = TlsAcceptor(cert_file="server.pem", key_file="server.key")
var tls = TlsSession(acceptor, fd=accepted_fd)
```

### Without blocking

`handshake`, `read`, `write` and `close` never wait by themselves. On a
non-blocking socket they return `TLS_WANT_READ` or `TLS_WANT_WRITE` when they
can't go on: wait for that on the descriptor, then make the same call again.
Keep calling `read` until it says `TLS_WANT_READ` before you wait, because
the session may hold data that the descriptor no longer shows.

### Without a socket

Leave out `fd`, and move the encrypted bytes yourself (io_uring, a proxy, a
test):

```mojo
var tls = TlsSession(connector, "example.com")
_ = tls.handshake()
send(tls.take_output())    # after every call, even one that raised
tls.feed(received)         # then call handshake() or read() again
```

Call `feed_eof()` when the peer closes the transport.

## API

| | |
|---|---|
| `TlsConnector(ca_file, verify, alpn, cert_file, key_file, min_version, allow_truncation)` | client settings, all optional |
| `TlsAcceptor(cert_file, key_file, alpn, client_ca_file, min_version, allow_truncation)` | server settings; `client_ca_file` makes client certificates required |
| `TlsSession(connector, host, fd=...)`, `TlsSession(acceptor, fd=...)` | one connection |
| `handshake()`, `read(buf)`, `write(data)`, `close()` | the connection |
| `feed(data)`, `feed_eof()`, `take_output()` | sessions without `fd` |
| `version()`, `cipher()`, `alpn()`, `server_name()` | what was agreed |

All settings are keyword arguments.

## What it does by default

- **Certificates are verified**, against OpenSSL's default CAs (`SSL_CERT_FILE`
  and `SSL_CERT_DIR` are honoured), and so is the host name or IP address. A
  client with no host name is an error. `verify=False` turns all of it off, and
  is for tests only.
- **TLS 1.2 is the minimum.** `min_version=TLS_1_3` raises it. SSL, TLS 1.0 and
  1.1 can't be enabled.
- **A connection that is cut off is an error**, not an end of file, so a
  shortened reply can't pass for a whole one. Some servers skip the closing
  message; `allow_truncation=True` accepts that, if your protocol has its own
  way to tell (such as `Content-Length`).

## What to know

- **Sockets:** `fd` must be a socket. The session never closes it. A peer that
  has gone away is an error, never a `SIGPIPE` that ends the program; on macOS
  the session sets `SO_NOSIGPIPE` on the socket for that.
- **Reading ahead:** a session takes what the socket has, usually up to 16.5 KB
  at a time and up to 66 KB during a large transfer. Don't read from the socket
  yourself while a session uses it.
- **Finding OpenSSL:** it is loaded from `$CONDA_PREFIX/lib`, next to the
  program, `../lib` from there, or where the dynamic linker looks, in that
  order. To ship a program outside its environment, put `libssl` and `libcrypto`
  next to it.
- **Threads:** connectors and acceptors can be shared. Use a session from one
  thread at a time.
- **Not included:** revocation checks (CRL, OCSP), choosing a certificate by
  server name, client session resumption, early data, QUIC, DTLS, encrypted
  private keys, and keys or certificates from memory.
- **Two libraries, one name:** [Mosaad-M/tls](https://github.com/Mosaad-M/tls),
  an unrelated TLS implementation in pure Mojo, is also imported as `tls`. A
  program can't use both.

## Develop

```sh
pixi run test                              # both test files
pixi run sh tests/fixtures/make_certs.sh   # new test certificates
```

## Legal

Licensed under the [Apache License 2.0](LICENSE), the license OpenSSL 3 uses.
As its sections 7 and 8 say, the software is provided "as is", **without
warranties or conditions of any kind**, and its contributors are **not liable
for damages** arising from its use. You are responsible for deciding whether it
is appropriate for you.

This is an independent project. It is **not affiliated with, endorsed by or
sponsored by the OpenSSL project**. "OpenSSL" is a trademark of its owner, used
here only to say which library this one calls. No OpenSSL code is included.

A number of nations restrict the use or export of cryptography. If you are
potentially subject to such restrictions, seek legal advice before using or
distributing this software.
