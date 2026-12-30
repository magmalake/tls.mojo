"""TLS 1.2 and 1.3, client and server, over the OpenSSL library.

- `TlsConnector`: client settings (trusted CAs, ALPN, client certificate).
- `TlsAcceptor`: server settings (certificate and key, ALPN, client CAs).
- `TlsSession`: one connection, over a file descriptor or bytes in memory.
"""

from .context import TLS_1_2, TLS_1_3, TlsAcceptor, TlsConnector
from .session import TLS_WANT_READ, TLS_WANT_WRITE, TlsSession, ignore_sigpipe
