"""One TLS connection: `TlsSession`."""

from std.ffi import c_int, external_call
from std.memory import ArcPointer, Pointer

from . import _openssl as ossl
from ._openssl import c_string
from .context import Context, TlsAcceptor, TlsConnector

comptime TLS_WANT_READ: Int = -1
"""More bytes are needed from the peer: wait for the file descriptor to be
readable, or `feed` the session."""

comptime TLS_WANT_WRITE: Int = -2
"""The file descriptor's send buffer is full: wait for it to be writable."""

comptime _MAX_IO = 1 << 30
"""OpenSSL takes lengths as a C int."""


def ignore_sigpipe():
    """Make writing to a closed socket an error instead of a fatal signal.

    OpenSSL writes to sockets with `write(2)`, which sends the process
    `SIGPIPE` when the peer is gone, and that ends it by default. This changes
    the setting for the whole process, so it is yours to call, once, at the
    start. Sessions that work in memory don't need it.
    """
    comptime SIGPIPE: c_int = 13
    # SIG_IGN is the address 1. It is passed as a function pointer because a
    # program can declare `signal` only one way, and that is how libc.mojo does.
    var ignore = 1
    _ = external_call["signal", Int](
        SIGPIPE,
        Pointer(to=ignore).unsafe_bitcast[
            def(c_int) thin abi("C") -> None
        ]()[],
    )


struct TlsSession(Movable):
    """One TLS connection, over a file descriptor or over bytes in memory.

    The session does no waiting, so it fits any event loop, thread or blocking
    socket. Each call either makes progress or returns `TLS_WANT_READ` or
    `TLS_WANT_WRITE`; do what it asks, then make the same call again.

    - **File descriptor** (`fd=`): OpenSSL reads and writes the socket. The
      session borrows the descriptor and never closes it. Call
      `ignore_sigpipe` when your program starts: without it, a peer that goes
      away can end the program, during a read as well as a write.
    - **Memory** (no `fd`): you move the bytes. Pass what you receive to
      `feed`, and send what `take_output` returns after every call, including
      calls that raise, because the alert that tells the peer why is in there.

    OpenSSL can hold decrypted bytes that the descriptor no longer reports as
    readable, so call `read` until it returns `TLS_WANT_READ` before waiting.

    Use a session from one thread at a time.
    """

    var _ctx: ArcPointer[Context]
    var _ssl: Int
    var _rbio: Int
    var _wbio: Int
    """The memory buffers, owned by `_ssl`; 0 when it uses a descriptor."""
    var _done: Bool
    var _failed: Bool
    """After a fatal error OpenSSL allows no more calls on the connection."""

    def __init__(
        out self,
        connector: TlsConnector,
        host: String,
        *,
        fd: Optional[Int] = None,
    ) raises:
        """Start a client session.

        Args:
            connector: The client settings.
            host: The server's DNS name or IP address. The certificate must
                be valid for it. A DNS name is also sent to the server (SNI).
            fd: A connected stream socket; leave out to move the bytes
                yourself.

        Raises:
            If `host` is empty while the connector verifies certificates.
        """
        if host.byte_length() == 0 and connector._ctx[].verify:
            raise Error("tls: a host name is needed to verify the server")
        for b in host.as_bytes():
            if b == 0:
                raise Error("tls: the host name contains a NUL byte")
        self = Self(connector._ctx, fd)
        ref lib = self._ctx[].lib
        lib.SSL_set_connect_state(self._ssl)
        if host.byte_length() == 0:
            return
        lib.ERR_clear_error()
        var name = host
        var p = Int(name.as_c_string_span().ptr())
        # Succeeds only for an IP address, which must not be sent as SNI.
        if (
            lib.X509_VERIFY_PARAM_set1_ip_asc(lib.SSL_get0_param(self._ssl), p)
            != 1
        ):
            lib.ERR_clear_error()
            lib.SSL_set_hostflags(
                self._ssl, ossl.X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS
            )
            if lib.SSL_set1_host(self._ssl, p) != 1:
                raise Error(
                    "tls: bad host name " + repr(host) + ": " + lib.errors()
                )
            if (
                lib.SSL_ctrl(
                    self._ssl,
                    ossl.SSL_CTRL_SET_TLSEXT_HOSTNAME,
                    Int(ossl.TLSEXT_NAMETYPE_HOST_NAME),
                    p,
                )
                != 1
            ):
                raise Error(
                    "tls: bad host name " + repr(host) + ": " + lib.errors()
                )
        _ = name^  # OpenSSL was given its address as an Int

    def __init__(
        out self, acceptor: TlsAcceptor, *, fd: Optional[Int] = None
    ) raises:
        """Start a server session.

        Args:
            acceptor: The server settings.
            fd: An accepted stream socket; leave out to move the bytes
                yourself.
        """
        self = Self(acceptor._ctx, fd)
        self._ctx[].lib.SSL_set_accept_state(self._ssl)

    def __init__(out self, ctx: ArcPointer[Context], fd: Optional[Int]) raises:
        self._ctx = ctx
        self._rbio = 0
        self._wbio = 0
        self._done = False
        self._failed = False
        ref lib = ctx[].lib
        lib.ERR_clear_error()
        self._ssl = lib.SSL_new(ctx[].ctx)
        if self._ssl == 0:
            raise Error("tls: SSL_new failed: " + lib.errors())
        if fd:
            if lib.SSL_set_fd(self._ssl, c_int(fd.value())) != 1:
                raise Error("tls: SSL_set_fd failed: " + lib.errors())
            return
        var r = lib.BIO_new(lib.BIO_s_mem())
        var w = lib.BIO_new(lib.BIO_s_mem())
        if r == 0 or w == 0:
            _ = lib.BIO_free(r)
            _ = lib.BIO_free(w)
            raise Error("tls: BIO_new failed: " + lib.errors())
        lib.SSL_set_bio(self._ssl, r, w)  # `_ssl` owns both from here
        self._rbio = r
        self._wbio = w

    def __deinit__(deinit self):
        if self._ssl != 0:
            self._ctx[].lib.SSL_free(self._ssl)

    # ── the connection ───────────────────────────────────────────────────

    def handshake(mut self) raises -> Int:
        """Advance the handshake.

        Returns:
            0 once it is complete, else `TLS_WANT_READ` or `TLS_WANT_WRITE`.

        Raises:
            If it fails, for example because the certificate isn't trusted.
        """
        if self._done:
            return 0
        self._begin("handshake")
        var rc = self._ctx[].lib.SSL_do_handshake(self._ssl)
        if rc == 1:
            self._done = True
            return 0
        return self._retry("handshake", rc)

    def read(mut self, buf: Span[mut=True, UInt8, _]) raises -> Int:
        """Read decrypted bytes into `buf`.

        Returns:
            The number of bytes read; 0 once the peer has closed the TLS
            connection (or if `buf` is empty); else `TLS_WANT_READ` or
            `TLS_WANT_WRITE`.

        Raises:
            If the connection fails, or ends without the TLS closing message,
            which is how a cut-off reply looks (see `allow_truncation`).
        """
        if len(buf) == 0:
            return 0
        self._begin("read")
        ref lib = self._ctx[].lib
        var rc = lib.SSL_read(
            self._ssl, Int(buf.unsafe_ptr()), c_int(min(len(buf), _MAX_IO))
        )
        if rc > 0:
            return Int(rc)
        if lib.SSL_get_error(self._ssl, rc) == ossl.SSL_ERROR_ZERO_RETURN:
            return 0
        return self._retry("read", rc)

    def write(mut self, data: Span[UInt8, _]) raises -> Int:
        """Encrypt and send bytes from `data`, possibly not all of them.

        Returns:
            The number of bytes taken (0 only if `data` is empty), else
            `TLS_WANT_READ` or `TLS_WANT_WRITE`. After either, call again with
            the same bytes; they may be at a different address.

        Raises:
            If the connection fails.
        """
        if len(data) == 0:
            return 0
        self._begin("write")
        var rc = self._ctx[].lib.SSL_write(
            self._ssl, Int(data.unsafe_ptr()), c_int(min(len(data), _MAX_IO))
        )
        if rc > 0:
            return Int(rc)
        return self._retry("write", rc)

    def close(mut self) raises -> Int:
        """Tell the peer that no more data will be sent (`close_notify`).

        This doesn't wait for the peer's own closing message, and doesn't
        close the socket. After a failed call or an unfinished handshake it
        does nothing.

        Returns:
            0 once the message is sent, else `TLS_WANT_READ` or
            `TLS_WANT_WRITE`.
        """
        if self._failed or not self._done:
            return 0
        self._begin("close")
        var rc = self._ctx[].lib.SSL_shutdown(self._ssl)
        if rc >= 0:
            return 0
        return self._retry("close", rc)

    # ── memory sessions ──────────────────────────────────────────────────

    def feed(mut self, data: Span[UInt8, _]) raises:
        """Hand over bytes received from the peer (memory sessions only)."""
        self._need_memory("feed")
        ref lib = self._ctx[].lib
        var at = 0
        while at < len(data):
            var n = lib.BIO_write(
                self._rbio,
                Int(data.unsafe_ptr()) + at,
                c_int(min(len(data) - at, _MAX_IO)),
            )
            if n <= 0:
                raise Error("tls: feed failed: " + lib.errors())
            at += Int(n)

    def feed_eof(mut self) raises:
        """Say that the peer closed the transport (memory sessions only)."""
        self._need_memory("feed_eof")
        _ = self._ctx[].lib.BIO_ctrl(
            self._rbio, ossl.BIO_C_SET_BUF_MEM_EOF_RETURN, 0, 0
        )

    def take_output(mut self) raises -> List[UInt8]:
        """Take the bytes to send to the peer (memory sessions only)."""
        self._need_memory("take_output")
        ref lib = self._ctx[].lib
        var size = lib.BIO_ctrl_pending(self._wbio)
        var out = List[UInt8](length=size, fill=0)
        var at = 0
        while at < size:
            var n = lib.BIO_read(
                self._wbio,
                Int(out.unsafe_ptr()) + at,
                c_int(min(size - at, _MAX_IO)),
            )
            if n <= 0:
                raise Error("tls: take_output failed: " + lib.errors())
            at += Int(n)
        return out^

    # ── what was negotiated ──────────────────────────────────────────────

    def version(self) -> String:
        """The protocol version, such as "TLSv1.3"."""
        return c_string(self._ctx[].lib.SSL_get_version(self._ssl))

    def cipher(self) -> String:
        """The cipher suite's OpenSSL name; "" before the handshake."""
        ref lib = self._ctx[].lib
        var c = lib.SSL_get_current_cipher(self._ssl)
        return c_string(lib.SSL_CIPHER_get_name(c)) if c != 0 else String()

    def alpn(self) -> String:
        """The application protocol agreed on, such as "h2"; "" if none."""
        # A heap buffer, kept alive below: OpenSSL writes a pointer and a length
        # through addresses passed as Ints, which the compiler can't see.
        var result: List[Int] = [0, 0]
        var at = Int(result.unsafe_ptr())
        self._ctx[].lib.SSL_get0_alpn_selected(self._ssl, at, at + 8)
        var p = result[0]
        var n = result[1] & 0xFFFFFFFF  # an unsigned int; little-endian
        _ = result^
        if p == 0:
            return String()
        return String(
            from_utf8_lossy=Span(
                unsafe_ptr=Pointer[UInt8, ImmUnsafeUntrackedOrigin](
                    unsafe_from_address=p
                ),
                length=n,
            )
        )

    def server_name(self) -> String:
        """The DNS name the client asked for (SNI); "" if it sent none."""
        return c_string(
            self._ctx[].lib.SSL_get_servername(
                self._ssl, ossl.TLSEXT_NAMETYPE_HOST_NAME
            )
        )

    # ── internals ────────────────────────────────────────────────────────

    def _need_memory(self, op: StaticString) raises:
        if self._rbio == 0:
            raise Error("tls: " + op + " is for sessions made without fd=")

    def _begin(self, op: StaticString) raises:
        if self._failed:
            raise Error("tls: " + op + " after an earlier failure")
        # A leftover entry would make `SSL_get_error` misread the next result.
        self._ctx[].lib.ERR_clear_error()

    def _retry(mut self, op: StaticString, rc: c_int) raises -> Int:
        """`TLS_WANT_READ`/`TLS_WANT_WRITE` for a call to repeat, else raise."""
        ref lib = self._ctx[].lib
        var err = lib.SSL_get_error(self._ssl, rc)
        if err == ossl.SSL_ERROR_WANT_READ:
            return TLS_WANT_READ
        if err == ossl.SSL_ERROR_WANT_WRITE:
            return TLS_WANT_WRITE
        self._failed = True
        var msg = "tls: " + op + " failed: "
        var verify = lib.SSL_get_verify_result(self._ssl)
        var detail = lib.errors()
        if self._ctx[].verify and verify != 0:
            msg += "certificate verify failed: " + c_string(
                lib.X509_verify_cert_error_string(verify)
            )
        elif detail:
            msg += detail
        elif err == ossl.SSL_ERROR_ZERO_RETURN:
            msg += "the peer closed the connection"
        elif err == ossl.SSL_ERROR_SYSCALL:
            msg += "connection closed or reset"
        else:
            msg += "SSL error " + String(err)
        raise Error(msg)
