"""One TLS connection: `TlsSession`."""

from std.ffi import ErrNo, c_int, c_size_t, get_errno
from std.memory import ArcPointer, Pointer
from std.sys.info import CompilationTarget

import libc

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


comptime _RECEIVE = 16384 + 512
"""Bytes to ask the socket for at first: about one full TLS record."""

comptime _RECEIVE_BULK = 4 * _RECEIVE
"""And once it has filled that, for fewer system calls."""

comptime _SMALL = 4096 + 256
"""Fewer bytes than this are cheaper to copy than to save copying: a record of
up to 4 KB."""

comptime _SEND_BATCH = 4 * 16384
"""How much one `write` encrypts before sending. OpenSSL makes records of at
most 16 KB, and a system call for each is slow."""

comptime _OUT = 4 * _RECEIVE
"""Room for all that one `write` encrypts (a record adds well under 512 bytes).
OpenSSL then never holds back part of a record, which `close` after an
abandoned `write` relies on."""

comptime _MSG_NOSIGNAL: c_int = 0 if CompilationTarget.is_macos() else 0x4000
"""Linux: per call, a peer that is gone is an error and not a `SIGPIPE`, which
would end the process. macOS sets `SO_NOSIGPIPE` on the socket instead."""


struct TlsSession(Movable):
    """One TLS connection, over a file descriptor or over bytes in memory.

    The session does no waiting, so it fits any event loop, thread or blocking
    socket. Each call either makes progress or returns `TLS_WANT_READ` or
    `TLS_WANT_WRITE`; do what it asks, then make the same call again.

    - **File descriptor** (`fd=`): the session reads and writes the socket. It
      borrows the descriptor and never closes it. A peer that goes away is an
      error, never a `SIGPIPE`; on macOS that sets `SO_NOSIGPIPE` on the
      socket.
    - **Memory** (no `fd`): you move the bytes. Pass what you receive to
      `feed`, and send what `take_output` returns after every call, including
      calls that raise, because the alert that tells the peer why is in there.

    The session can hold bytes that the descriptor no longer reports as
    readable, so call `read` until it returns `TLS_WANT_READ` before waiting.

    Use a session from one thread at a time.
    """

    var _ctx: ArcPointer[Context]
    var _ssl: Int
    var _rbio: Int
    var _wbio: Int
    """What OpenSSL reads from and writes to: memory buffers owned by `_ssl`.
    With a descriptor, `_receive` and `_send_pending` move the bytes, because
    OpenSSL's own socket writes can raise `SIGPIPE`."""
    var _out: Int
    """With a descriptor: the other end of `_wbio`, owned by this session. The
    two are a pair around a ring buffer, which can be sent from in place and,
    unlike a memory BIO, is not zeroed each time it is emptied."""
    var _at: List[Int]
    """Where OpenSSL puts a pointer into that buffer. On the heap for the same
    reason as in `alpn`."""
    var _fd: c_int
    """-1 for a memory session."""
    var _in: List[UInt8]
    """What `_receive` read last; empty for a memory session."""
    var _in_place: Bool
    """`_rbio` reads from `_in`, and can't be written to."""
    var _starved: Bool
    """OpenSSL has used all it was given, so a read needs the socket first."""
    var _bulk: Bool
    """The socket filled `_in` last time."""
    var _taken: Int
    """Bytes of an unfinished `write`: encrypted, but not all sent."""
    var _closing: Bool
    """`close_notify` is written."""
    var _done: Bool
    var _failed: Bool
    """After a fatal error OpenSSL allows no more calls on the connection."""
    var _unsendable: Bool
    """The socket takes no more bytes. What the peer sent before it went away
    can still be read."""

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
        self._fd = -1
        self._in = List[UInt8]()
        self._in_place = False
        self._out = 0
        self._at = List[Int]()
        self._starved = False
        self._bulk = False
        self._taken = 0
        self._closing = False
        self._done = False
        self._failed = False
        self._unsendable = False
        ref lib = ctx[].lib
        lib.ERR_clear_error()
        self._ssl = lib.SSL_new(ctx[].ctx)
        if self._ssl == 0:
            raise Error("tls: SSL_new failed: " + lib.errors())
        var r = lib.BIO_new(lib.BIO_s_mem())
        var w = 0
        if fd:
            self._at = [0, 0]
            var at = Int(self._at.unsafe_ptr())
            # The other direction is not used: 1 byte.
            if lib.BIO_new_bio_pair(at, _OUT, at + 8, 1) == 1:
                w = self._at[0]
                self._out = self._at[1]
        else:
            w = lib.BIO_new(lib.BIO_s_mem())
        if r == 0 or w == 0:
            _ = lib.BIO_free(r)
            _ = lib.BIO_free(w)
            raise Error("tls: BIO_new failed: " + lib.errors())
        lib.SSL_set_bio(self._ssl, r, w)  # `_ssl` owns both from here
        self._rbio = r
        self._wbio = w
        if case .some(socket) = fd:
            self._fd = c_int(socket)
            self._in = List[UInt8](length=_RECEIVE, fill=0)
            _no_sigpipe(self._fd)

    def __deinit__(deinit self):
        if self._ssl != 0:
            self._ctx[].lib.SSL_free(self._ssl)
        if self._out != 0:
            _ = self._ctx[].lib.BIO_free(self._out)

    # ── the connection ───────────────────────────────────────────────────

    def handshake(mut self) raises -> Int:
        """Advance the handshake.

        Returns:
            0 once it is complete, else `TLS_WANT_READ` or `TLS_WANT_WRITE`.

        Raises:
            If it fails, for example because the certificate isn't trusted.
        """
        self._begin("handshake", sends=True)
        while not self._done:
            var rc = self._ctx[].lib.SSL_do_handshake(self._ssl)
            if rc == 1:
                self._done = True
                break
            var want = self._wait("handshake", rc)
            if want != 0:
                return want
        return 0 if self._flush("handshake") else TLS_WANT_WRITE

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
        if self._starved:
            # OpenSSL would only say that it needs more.
            _ = self._send_pending()
            if not self._receive("read"):
                return TLS_WANT_READ
        while True:
            ref lib = self._ctx[].lib
            var rc = lib.SSL_read(
                self._ssl, Int(buf.unsafe_ptr()), c_int(min(len(buf), _MAX_IO))
            )
            if rc > 0:
                self._done = True
                self._starved = (
                    self._fd >= 0
                    and lib.BIO_ctrl_pending(self._rbio) == 0
                    and lib.SSL_has_pending(self._ssl) == 0
                )
                # Reading can produce a reply, such as a key update's. What
                # doesn't fit goes out with the next call, and a peer that is
                # gone shows there.
                _ = self._send_pending()
                return Int(rc)
            if lib.SSL_get_error(self._ssl, rc) == ossl.SSL_ERROR_ZERO_RETURN:
                return 0
            var want = self._wait("read", rc)
            if want != 0:
                return want

    def write(mut self, data: Span[UInt8, _]) raises -> Int:
        """Encrypt and send bytes from `data`, at most 64 KB in one call.

        Returns:
            The number of bytes taken (0 only if `data` is empty), else
            `TLS_WANT_READ` or `TLS_WANT_WRITE`. After either, call again with
            the same bytes; they may be at a different address.

        Raises:
            If the connection fails. If that is because the peer stopped
            receiving, `read` still returns what it sent before, such as a
            server's reason for refusing a large upload.
        """
        if len(data) == 0:
            return 0
        self._begin("write", sends=True)
        if not self._flush("write"):
            return TLS_WANT_WRITE
        if self._taken == 0:
            var size = min(len(data), _SEND_BATCH)
            while self._taken < size:
                var rc = self._ctx[].lib.SSL_write(
                    self._ssl,
                    Int(data.unsafe_ptr()) + self._taken,
                    c_int(size - self._taken),
                )
                if rc > 0:
                    self._done = True
                    self._taken += Int(rc)
                    continue
                if self._taken > 0:
                    break  # send that; the next call reports what is wrong
                var want = self._wait("write", rc)
                if want != 0:
                    return want
            # Report the bytes only once they are with the socket, so that
            # there is nothing left to flush after the last write.
            if not self._flush("write"):
                return TLS_WANT_WRITE
        var taken = self._taken
        self._taken = 0
        return taken

    def close(mut self) raises -> Int:
        """Tell the peer that no more data will be sent (`close_notify`).

        This doesn't wait for the peer's own closing message, and doesn't
        close the socket. After a failed call or an unfinished handshake it
        does nothing.

        Returns:
            0 once the message is sent, else `TLS_WANT_READ` or
            `TLS_WANT_WRITE`.
        """
        if self._failed or self._unsendable or not self._done:
            return 0
        self._begin("close")
        if not self._flush("close"):
            return TLS_WANT_WRITE
        if not self._closing:
            var rc = self._ctx[].lib.SSL_shutdown(self._ssl)
            if rc < 0:
                return self._retry("close", rc)
            self._closing = True
        return 0 if self._flush("close") else TLS_WANT_WRITE

    # ── memory sessions ──────────────────────────────────────────────────

    def feed(mut self, data: Span[UInt8, _]) raises:
        """Hand over bytes received from the peer (memory sessions only)."""
        self._need_memory("feed")
        self._feed(Int(data.unsafe_ptr()), len(data))

    def _feed(self, data: Int, size: Int) raises:
        ref lib = self._ctx[].lib
        var at = 0
        while at < size:
            var n = lib.BIO_write(
                self._rbio,
                data + at,
                c_int(min(size - at, _MAX_IO)),
            )
            if n <= 0:
                raise Error("tls: feed failed: " + lib.errors())
            at += Int(n)

    def feed_eof(mut self) raises:
        """Say that the peer closed the transport (memory sessions only)."""
        self._need_memory("feed_eof")
        self._feed_eof()

    def _feed_eof(self):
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

    def _send_pending(mut self) -> c_int:
        """Send what OpenSSL has written, if this session has a socket.

        Returns:
            0 when all of it is sent, else the `errno` that stopped it.
        """
        if self._fd < 0:
            return 0
        ref lib = self._ctx[].lib
        while True:
            var at = Int(self._at.unsafe_ptr())
            var size = lib.BIO_nread0(self._out, at)
            if size <= 0:
                return 0
            var n = libc.send(
                self._fd,
                Pointer[UInt8, ImmUnsafeUntrackedOrigin](
                    unsafe_from_address=self._at[0]
                ),
                c_size_t(size),
                _MSG_NOSIGNAL,
            )
            if n >= 0:
                _ = lib.BIO_nread(self._out, at, c_int(n))
                continue
            var e = get_errno()
            if e != ErrNo.EINTR:
                return e.value

    def _receive(mut self, op: StaticString) raises -> Bool:
        """Pass on what the socket has; `False` when it has nothing yet.

        Only for when OpenSSL wants to read: it has emptied `_rbio` then, so
        `_in` is free to use again."""
        while True:
            if self._bulk and len(self._in) < _RECEIVE_BULK:
                self._in = List[UInt8](length=_RECEIVE_BULK, fill=0)
            var n = libc.recv(
                self._fd, self._in.unsafe_ptr(), c_size_t(len(self._in)), 0
            )
            if n > 0:
                self._give(Int(n))
                self._starved = False
                return True
            if n == 0:
                self._starved = False
                self._feed_eof()
                return True
            var e = get_errno()
            if e == ErrNo.EAGAIN:
                self._starved = True
                return False
            if e != ErrNo.EINTR:
                self._failed = True
                self._fail(op, e.value)

    def _give(mut self, n: Int) raises:
        """Make the first `n` bytes of `_in` what OpenSSL reads next."""
        self._bulk = n == len(self._in)
        ref lib = self._ctx[].lib
        var in_place = n >= _SMALL
        if in_place or self._in_place:
            var bio = lib.BIO_new_mem_buf(
                Int(self._in.unsafe_ptr()), c_int(n)
            ) if in_place else lib.BIO_new(lib.BIO_s_mem())
            if bio == 0:
                raise Error("tls: BIO_new failed: " + lib.errors())
            # When it is empty: "try again", not the end of the connection.
            _ = lib.BIO_ctrl(bio, ossl.BIO_C_SET_BUF_MEM_EOF_RETURN, -1, 0)
            lib.SSL_set0_rbio(self._ssl, bio)  # frees the previous one
            self._rbio = bio
            self._in_place = in_place
        if not in_place:
            self._feed(Int(self._in.unsafe_ptr()), n)

    def _wait(mut self, op: StaticString, rc: c_int) raises -> Int:
        """After a call that returned `rc`: 0 to make it again now, else what
        the caller has to wait for."""
        var want = self._retry(op, rc)
        if self._fd < 0 or want == 0:
            return want
        if want == TLS_WANT_WRITE:
            # `_out` is full: OpenSSL can go on once some of it is sent.
            return 0 if self._flush(op) else TLS_WANT_WRITE
        # First send, on a blocking socket too: during a handshake the peer
        # won't answer what it hasn't received.
        if self._done:
            _ = self._send_pending()  # as in `read`
        elif not self._flush(op):
            return TLS_WANT_WRITE
        return 0 if self._receive(op) else TLS_WANT_READ

    def _fail(mut self, op: StaticString, e: c_int) raises:
        if e in (ErrNo.EPIPE.value, ErrNo.ECONNRESET.value):
            raise Error("tls: " + op + " failed: connection closed or reset")
        raise Error("tls: " + op + " failed: " + String(ErrNo(e)))

    def _flush(mut self, op: StaticString) raises -> Bool:
        """`_send_pending`; `False` when the socket is full."""
        var e = self._send_pending()
        if e == 0:
            return True
        if e == ErrNo.EAGAIN.value:
            return False
        self._unsendable = True
        self._failed = not self._done
        self._fail(op, e)
        return False

    def _need_memory(self, op: StaticString) raises:
        if self._fd >= 0:
            raise Error("tls: " + op + " is for sessions made without fd=")

    def _begin(self, op: StaticString, *, sends: Bool = False) raises:
        if self._failed or (sends and self._unsendable):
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
        _ = self._send_pending()  # the alert that tells the peer why
        raise Error(msg)


def _no_sigpipe(fd: c_int) raises:
    """macOS: see `_MSG_NOSIGNAL`."""
    comptime if CompilationTarget.is_macos():
        comptime SOL_SOCKET: c_int = 0xFFFF
        comptime SO_NOSIGPIPE: c_int = 0x1022
        var on: c_int = 1
        if (
            libc.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, Pointer(to=on), 4)
            != 0
        ):
            # It also fails when the peer has already gone.
            raise Error("tls: cannot use the socket: " + String(get_errno()))
