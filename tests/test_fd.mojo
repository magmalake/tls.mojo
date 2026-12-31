"""Client and server sessions over a socket pair."""

from std.ffi import c_int, external_call
from std.memory import Pointer
from std.sys.info import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_raises, assert_true

import libc
from tls import (
    TLS_WANT_READ,
    TLS_WANT_WRITE,
    TlsAcceptor,
    TlsConnector,
    TlsSession,
)

comptime DIR = "tests/fixtures/"


struct Sockets(Movable):
    """A connected pair whose calls give up after 1 ms.

    So a session on it returns `TLS_WANT_*` as on a non-blocking socket.
    `fcntl` takes variable arguments, which `external_call` can't pass on
    Apple silicon.
    """

    var a: Int
    var b: Int

    def __init__(out self, *, blocking: Bool = False) raises:
        var fds: List[c_int] = [0, 0]
        if (
            external_call["socketpair", c_int](
                c_int(1), c_int(1), c_int(0), fds.unsafe_ptr()
            )
            != 0
        ):
            raise Error("socketpair failed")
        self.a = Int(fds[0])
        self.b = Int(fds[1])
        if blocking:
            return
        var level: c_int
        var names: List[c_int]  # SO_RCVTIMEO, SO_SNDTIMEO
        comptime if CompilationTarget.is_macos():
            level = 0xFFFF
            names = [0x1006, 0x1005]
        else:
            level = 1
            names = [20, 21]
        var timeval: List[Int64] = [0, 1000]
        for fd in fds:
            for name in names:
                if (
                    external_call["setsockopt", c_int](
                        fd, level, name, timeval.unsafe_ptr(), c_int(16)
                    )
                    != 0
                ):
                    raise Error("setsockopt failed")

    def close_b(mut self):
        if self.b >= 0:
            _ = external_call["close", c_int](c_int(self.b))
            self.b = -1

    def __deinit__(deinit self):
        _ = external_call["close", c_int](c_int(self.a))
        if self.b >= 0:
            _ = external_call["close", c_int](c_int(self.b))


def connect(fds: Sockets) raises -> Tuple[TlsSession, TlsSession]:
    var c = TlsSession(
        TlsConnector(ca_file=DIR + "ca.pem"), "localhost", fd=fds.a
    )
    var s = TlsSession(
        TlsAcceptor(cert_file=DIR + "server.pem", key_file=DIR + "server.key"),
        fd=fds.b,
    )
    for _ in range(20):
        var a = c.handshake()
        var b = s.handshake()
        if a == 0 and b == 0:
            return (c^, s^)
    raise Error("handshake did not finish")


def test_exchange() raises:
    var fds = Sockets()
    var p = connect(fds)
    var buf = List[UInt8](length=64, fill=0)
    assert_equal(p[1].read(buf), TLS_WANT_READ)
    assert_equal(p[0].write("hello".as_bytes()), 5)
    assert_equal(p[1].read(buf), 5)
    assert_equal(String(from_utf8=Span(buf)[:5]), "hello")
    assert_equal(p[0].close(), 0)
    assert_equal(p[1].read(buf), 0)
    _ = fds^


def test_full_socket_asks_to_wait() raises:
    var fds = Sockets()
    var p = connect(fds)
    var chunk = List[UInt8](length=100_000, fill=7)
    var sent = 0
    var blocked = False
    for _ in range(1000):
        var n = p[0].write(chunk)
        if n == TLS_WANT_WRITE:
            blocked = True
            break
        sent += n
    assert_true(blocked)
    # Retry from a different address, then everything arrives in order.
    var moved = chunk.copy()
    var got = 0
    var buf = List[UInt8](length=65536, fill=0)
    var retried = False
    while not retried or got < sent:
        var n = p[1].read(buf)
        if n > 0:
            got += n
        if not retried:
            var w = p[0].write(moved)
            if w > 0:
                sent += w
                retried = True
    assert_equal(got, sent)
    _ = fds^


def test_dropped_socket_is_an_error() raises:
    var fds = Sockets()
    var p = connect(fds)
    fds.close_b()
    var buf = List[UInt8](length=16, fill=0)
    with assert_raises(contains="read failed"):
        _ = p[0].read(buf)
    _ = fds^


def test_memory_calls_are_refused() raises:
    var fds = Sockets()
    var p = connect(fds)
    with assert_raises(contains="without fd="):
        p[0].feed("x".as_bytes())
    with assert_raises(contains="without fd="):
        _ = p[0].take_output()
    _ = fds^


def _handler(sig: c_int) abi("C") -> None:
    pass


def test_writing_to_a_dropped_socket_is_an_error() raises:
    """And not a `SIGPIPE`, which would end this program."""
    # Python isn't involved here, so nothing else has changed the setting:
    # `signal` returns the previous one, and 0 is the default.
    assert_equal(libc.signal(13, _handler), 0)
    var fds = Sockets()
    var p = connect(fds)
    # Put the default back, so that a signal is fatal as in a user's program.
    var default: List[Int] = [0, 0, 0, 0]  # an all-zero struct sigaction
    assert_equal(libc.sigaction(13, default.unsafe_ptr()), 0)
    fds.close_b()
    with assert_raises(contains="write failed: connection closed or reset"):
        for _ in range(3):
            _ = p[0].write("hello".as_bytes())
    _ = fds^


def test_reading_after_a_failed_write() raises:
    """A server can answer and hang up before it has the whole request."""
    var fds = Sockets()
    var p = connect(fds)
    assert_equal(p[1].write("denied".as_bytes()), 6)
    fds.close_b()
    with assert_raises(contains="write failed: connection closed or reset"):
        for _ in range(3):
            _ = p[0].write("hello".as_bytes())
    with assert_raises(contains="after an earlier failure"):
        _ = p[0].write("hello".as_bytes())
    var buf = List[UInt8](length=64, fill=0)
    assert_equal(p[0].read(buf), 6)
    assert_equal(String(from_utf8=Span(buf)[:6]), "denied")
    assert_equal(p[0].close(), 0)
    with assert_raises(contains="read failed"):
        _ = p[0].read(buf)
    _ = fds^


def test_handshake_with_a_dropped_socket_is_an_error() raises:
    var fds = Sockets()
    var c = TlsSession(
        TlsConnector(ca_file=DIR + "ca.pem"), "localhost", fd=fds.a
    )
    fds.close_b()
    with assert_raises(contains="handshake failed: connection closed or reset"):
        _ = c.handshake()
    _ = fds^


def test_not_a_socket_is_refused() raises:
    var fds: List[c_int] = [0, 0]
    assert_equal(libc.pipe(fds.unsafe_ptr()), 0)
    with assert_raises(contains="tls: "):
        var c = TlsSession(TlsConnector(), "localhost", fd=Int(fds[1]))
        _ = c.handshake()
    _ = libc.close(fds[0])
    _ = libc.close(fds[1])


def test_close_waits_for_a_full_socket() raises:
    var fds = Sockets()
    var p = connect(fds)
    var chunk = List[UInt8](length=100_000, fill=7)
    while p[0].write(chunk) != TLS_WANT_WRITE:
        pass
    assert_equal(p[0].close(), TLS_WANT_WRITE)
    var buf = List[UInt8](length=65536, fill=0)
    var closed = False
    while True:
        var n = p[1].read(buf)
        if n == 0:
            break
        if not closed:
            closed = p[0].close() == 0
    assert_true(closed)
    assert_equal(p[0].close(), 0)
    _ = fds^


def test_blocking_sockets() raises:
    """Two processes, so that a side that waits before it sends would hang."""
    var fds = Sockets(blocking=True)
    var pid = libc.fork()
    if pid == 0:
        # The server: echo until the client closes.
        var status: c_int = 1
        try:
            _ = libc.close(c_int(fds.a))
            _ = libc.alarm(30)
            var s = TlsSession(
                TlsAcceptor(
                    cert_file=DIR + "server.pem", key_file=DIR + "server.key"
                ),
                fd=fds.b,
            )
            var ok = s.handshake() == 0
            var buf = List[UInt8](length=20000, fill=0)
            while True:
                var n = s.read(buf)
                if n <= 0:
                    ok = ok and n == 0
                    break
                var at = 0
                while at < n:
                    at += s.write(Span(buf)[at:n])
            ok = ok and s.close() == 0
            status = 0 if ok else 2
        except:
            pass
        libc._exit(status)
    fds.close_b()
    var c = TlsSession(
        TlsConnector(ca_file=DIR + "ca.pem"), "localhost", fd=fds.a
    )
    assert_equal(c.handshake(), 0)
    var data = List[UInt8](length=50_000, fill_with=lambda i: UInt8(i % 251))
    var buf = List[UInt8](length=20000, fill=0)
    for _ in range(20):
        var sent = 0
        while sent < len(data):
            # Small enough that the echo can't fill both sockets' buffers,
            # with each side blocked in a write.
            var n = c.write(Span(data)[sent : min(sent + 16384, len(data))])
            assert_true(n > 0)
            # Read it back before the next piece.
            var got = 0
            while got < n:
                var m = c.read(buf)
                assert_true(m > 0)
                for i in range(m):
                    if buf[i] != data[sent + got + i]:
                        raise Error("wrong byte")
                got += m
            sent += n
    assert_equal(c.close(), 0)
    assert_equal(c.read(buf), 0)
    var status: c_int = -1
    assert_equal(libc.waitpid(pid, Pointer(to=status), 0), pid)
    assert_equal(status, 0)
    _ = fds^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
