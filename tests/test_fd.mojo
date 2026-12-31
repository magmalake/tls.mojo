"""Client and server sessions over a socket pair."""

from std.ffi import c_int, external_call
from std.sys.info import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_raises, assert_true

from tls import (
    TLS_WANT_READ,
    TLS_WANT_WRITE,
    TlsAcceptor,
    TlsConnector,
    TlsSession,
    ignore_sigpipe,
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

    def __init__(out self) raises:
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


def test_ignore_sigpipe_beside_libc() raises:
    """The declaration of `signal` below is libc.mojo's: a program can hold only
    one, so with another in `ignore_sigpipe` this file doesn't build."""
    ignore_sigpipe()
    var handler: def(c_int) thin abi("C") -> None = _handler
    var before = external_call["signal", Int](c_int(13), handler)
    ignore_sigpipe()
    assert_equal(before, 1)  # SIG_IGN


def main() raises:
    ignore_sigpipe()
    TestSuite.discover_tests[__functions_in_module()]().run()
