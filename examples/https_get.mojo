"""Fetch a page over HTTPS on a plain blocking socket.

    pixi run https-get example.com            # host [port [ca-file]]

Mojo's standard library has no sockets, so this calls the C ones, through libc.
"""

from std.ffi import c_int
from std.memory import Pointer
from std.sys import argv
from std.sys.info import CompilationTarget

import libc
from tls import TlsConnector, TlsSession


def tcp_connect(host: String, port: String) raises -> Int:
    """A blocking TCP connection to the first address that answers."""
    var hints = List[Int64](length=6, fill=0)  # struct addrinfo, 48 bytes
    Pointer(to=hints[1]).unsafe_bitcast[Int32]()[] = 1  # ai_socktype: STREAM
    var list = 0
    var h = host
    var p = port
    var rc = libc.getaddrinfo(
        h.as_c_string_span(),
        p.as_c_string_span().ptr(),
        hints.unsafe_ptr(),
        Pointer(to=list),
    )
    if rc != 0:
        raise Error("cannot find " + host)
    # ai_addr and ai_canonname are the other way round on macOS.
    comptime addr_at = 4 if CompilationTarget.is_macos() else 3
    var fd: c_int = -1
    var ai = list
    while ai != 0 and fd < 0:
        var ints = Pointer[Int32, ImmUnsafeUntrackedOrigin](
            unsafe_from_address=ai
        )
        var words = Pointer[Int, ImmUnsafeUntrackedOrigin](
            unsafe_from_address=ai
        )
        fd = libc.socket(
            ints.unsafe_offset(1)[],
            ints.unsafe_offset(2)[],
            ints.unsafe_offset(3)[],
        )
        var addr = Pointer[UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_from_address=words.unsafe_offset(addr_at)[]
        )
        if (
            fd >= 0
            and libc.connect(fd, addr, UInt32(ints.unsafe_offset(4)[])) != 0
        ):
            _ = libc.close(fd)
            fd = -1
        ai = words.unsafe_offset(5)[]
    libc.freeaddrinfo(
        Pointer[UInt8, MutUnsafeUntrackedOrigin](unsafe_from_address=list)
    )
    if fd < 0:
        raise Error("cannot connect to " + host)
    return Int(fd)


def fetch(fd: Int, host: String, ca_file: String) raises:
    var tls = TlsSession(
        TlsConnector(ca_file=ca_file, alpn=["http/1.1"]), host, fd=fd
    )
    # On a blocking socket every call finishes, so 0 is the only result here.
    _ = tls.handshake()
    print(tls.version(), tls.cipher(), "alpn:", tls.alpn())

    var request = (
        "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
    )
    var sent = 0
    while sent < request.byte_length():
        sent += tls.write(request.as_bytes()[sent:])

    var body = List[UInt8]()
    var buf = List[UInt8](length=16384, fill=0)
    while True:
        var n = tls.read(buf)
        if n == 0:
            break
        body.extend(Span(buf)[:n])
    var text = String(from_utf8_lossy=body)
    print(text.split("\r\n")[0])
    print(len(body), "bytes")
    _ = tls.close()


def main() raises:
    var args = argv()
    var host = String(args[1]) if len(args) > 1 else String("example.com")
    var port = String(args[2]) if len(args) > 2 else String("443")
    var ca_file = String(args[3]) if len(args) > 3 else String("")
    var fd = tcp_connect(host, port)
    try:
        fetch(fd, host, ca_file)
    finally:
        _ = libc.close(c_int(fd))
