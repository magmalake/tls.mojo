"""Client and server sessions joined in memory: no sockets involved."""

from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from tls import (
    TLS_1_3,
    TLS_WANT_READ,
    TlsAcceptor,
    TlsConnector,
    TlsSession,
)

comptime DIR = "tests/fixtures/"
comptime CA = DIR + "ca.pem"


def acceptor(alpn: List[String] = List[String]()) raises -> TlsAcceptor:
    return TlsAcceptor(
        cert_file=DIR + "server.pem", key_file=DIR + "server.key", alpn=alpn
    )


def shake(mut c: TlsSession, mut s: TlsSession) raises:
    """Run both handshakes to the end, or raise the first failure.

    The failing side's alert is passed on first, as a real transport would.
    """
    for _ in range(20):
        var error: Optional[Error] = None
        var a = -1
        var b = -1
        try:
            a = c.handshake()
        except e:
            error = e^
        s.feed(c.take_output())
        if error:
            raise error.take()
        try:
            b = s.handshake()
        except e:
            error = e^
        c.feed(s.take_output())
        if error:
            raise error.take()
        if a == 0 and b == 0:
            return
    raise Error("handshake did not finish")


def send(mut a: TlsSession, mut b: TlsSession, text: String) raises:
    assert_equal(a.write(text.as_bytes()), text.byte_length())
    b.feed(a.take_output())


def receive(mut s: TlsSession) raises -> String:
    """Everything readable now."""
    var out = List[UInt8]()
    var buf = List[UInt8](length=4096, fill=0)
    while True:
        var n = s.read(buf)
        if n <= 0:
            break
        out.extend(Span(buf)[:n])
    return String(from_utf8=out)


def pair(
    connector: TlsConnector, server: TlsAcceptor, host: String = "localhost"
) raises -> Tuple[TlsSession, TlsSession]:
    var c = TlsSession(connector, host)
    var s = TlsSession(server)
    shake(c, s)
    return (c^, s^)


def test_exchange_and_info() raises:
    var c = TlsSession(TlsConnector(ca_file=CA), "localhost")
    var s = TlsSession(acceptor())
    assert_equal(c.cipher(), "")
    shake(c, s)
    assert_equal(c.version(), "TLSv1.3")
    assert_equal(s.version(), "TLSv1.3")
    assert_true(c.cipher().startswith("TLS_"))
    assert_equal(c.cipher(), s.cipher())
    assert_equal(s.server_name(), "localhost")
    assert_equal(c.alpn(), "")
    send(c, s, "ping")
    assert_equal(receive(s), "ping")
    send(s, c, "pong")
    assert_equal(receive(c), "pong")


def test_read_into_a_stack_buffer() raises:
    # OpenSSL gets the address as an Int: the compiler must still reload it.
    var p = pair(TlsConnector(ca_file=CA), acceptor())
    send(p[0], p[1], "abc")
    var buf = Array[UInt8, 4](fill=0)
    assert_equal(p[1].read(buf), 3)
    assert_equal(buf[0], 97)
    assert_equal(buf[2], 99)
    assert_equal(buf[3], 0)


def test_verified_by_ip_without_sni() raises:
    for host in ["127.0.0.1", "::1"]:
        var c = TlsSession(TlsConnector(ca_file=CA), String(host))
        var s = TlsSession(acceptor())
        shake(c, s)
        assert_equal(s.server_name(), "")


def test_wrong_host_is_refused() raises:
    var connector = TlsConnector(ca_file=CA)
    for host in ["example.com", "127.0.0.2", "localhost.example.com"]:
        with assert_raises(contains="certificate verify failed"):
            _ = pair(connector, acceptor(), String(host))


def test_unknown_ca_is_refused() raises:
    with assert_raises(contains="certificate verify failed"):
        _ = pair(TlsConnector(), acceptor())


def test_expired_certificate_is_refused() raises:
    var old = TlsAcceptor(
        cert_file=DIR + "expired.pem", key_file=DIR + "expired.key"
    )
    with assert_raises(contains="certificate has expired"):
        _ = pair(TlsConnector(ca_file=CA), old)


def test_client_certificate_is_not_a_server_certificate() raises:
    var wrong = TlsAcceptor(
        cert_file=DIR + "client.pem", key_file=DIR + "client.key"
    )
    with assert_raises(contains="certificate verify failed"):
        _ = pair(TlsConnector(ca_file=CA), wrong)


def test_verify_off() raises:
    var connector = TlsConnector(verify=False)
    _ = pair(connector, acceptor(), "example.com")
    _ = pair(connector, acceptor(), "")


def test_host_is_required_to_verify() raises:
    with assert_raises(contains="a host name is needed"):
        _ = TlsSession(TlsConnector(ca_file=CA), "")


def test_nul_in_host_is_refused() raises:
    var bytes: List[UInt8] = List("localhost.evil".as_bytes())
    bytes[9] = 0
    with assert_raises(contains="NUL"):
        _ = TlsSession(TlsConnector(ca_file=CA), String(from_utf8=bytes))


def test_alpn_server_order_wins() raises:
    var client = TlsConnector(ca_file=CA, alpn=["http/1.1", "h2"])
    var p = pair(client, acceptor(["h2", "http/1.1"]))
    assert_equal(p[0].alpn(), "h2")
    assert_equal(p[1].alpn(), "h2")


def test_alpn_without_a_match_is_refused() raises:
    with assert_raises(contains="no application protocol"):
        _ = pair(TlsConnector(ca_file=CA, alpn=["h3"]), acceptor(["h2"]))


def test_alpn_is_optional_for_the_client() raises:
    var p = pair(TlsConnector(ca_file=CA), acceptor(["h2"]))
    assert_equal(p[1].alpn(), "")


def test_bad_alpn_name() raises:
    with assert_raises(contains="1 to 255"):
        _ = TlsConnector(alpn=[""])


def mutual() raises -> TlsAcceptor:
    return TlsAcceptor(
        cert_file=DIR + "server.pem",
        key_file=DIR + "server.key",
        client_ca_file=CA,
    )


def test_client_certificate() raises:
    var client = TlsConnector(
        ca_file=CA, cert_file=DIR + "client.pem", key_file=DIR + "client.key"
    )
    var p = pair(client, mutual())
    send(p[0], p[1], "hi")
    assert_equal(receive(p[1]), "hi")


def test_missing_client_certificate_is_refused() raises:
    with assert_raises(contains="did not return a certificate"):
        _ = pair(TlsConnector(ca_file=CA), mutual())


def test_wrong_client_certificate_is_refused() raises:
    var client = TlsConnector(
        ca_file=CA, cert_file=DIR + "server.pem", key_file=DIR + "server.key"
    )
    with assert_raises(contains="certificate verify failed"):
        _ = pair(client, mutual())


def test_minimum_version() raises:
    var p = pair(TlsConnector(ca_file=CA, min_version=TLS_1_3), acceptor())
    assert_equal(p[0].version(), "TLSv1.3")
    with assert_raises(contains="min_version"):
        _ = TlsConnector(min_version=0x0302)


def test_large_transfer_in_small_pieces() raises:
    var p = pair(TlsConnector(ca_file=CA), acceptor())
    var data = List[UInt8](length=1 << 20, fill_with=lambda i: UInt8(i % 251))
    var got = List[UInt8]()
    var buf = List[UInt8](length=5000, fill=0)
    var at = 0
    while at < len(data):
        at += p[0].write(Span(data)[at:])
        var wire = p[0].take_output()
        var sent = 0
        while sent < len(wire):
            var end = min(sent + 1009, len(wire))
            p[1].feed(Span(wire)[sent:end])
            sent = end
            while True:
                var n = p[1].read(buf)
                if n == TLS_WANT_READ:
                    break
                assert_true(n > 0)
                got.extend(Span(buf)[:n])
    assert_true(got == data)


def test_close_reads_as_the_end() raises:
    var p = pair(TlsConnector(ca_file=CA), acceptor())
    send(p[0], p[1], "bye")
    assert_equal(p[0].close(), 0)
    p[1].feed(p[0].take_output())
    var buf = List[UInt8](length=16, fill=0)
    assert_equal(p[1].read(buf), 3)
    assert_equal(p[1].read(buf), 0)
    assert_equal(p[1].read(buf), 0)


def test_cut_off_connection_is_an_error() raises:
    var p = pair(TlsConnector(ca_file=CA), acceptor())
    p[0].feed_eof()
    var buf = List[UInt8](length=16, fill=0)
    with assert_raises(contains="unexpected eof"):
        _ = p[0].read(buf)


def test_cut_off_connection_allowed() raises:
    var p = pair(TlsConnector(ca_file=CA, allow_truncation=True), acceptor())
    p[0].feed_eof()
    var buf = List[UInt8](length=16, fill=0)
    assert_equal(p[0].read(buf), 0)


def test_tampering_is_an_error_and_final() raises:
    var p = pair(TlsConnector(ca_file=CA), acceptor())
    assert_equal(p[0].write("secret".as_bytes()), 6)
    var wire = p[0].take_output()
    assert_false("secret" in String(from_utf8_lossy=wire))
    wire[len(wire) - 1] ^= 1
    p[1].feed(wire)
    var buf = List[UInt8](length=16, fill=0)
    with assert_raises(contains="bad record mac"):
        _ = p[1].read(buf)
    with assert_raises(contains="after an earlier failure"):
        _ = p[1].read(buf)
    assert_equal(p[1].close(), 0)


def test_not_tls_at_all() raises:
    var c = TlsSession(TlsConnector(ca_file=CA), "localhost")
    _ = c.handshake()
    c.feed("HTTP/1.1 400 Bad Request\r\n\r\n".as_bytes())
    with assert_raises(contains="handshake failed"):
        _ = c.handshake()


def test_bad_files() raises:
    with assert_raises(contains="cannot load CA file"):
        _ = TlsConnector(ca_file="no-such.pem")
    with assert_raises(contains="cannot load certificate"):
        _ = TlsAcceptor(cert_file="no-such.pem", key_file=DIR + "server.key")
    with assert_raises(contains="cannot load key"):
        _ = TlsAcceptor(
            cert_file=DIR + "server.pem", key_file=DIR + "client.key"
        )
    # Must fail, not ask for the password on the terminal.
    with assert_raises(contains="cannot load key"):
        _ = TlsAcceptor(
            cert_file=DIR + "server.pem", key_file=DIR + "encrypted.key"
        )


def test_settings_outlive_their_variable() raises:
    var c = TlsSession(TlsConnector(ca_file=CA), "localhost")
    var s = TlsSession(acceptor(["h2"]))
    # Neither the connector nor the acceptor exists as a variable any more,
    # and the acceptor's ALPN list is read during the handshake.
    for _ in range(3):
        _ = TlsConnector(ca_file=CA)
    shake(c, s)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
