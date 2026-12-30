"""Settings shared by many connections: `TlsConnector` and `TlsAcceptor`."""

from std.ffi import c_int
from std.memory import ArcPointer, OwnedPointer, Pointer

from . import _openssl as ossl
from ._openssl import CPtr, OpenSsl


@fieldwise_init
struct _AlpnChoice(Movable):
    """What the ALPN callback needs. It runs on whichever thread is doing a
    handshake, and only reads this."""

    var select: def(CPtr, CPtr, CPtr, UInt32, CPtr, UInt32) thin abi(
        "C"
    ) -> c_int
    var protos: List[UInt8]


def _choose_alpn(
    ssl: CPtr, out_: CPtr, out_len: CPtr, offered: CPtr, n: UInt32, arg: CPtr
) abi("C") -> c_int:
    """Pick the first of the server's protocols that the client offers."""
    ref choice = Pointer[_AlpnChoice, ImmUnsafeUntrackedOrigin](
        unsafe_from_address=arg
    )[]
    var rc = choice.select(
        out_,
        out_len,
        Int(choice.protos.unsafe_ptr()),
        UInt32(len(choice.protos)),
        offered,
        n,
    )
    if rc == ossl.OPENSSL_NPN_NEGOTIATED:
        return ossl.SSL_TLSEXT_ERR_OK
    # RFC 7301: with nothing in common, refuse the connection.
    return ossl.SSL_TLSEXT_ERR_ALERT_FATAL


def _no_password(
    buf: CPtr, size: c_int, writing: c_int, arg: CPtr
) abi("C") -> c_int:
    """Fail on an encrypted key; OpenSSL would ask on the terminal."""
    return -1


def _address[FT: TrivialRegisterPassable](f: FT) -> CPtr:
    return Pointer(to=f).unsafe_bitcast[Int]()[]


struct Context(Movable):
    """An `SSL_CTX` and the library it came from."""

    var lib: OpenSsl
    var ctx: CPtr
    var verify: Bool
    var _alpn: Optional[OwnedPointer[_AlpnChoice]]
    """On the heap: OpenSSL keeps its address."""

    def __init__(
        out self,
        *,
        server: Bool,
        verify: Bool,
        min_version: Int,
        allow_truncation: Bool,
    ) raises:
        if min_version not in (ossl.TLS1_2_VERSION, ossl.TLS1_3_VERSION):
            raise Error("tls: min_version must be TLS_1_2 or TLS_1_3")
        self.lib = OpenSsl()
        self.verify = verify
        self._alpn = None
        self.lib.ERR_clear_error()
        self.ctx = self.lib.SSL_CTX_new(
            self.lib.TLS_server_method() if server else self.lib.TLS_client_method()
        )
        if self.ctx == 0:
            raise Error("tls: SSL_CTX_new failed: " + self.lib.errors())
        if (
            self.lib.SSL_CTX_ctrl(
                self.ctx, ossl.SSL_CTRL_SET_MIN_PROTO_VERSION, min_version, 0
            )
            != 1
        ):
            raise Error(
                "tls: cannot set the minimum version: " + self.lib.errors()
            )
        _ = self.lib.SSL_CTX_ctrl(
            self.ctx,
            ossl.SSL_CTRL_MODE,
            ossl.SSL_MODE_ENABLE_PARTIAL_WRITE
            | ossl.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
            0,
        )
        if allow_truncation:
            _ = self.lib.SSL_CTX_set_options(
                self.ctx, ossl.SSL_OP_IGNORE_UNEXPECTED_EOF
            )
        var cb: def(CPtr, c_int, c_int, CPtr) thin abi(
            "C"
        ) -> c_int = _no_password
        self.lib.SSL_CTX_set_default_passwd_cb(self.ctx, _address(cb))

    def __deinit__(deinit self):
        if self.ctx != 0:
            self.lib.SSL_CTX_free(self.ctx)

    def trust(self, ca_file: String) raises:
        """Trust the CAs in `ca_file`, or OpenSSL's default ones for ""."""
        if ca_file.byte_length() == 0:
            if self.lib.SSL_CTX_set_default_verify_paths(self.ctx) != 1:
                raise Error("tls: no default CA paths: " + self.lib.errors())
            return
        var path = ca_file
        var rc = self.lib.SSL_CTX_load_verify_locations(
            self.ctx, Int(path.as_c_string_span().ptr()), 0
        )
        _ = path^
        if rc != 1:
            raise Error(
                "tls: cannot load CA file " + ca_file + ": " + self.lib.errors()
            )

    def identify(self, cert_file: String, key_file: String) raises:
        """Use this certificate chain and its private key (PEM files)."""
        var cert = cert_file
        var rc = self.lib.SSL_CTX_use_certificate_chain_file(
            self.ctx, Int(cert.as_c_string_span().ptr())
        )
        _ = cert^
        if rc != 1:
            raise Error(
                "tls: cannot load certificate "
                + cert_file
                + ": "
                + self.lib.errors()
            )
        # Also checks that the key belongs to the certificate.
        var key = key_file
        rc = self.lib.SSL_CTX_use_PrivateKey_file(
            self.ctx, Int(key.as_c_string_span().ptr()), ossl.SSL_FILETYPE_PEM
        )
        _ = key^
        if rc != 1:
            raise Error(
                "tls: cannot load key "
                + key_file
                + " (it must be unencrypted and match the certificate): "
                + self.lib.errors()
            )

    def offer_alpn(self, protocols: List[String]) raises:
        """Client: offer these protocols."""
        var wire = _alpn_wire(protocols)
        # Unlike the rest of OpenSSL, 0 is success.
        var rc = self.lib.SSL_CTX_set_alpn_protos(
            self.ctx, Int(wire.unsafe_ptr()), UInt32(len(wire))
        )
        _ = wire^
        if rc != 0:
            raise Error("tls: cannot set ALPN: " + self.lib.errors())

    def select_alpn(mut self, protocols: List[String]) raises:
        """Server: choose among these protocols, in this order."""
        self._alpn = OwnedPointer(
            _AlpnChoice(self.lib.SSL_select_next_proto, _alpn_wire(protocols))
        )
        var cb: def(CPtr, CPtr, CPtr, CPtr, UInt32, CPtr) thin abi(
            "C"
        ) -> c_int = _choose_alpn
        self.lib.SSL_CTX_set_alpn_select_cb(
            self.ctx, _address(cb), Int(Pointer(to=self._alpn.value()[]))
        )


def _alpn_wire(protocols: List[String]) raises -> List[UInt8]:
    """Each name with its length in front, as RFC 7301 sends them."""
    var out = List[UInt8]()
    for p in protocols:
        var n = p.byte_length()
        if n == 0 or n > 255:
            raise Error("tls: an ALPN name must be 1 to 255 bytes long")
        out.append(UInt8(n))
        out.extend(p.as_bytes())
    return out^


comptime TLS_1_2: Int = ossl.TLS1_2_VERSION
"""For `min_version`: TLS 1.2, the default and the lowest supported."""

comptime TLS_1_3: Int = ossl.TLS1_3_VERSION
"""For `min_version`: TLS 1.3 only."""


struct TlsConnector(Copyable, ImplicitlyCopyable, Movable):
    """Client settings. Make one and reuse it: copies are cheap and share it."""

    var _ctx: ArcPointer[Context]

    def __init__(
        out self,
        *,
        ca_file: String = "",
        verify: Bool = True,
        alpn: List[String] = List[String](),
        cert_file: String = "",
        key_file: String = "",
        min_version: Int = TLS_1_2,
        allow_truncation: Bool = False,
    ) raises:
        """Load the client settings.

        Args:
            ca_file: A PEM file of the CAs to trust. By default OpenSSL's own:
                the environment's `ca-certificates`, or what `SSL_CERT_FILE`
                and `SSL_CERT_DIR` name.
            verify: `False` accepts any certificate for any host, which gives
                no protection from an attacker on the network. For tests.
            alpn: Application protocols to offer, best first, such as
                `["h2", "http/1.1"]`.
            cert_file: A PEM certificate chain, for servers that ask for one.
            key_file: Its unencrypted PEM private key.
            min_version: `TLS_1_2` or `TLS_1_3`.
            allow_truncation: Treat a connection that ends without the TLS
                closing message as a normal end. Some servers do this; set it
                only if your protocol can tell that a message is incomplete.

        Raises:
            If OpenSSL or one of the files can't be loaded.
        """
        var c = Context(
            server=False,
            verify=verify,
            min_version=min_version,
            allow_truncation=allow_truncation,
        )
        if verify:
            c.trust(ca_file)
        c.lib.SSL_CTX_set_verify(
            c.ctx, ossl.SSL_VERIFY_PEER if verify else ossl.SSL_VERIFY_NONE, 0
        )
        if cert_file.byte_length() > 0 or key_file.byte_length() > 0:
            c.identify(cert_file, key_file)
        if len(alpn) > 0:
            c.offer_alpn(alpn)
        self._ctx = ArcPointer(c^)


struct TlsAcceptor(Copyable, ImplicitlyCopyable, Movable):
    """Server settings. Make one and reuse it: copies are cheap and share it."""

    var _ctx: ArcPointer[Context]

    def __init__(
        out self,
        *,
        cert_file: String,
        key_file: String,
        alpn: List[String] = List[String](),
        client_ca_file: String = "",
        min_version: Int = TLS_1_2,
        allow_truncation: Bool = False,
    ) raises:
        """Load the server settings.

        Args:
            cert_file: The server's PEM certificate chain, its own first.
            key_file: Its unencrypted PEM private key.
            alpn: Application protocols to accept, best first. A client that
                offers only others is refused; one that offers none is not.
            client_ca_file: When given, clients must present a certificate
                signed by a CA in this PEM file.
            min_version: `TLS_1_2` or `TLS_1_3`.
            allow_truncation: As for `TlsConnector`.

        Raises:
            If OpenSSL or one of the files can't be loaded.
        """
        var verify = client_ca_file.byte_length() > 0
        var c = Context(
            server=True,
            verify=verify,
            min_version=min_version,
            allow_truncation=allow_truncation,
        )
        c.identify(cert_file, key_file)
        if verify:
            c.trust(client_ca_file)
            c.lib.SSL_CTX_set_verify(
                c.ctx,
                ossl.SSL_VERIFY_PEER | ossl.SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                0,
            )
            # Without this, a client that resumes a session is refused.
            var id: List[UInt8] = [UInt8(ord("t"))]
            _ = c.lib.SSL_CTX_set_session_id_context(
                c.ctx, Int(id.unsafe_ptr()), UInt32(len(id))
            )
            _ = id^
        if len(alpn) > 0:
            c.select_alpn(alpn)
        self._ctx = ArcPointer(c^)
