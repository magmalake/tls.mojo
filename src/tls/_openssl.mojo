"""The OpenSSL functions this package calls, found at run time with `dlopen`.

Every entry point is a plain C function with fixed arguments, so no C or C++
layer is needed. The macros in OpenSSL's headers (`SSL_set_tlsext_host_name`,
`SSL_CTX_set_min_proto_version`, `BIO_get_mem_data`) are written out as
the `*_ctrl` calls they expand to.

The functions are called through pointers rather than `external_call`, so
nothing here can clash with another library's declaration of the same symbol.
"""

import libc
from std.ffi import (
    RTLD,
    CStringSpan,
    OwnedDLHandle,
    c_char,
    c_int,
    default_rtld,
)
from std.memory import Pointer
from std.os import getenv
from std.os.path import dirname, exists, realpath
from std.sys.info import CompilationTarget

# Constants from ssl.h, tls1.h, bio.h and x509v3.h.
comptime SSL_ERROR_WANT_READ: c_int = 2
comptime SSL_ERROR_WANT_WRITE: c_int = 3
comptime SSL_ERROR_SYSCALL: c_int = 5
comptime SSL_ERROR_ZERO_RETURN: c_int = 6
comptime SSL_VERIFY_NONE: c_int = 0
comptime SSL_VERIFY_PEER: c_int = 1
comptime SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 2
comptime SSL_FILETYPE_PEM: c_int = 1
comptime SSL_CTRL_MODE: c_int = 33
comptime SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55
comptime SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123
comptime SSL_MODE_ENABLE_PARTIAL_WRITE: Int = 0x1
comptime SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: Int = 0x2
comptime SSL_OP_IGNORE_UNEXPECTED_EOF: UInt64 = 1 << 7
comptime SSL_TLSEXT_ERR_OK: c_int = 0
comptime SSL_TLSEXT_ERR_ALERT_FATAL: c_int = 2
comptime OPENSSL_NPN_NEGOTIATED: c_int = 1
comptime TLSEXT_NAMETYPE_HOST_NAME: c_int = 0
comptime TLS1_2_VERSION: Int = 0x0303
comptime TLS1_3_VERSION: Int = 0x0304
comptime X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS: UInt32 = 0x4
comptime BIO_C_SET_BUF_MEM_EOF_RETURN: c_int = 130

comptime CPtr = Int
"""A C pointer, passed as its address."""


def c_string(addr: CPtr) -> String:
    """Copy a NUL-terminated C string; "" for NULL."""
    if addr == 0:
        return String()
    return String(
        StringSpan(
            unsafe_from_utf8=CStringSpan(
                unsafe_from_ptr=Pointer[c_char, MutUnsafeUntrackedOrigin](
                    unsafe_from_address=addr
                )
            )
        )
    )


def _executable_dir() -> String:
    """The running program's directory, symlinks resolved; "" if unknown."""
    try:
        comptime if CompilationTarget.is_macos():
            var buf = List[UInt8](length=4096, fill=0)
            var size = List[UInt32](length=1, fill=4095)
            if (
                libc.ns_get_executable_path(buf.unsafe_ptr(), size.unsafe_ptr())
                != 0
            ):
                return String()
            var n = 0
            while n < len(buf) and buf[n] != 0:
                n += 1
            return dirname(realpath(String(unsafe_from_utf8=Span(buf)[:n])))
        else:
            return dirname(realpath("/proc/self/exe"))
    except:
        return String()


def _candidates(file: String, prefix: String, exe: String) -> List[String]:
    """Where to look for `file`, in order. See `_open`."""
    var out = List[String]()
    if prefix.startswith("/"):
        out.append(String(prefix, "/lib/", file))
    if exe.startswith("/"):
        out.append(String(exe, "/", file))
        out.append(String(dirname(exe), "/lib/", file))
    out.append(file)
    return out^


def _open(file: String) raises -> OwnedDLHandle:
    """Open the first of these that loads:

    1. `$CONDA_PREFIX/lib/<file>`.
    2. `<file>` next to the program, then in `../lib` from there: a program
       shipped together with its libraries.
    3. What the dynamic linker finds: it looks on the binary's rpath, which
       `mojo build` points at the environment it built in, then in the system
       directories.
    """
    # `NODELETE`: the function pointers must stay valid for the life of the
    # process. Mojo destroys a handle after its last visible use, and calling
    # a function pointer taken from it isn't one.
    comptime flags = default_rtld | RTLD.NODELETE
    var last = String()
    for path in _candidates(
        file, getenv("CONDA_PREFIX", ""), _executable_dir()
    ):
        if path.startswith("/") and not exists(path):
            continue
        try:
            return OwnedDLHandle(path, flags)
        except e:
            last = String(e)
    raise Error(
        "tls: cannot load "
        + file
        + ". Install OpenSSL 3.5 or later (`pixi add openssl`), and run"
        " with `pixi run`, set CONDA_PREFIX to that environment, or put the"
        " library next to the program. ("
        + last
        + ")"
    )


def _sym[
    FT: TrivialRegisterPassable
](lib: OwnedDLHandle, name: String) raises -> FT:
    var opt = lib.get_symbol[FT](name)
    if not opt:
        raise Error("tls: OpenSSL has no function " + name)
    var addr = Int(opt.value())
    return Pointer(to=addr).unsafe_bitcast[FT]()[]


struct OpenSsl(Movable):
    """The two OpenSSL libraries and the entry points used from them."""

    var _ssl: OwnedDLHandle
    var _crypto: OwnedDLHandle
    var OpenSSL_version_num: def() thin abi("C") -> UInt64
    var TLS_client_method: def() thin abi("C") -> CPtr
    var TLS_server_method: def() thin abi("C") -> CPtr
    var SSL_CTX_new: def(CPtr) thin abi("C") -> CPtr
    var SSL_CTX_free: def(CPtr) thin abi("C") -> None
    var SSL_CTX_ctrl: def(CPtr, c_int, Int, CPtr) thin abi("C") -> Int
    var SSL_CTX_set_options: def(CPtr, UInt64) thin abi("C") -> UInt64
    var SSL_CTX_set_verify: def(CPtr, c_int, CPtr) thin abi("C") -> None
    var SSL_CTX_set_default_verify_paths: def(CPtr) thin abi("C") -> c_int
    var SSL_CTX_load_verify_locations: def(CPtr, CPtr, CPtr) thin abi(
        "C"
    ) -> c_int
    var SSL_CTX_use_certificate_chain_file: def(CPtr, CPtr) thin abi(
        "C"
    ) -> c_int
    var SSL_CTX_use_PrivateKey_file: def(CPtr, CPtr, c_int) thin abi(
        "C"
    ) -> c_int
    var SSL_CTX_set_default_passwd_cb: def(CPtr, CPtr) thin abi("C") -> None
    var SSL_CTX_set_session_id_context: def(CPtr, CPtr, UInt32) thin abi(
        "C"
    ) -> c_int
    var SSL_CTX_set_alpn_protos: def(CPtr, CPtr, UInt32) thin abi("C") -> c_int
    var SSL_CTX_set_alpn_select_cb: def(CPtr, CPtr, CPtr) thin abi("C") -> None
    var SSL_select_next_proto: def(
        CPtr, CPtr, CPtr, UInt32, CPtr, UInt32
    ) thin abi("C") -> c_int
    var SSL_new: def(CPtr) thin abi("C") -> CPtr
    var SSL_free: def(CPtr) thin abi("C") -> None
    var SSL_set_bio: def(CPtr, CPtr, CPtr) thin abi("C") -> None
    var SSL_has_pending: def(CPtr) thin abi("C") -> c_int
    var SSL_set0_rbio: def(CPtr, CPtr) thin abi("C") -> None
    var SSL_ctrl: def(CPtr, c_int, Int, CPtr) thin abi("C") -> Int
    var SSL_set1_host: def(CPtr, CPtr) thin abi("C") -> c_int
    var SSL_set_hostflags: def(CPtr, UInt32) thin abi("C") -> None
    var SSL_get0_param: def(CPtr) thin abi("C") -> CPtr
    var X509_VERIFY_PARAM_set1_ip_asc: def(CPtr, CPtr) thin abi("C") -> c_int
    var SSL_set_connect_state: def(CPtr) thin abi("C") -> None
    var SSL_set_accept_state: def(CPtr) thin abi("C") -> None
    var SSL_do_handshake: def(CPtr) thin abi("C") -> c_int
    var SSL_read: def(CPtr, CPtr, c_int) thin abi("C") -> c_int
    var SSL_write: def(CPtr, CPtr, c_int) thin abi("C") -> c_int
    var SSL_shutdown: def(CPtr) thin abi("C") -> c_int
    var SSL_get_error: def(CPtr, c_int) thin abi("C") -> c_int
    var SSL_get_verify_result: def(CPtr) thin abi("C") -> Int
    var SSL_get_version: def(CPtr) thin abi("C") -> CPtr
    var SSL_get_current_cipher: def(CPtr) thin abi("C") -> CPtr
    var SSL_CIPHER_get_name: def(CPtr) thin abi("C") -> CPtr
    var SSL_get0_alpn_selected: def(CPtr, CPtr, CPtr) thin abi("C") -> None
    var SSL_get_servername: def(CPtr, c_int) thin abi("C") -> CPtr
    var X509_verify_cert_error_string: def(Int) thin abi("C") -> CPtr
    var ERR_get_error: def() thin abi("C") -> UInt64
    var ERR_error_string_n: def(UInt64, CPtr, Int) thin abi("C") -> None
    var ERR_clear_error: def() thin abi("C") -> None
    var BIO_s_mem: def() thin abi("C") -> CPtr
    var BIO_new: def(CPtr) thin abi("C") -> CPtr
    var BIO_new_mem_buf: def(CPtr, c_int) thin abi("C") -> CPtr
    var BIO_new_bio_pair: def(CPtr, Int, CPtr, Int) thin abi("C") -> c_int
    var BIO_nread0: def(CPtr, CPtr) thin abi("C") -> c_int
    var BIO_nread: def(CPtr, CPtr, c_int) thin abi("C") -> c_int
    var BIO_free: def(CPtr) thin abi("C") -> c_int
    var BIO_read: def(CPtr, CPtr, c_int) thin abi("C") -> c_int
    var BIO_write: def(CPtr, CPtr, c_int) thin abi("C") -> c_int
    var BIO_ctrl: def(CPtr, c_int, Int, CPtr) thin abi("C") -> Int
    var BIO_ctrl_pending: def(CPtr) thin abi("C") -> Int

    def __init__(out self) raises:
        var ssl_file: String
        var crypto_file: String
        comptime if CompilationTarget.is_macos():
            ssl_file = "libssl.3.dylib"
            crypto_file = "libcrypto.3.dylib"
        else:
            ssl_file = "libssl.so.3"
            crypto_file = "libcrypto.so.3"
        # libcrypto first: libssl needs it.
        self._crypto = _open(crypto_file)
        self._ssl = _open(ssl_file)
        ref s = self._ssl
        ref c = self._crypto
        self.OpenSSL_version_num = _sym[type_of(self.OpenSSL_version_num)](
            c, "OpenSSL_version_num"
        )
        self.TLS_client_method = _sym[type_of(self.TLS_client_method)](
            s, "TLS_client_method"
        )
        self.TLS_server_method = _sym[type_of(self.TLS_server_method)](
            s, "TLS_server_method"
        )
        self.SSL_CTX_new = _sym[type_of(self.SSL_CTX_new)](s, "SSL_CTX_new")
        self.SSL_CTX_free = _sym[type_of(self.SSL_CTX_free)](s, "SSL_CTX_free")
        self.SSL_CTX_ctrl = _sym[type_of(self.SSL_CTX_ctrl)](s, "SSL_CTX_ctrl")
        self.SSL_CTX_set_options = _sym[type_of(self.SSL_CTX_set_options)](
            s, "SSL_CTX_set_options"
        )
        self.SSL_CTX_set_verify = _sym[type_of(self.SSL_CTX_set_verify)](
            s, "SSL_CTX_set_verify"
        )
        self.SSL_CTX_set_default_verify_paths = _sym[
            type_of(self.SSL_CTX_set_default_verify_paths)
        ](s, "SSL_CTX_set_default_verify_paths")
        self.SSL_CTX_load_verify_locations = _sym[
            type_of(self.SSL_CTX_load_verify_locations)
        ](s, "SSL_CTX_load_verify_locations")
        self.SSL_CTX_use_certificate_chain_file = _sym[
            type_of(self.SSL_CTX_use_certificate_chain_file)
        ](s, "SSL_CTX_use_certificate_chain_file")
        self.SSL_CTX_use_PrivateKey_file = _sym[
            type_of(self.SSL_CTX_use_PrivateKey_file)
        ](s, "SSL_CTX_use_PrivateKey_file")
        self.SSL_CTX_set_default_passwd_cb = _sym[
            type_of(self.SSL_CTX_set_default_passwd_cb)
        ](s, "SSL_CTX_set_default_passwd_cb")
        self.SSL_CTX_set_session_id_context = _sym[
            type_of(self.SSL_CTX_set_session_id_context)
        ](s, "SSL_CTX_set_session_id_context")
        self.SSL_CTX_set_alpn_protos = _sym[
            type_of(self.SSL_CTX_set_alpn_protos)
        ](s, "SSL_CTX_set_alpn_protos")
        self.SSL_CTX_set_alpn_select_cb = _sym[
            type_of(self.SSL_CTX_set_alpn_select_cb)
        ](s, "SSL_CTX_set_alpn_select_cb")
        self.SSL_select_next_proto = _sym[type_of(self.SSL_select_next_proto)](
            s, "SSL_select_next_proto"
        )
        self.SSL_new = _sym[type_of(self.SSL_new)](s, "SSL_new")
        self.SSL_free = _sym[type_of(self.SSL_free)](s, "SSL_free")
        self.SSL_set_bio = _sym[type_of(self.SSL_set_bio)](s, "SSL_set_bio")
        self.SSL_has_pending = _sym[type_of(self.SSL_has_pending)](
            s, "SSL_has_pending"
        )
        self.SSL_set0_rbio = _sym[type_of(self.SSL_set0_rbio)](
            s, "SSL_set0_rbio"
        )
        self.SSL_ctrl = _sym[type_of(self.SSL_ctrl)](s, "SSL_ctrl")
        self.SSL_set1_host = _sym[type_of(self.SSL_set1_host)](
            s, "SSL_set1_host"
        )
        self.SSL_set_hostflags = _sym[type_of(self.SSL_set_hostflags)](
            s, "SSL_set_hostflags"
        )
        self.SSL_get0_param = _sym[type_of(self.SSL_get0_param)](
            s, "SSL_get0_param"
        )
        self.X509_VERIFY_PARAM_set1_ip_asc = _sym[
            type_of(self.X509_VERIFY_PARAM_set1_ip_asc)
        ](c, "X509_VERIFY_PARAM_set1_ip_asc")
        self.SSL_set_connect_state = _sym[type_of(self.SSL_set_connect_state)](
            s, "SSL_set_connect_state"
        )
        self.SSL_set_accept_state = _sym[type_of(self.SSL_set_accept_state)](
            s, "SSL_set_accept_state"
        )
        self.SSL_do_handshake = _sym[type_of(self.SSL_do_handshake)](
            s, "SSL_do_handshake"
        )
        self.SSL_read = _sym[type_of(self.SSL_read)](s, "SSL_read")
        self.SSL_write = _sym[type_of(self.SSL_write)](s, "SSL_write")
        self.SSL_shutdown = _sym[type_of(self.SSL_shutdown)](s, "SSL_shutdown")
        self.SSL_get_error = _sym[type_of(self.SSL_get_error)](
            s, "SSL_get_error"
        )
        self.SSL_get_verify_result = _sym[type_of(self.SSL_get_verify_result)](
            s, "SSL_get_verify_result"
        )
        self.SSL_get_version = _sym[type_of(self.SSL_get_version)](
            s, "SSL_get_version"
        )
        self.SSL_get_current_cipher = _sym[
            type_of(self.SSL_get_current_cipher)
        ](s, "SSL_get_current_cipher")
        self.SSL_CIPHER_get_name = _sym[type_of(self.SSL_CIPHER_get_name)](
            s, "SSL_CIPHER_get_name"
        )
        self.SSL_get0_alpn_selected = _sym[
            type_of(self.SSL_get0_alpn_selected)
        ](s, "SSL_get0_alpn_selected")
        self.SSL_get_servername = _sym[type_of(self.SSL_get_servername)](
            s, "SSL_get_servername"
        )
        self.X509_verify_cert_error_string = _sym[
            type_of(self.X509_verify_cert_error_string)
        ](c, "X509_verify_cert_error_string")
        self.ERR_get_error = _sym[type_of(self.ERR_get_error)](
            c, "ERR_get_error"
        )
        self.ERR_error_string_n = _sym[type_of(self.ERR_error_string_n)](
            c, "ERR_error_string_n"
        )
        self.ERR_clear_error = _sym[type_of(self.ERR_clear_error)](
            c, "ERR_clear_error"
        )
        self.BIO_s_mem = _sym[type_of(self.BIO_s_mem)](c, "BIO_s_mem")
        self.BIO_new = _sym[type_of(self.BIO_new)](c, "BIO_new")
        self.BIO_new_mem_buf = _sym[type_of(self.BIO_new_mem_buf)](
            c, "BIO_new_mem_buf"
        )
        self.BIO_new_bio_pair = _sym[type_of(self.BIO_new_bio_pair)](
            c, "BIO_new_bio_pair"
        )
        self.BIO_nread0 = _sym[type_of(self.BIO_nread0)](c, "BIO_nread0")
        self.BIO_nread = _sym[type_of(self.BIO_nread)](c, "BIO_nread")
        self.BIO_free = _sym[type_of(self.BIO_free)](c, "BIO_free")
        self.BIO_read = _sym[type_of(self.BIO_read)](c, "BIO_read")
        self.BIO_write = _sym[type_of(self.BIO_write)](c, "BIO_write")
        self.BIO_ctrl = _sym[type_of(self.BIO_ctrl)](c, "BIO_ctrl")
        self.BIO_ctrl_pending = _sym[type_of(self.BIO_ctrl_pending)](
            c, "BIO_ctrl_pending"
        )
        var v = self.OpenSSL_version_num()
        if v < 0x30500000:
            raise Error(
                "tls: found OpenSSL "
                + String(v >> 28)
                + "."
                + String((v >> 20) & 0xFF)
                + ", but 3.5 or later is needed"
            )

    def errors(self) -> String:
        """Drain this thread's OpenSSL error queue into one message."""
        var out = String()
        var buf = List[UInt8](length=256, fill=0)
        while True:
            var e = self.ERR_get_error()
            if e == 0:
                break
            self.ERR_error_string_n(e, Int(buf.unsafe_ptr()), len(buf))
            if out:
                out += "; "
            out += c_string(Int(buf.unsafe_ptr()))
        _ = buf^  # `errors` hands OpenSSL its address as an Int
        return out^
