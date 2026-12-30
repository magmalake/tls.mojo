# Security

This library has **not had an independent security review**. It is provided "as
is", without warranties of any kind: see sections 7 and 8 of the
[license](LICENSE).

## Reporting a problem

Please report a vulnerability in this library privately, through
[GitHub's form](https://github.com/magmalake/tls.mojo/security/advisories/new),
not in a public issue. Only the latest release gets fixes, on a best-effort
basis.

Report problems in OpenSSL itself
[to the OpenSSL project](https://openssl-library.org/policies/general/security-policy/).

## Keeping OpenSSL up to date

The cryptography and the TLS protocol are OpenSSL's, from the package installed
in your environment. A new release of this library is not needed to get an
OpenSSL fix: run `pixi update openssl ca-certificates` in your project.
