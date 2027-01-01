"""Certificate checks for the connection to the firewall.

Every request carries an API key that controls the firewall, so there is no way
to turn verification off. This module holds the parts that explain a failure.
"""

from __future__ import annotations

import ipaddress
import ssl
from pathlib import Path

# OpenSSL X509_V_ERR_* codes; the ssl module does not name them.
_NAME_MISMATCH_CODES = frozenset({62, 64})
_EXPIRED_OR_NOT_YET_VALID_CODES = frozenset({9, 10})


def ca_bundle_problem(path: str) -> str | None:
    """Say why *path* cannot serve as OPNSENSE_CA_BUNDLE, or return None."""
    prefix = f"OPNSENSE_CA_BUNDLE={path} cannot be used"
    if not Path(path).is_file():
        return (
            f"{prefix}: no file there. It must be a PEM file with the CA certificate."
        )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cafile=path)
    except ssl.SSLError as exc:
        return (
            f"{prefix}: not a PEM file with a CA certificate "
            f"({exc.reason or 'unreadable content'})."
        )
    except OSError as exc:
        return f"{prefix}: {exc.strerror or type(exc).__name__}."
    if not context.cert_store_stats()["x509"]:
        return f"{prefix}: it contains no certificate."
    return None


def verification_error(exc: BaseException) -> ssl.SSLCertVerificationError | None:
    """Find the certificate error that requests and urllib3 wrapped in *exc*."""
    seen: set[int] = set()
    waiting: list[object] = [exc]
    while waiting:
        current = waiting.pop()
        if not isinstance(current, BaseException) or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return current
        waiting += [
            *current.args,
            getattr(current, "reason", None),
            current.__cause__,
            current.__context__,
        ]
    return None


def _is_ip_address(host: str) -> bool:
    """Whether *host*, with or without brackets and a port, is an IP address."""
    bare = host[1:].partition("]")[0] if host.startswith("[") else host
    if bare.count(":") == 1:
        bare = bare.partition(":")[0]
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        return False
    return True


def explain_verification_error(
    host: str, error: ssl.SSLCertVerificationError, ca_bundle: str | None
) -> str:
    """Name the reason and the setting to check, for the caller to act on."""
    if error.verify_code in _NAME_MISMATCH_CODES:
        if _is_ip_address(host):
            hint = (
                "OPNSENSE_FIREWALL_HOST is an IP address, and the certificate "
                "does not cover it. Set it to the DNS name in the certificate, or "
                "issue a certificate that lists the address."
            )
        else:
            hint = "Set OPNSENSE_FIREWALL_HOST to a name that the certificate covers."
    elif error.verify_code in _EXPIRED_OR_NOT_YET_VALID_CODES:
        hint = "Renew the certificate on the firewall, and check both clocks."
    elif ca_bundle:
        hint = (
            f"Check that OPNSENSE_CA_BUNDLE={ca_bundle} holds the CA that signed "
            "the certificate, and that OPNSENSE_FIREWALL_HOST is the right host."
        )
    else:
        hint = (
            "Check that OPNSENSE_FIREWALL_HOST is the right host and that it sends "
            "its full certificate chain. For a private CA or a self-signed "
            "certificate, set OPNSENSE_CA_BUNDLE to its PEM file."
        )
    return (
        f"The TLS certificate of the firewall {host} failed verification: "
        f"{error.verify_message}. The request was not sent. {hint}"
    )
