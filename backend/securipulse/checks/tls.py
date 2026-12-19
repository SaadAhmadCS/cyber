"""SSL/TLS inspection and transport security.

* For http:// targets: flags that traffic is unencrypted (Info for lab
  targets, Medium for public sites).
* For https:// targets: validates the certificate chain and host name, checks
  expiry, the negotiated protocol and cipher, and whether legacy TLS 1.0/1.1
  is still accepted.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl

from ..context import ScanContext
from ..cvss import V
from ..models import Finding

NAME = "SSL/TLS"
A02 = "A02:2021 Cryptographic Failures"
WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "anon")


def _connect(host: str, ip: str, port: int, verify: bool, version: ssl.TLSVersion | None = None,
             timeout: float = 6.0) -> dict:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return {
                "version": tls.version(),
                "cipher": tls.cipher(),
                "cert": tls.getpeercert(),
                "cert_bin": tls.getpeercert(binary_form=True),
            }


def _not_after(cert_bin: bytes) -> dt.datetime | None:
    """Parse notAfter from a DER certificate without extra dependencies."""
    try:
        from cryptography import x509  # optional, usually installed with other deps
        c = x509.load_der_x509_certificate(cert_bin)
        na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=dt.timezone.utc)
        return na
    except Exception:  # noqa: BLE001
        return None


async def run(ctx: ScanContext) -> None:
    if not ctx.is_https:
        lab = ctx.scope.is_lab
        await ctx.add(Finding(
            "tls.no_https", "Site served over unencrypted HTTP", A02, "CWE-319", ctx.target,
            "All traffic, including passwords and session cookies, travels in plaintext and can be "
            "read or modified by anyone on the network path."
            + (" (Rated informational because this is a local lab target.)" if lab else ""),
            evidence=f"Scheme of {ctx.target} is http://",
            cvss_vector=None if lab else V["plaintext_http"], confidence="confirmed"))
        return

    ip = ctx.scope.addresses[0] if ctx.scope.addresses else ctx.host
    loop = asyncio.get_running_loop()

    # 1) Certificate validation (chain + hostname).
    try:
        info = await loop.run_in_executor(None, _connect, ctx.host, ip, ctx.port, True)
        verified = True
    except ssl.SSLCertVerificationError as exc:
        verified = False
        await ctx.add(Finding(
            "tls.cert_invalid", "TLS certificate is not trusted", A02, "CWE-295", ctx.target,
            "Browsers will show a security warning, and users who click through can be "
            "man-in-the-middled. Use a certificate from a trusted CA (e.g. Let's Encrypt).",
            evidence=f"{exc.verify_message} (code {exc.verify_code})",
            cvss_vector=V["tls_expired"], confidence="confirmed"))
        try:
            info = await loop.run_in_executor(None, _connect, ctx.host, ip, ctx.port, False)
        except (OSError, ssl.SSLError) as exc2:
            await ctx.log(f"TLS connection failed: {exc2}", "warning")
            return
    except (OSError, ssl.SSLError) as exc:
        await ctx.log(f"TLS connection failed: {exc}", "warning")
        return

    ctx.technologies.setdefault("TLS", info["version"] or "")

    # 2) Expiry.
    not_after = _not_after(info["cert_bin"]) if info.get("cert_bin") else None
    if not_after is None and info.get("cert") and info["cert"].get("notAfter"):
        not_after = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(info["cert"]["notAfter"]),
                                              tz=dt.timezone.utc)
    if not_after is not None:
        days = (not_after - dt.datetime.now(dt.timezone.utc)).days
        if days < 0:
            await ctx.add(Finding(
                "tls.cert_expired", "TLS certificate has expired", A02, "CWE-298", ctx.target,
                f"The certificate expired {-days} days ago ({not_after:%Y-%m-%d}).",
                evidence=f"notAfter={not_after.isoformat()}", cvss_vector=V["tls_expired"],
                confidence="confirmed"))
        elif days < 30:
            await ctx.add(Finding(
                "tls.cert_expiring", "TLS certificate expires soon", A02, "CWE-298", ctx.target,
                f"The certificate expires in {days} days ({not_after:%Y-%m-%d}). Automate renewal.",
                evidence=f"notAfter={not_after.isoformat()}", cvss_vector=V["cors_wildcard"],
                confidence="confirmed"))

    # 3) Negotiated cipher.
    cipher = info.get("cipher") or ("", "", 0)
    if any(m in (cipher[0] or "") for m in WEAK_CIPHER_MARKERS) or (cipher[2] or 256) < 128:
        await ctx.add(Finding(
            "tls.weak_cipher", "Weak TLS cipher suite negotiated", A02, "CWE-327", ctx.target,
            "The server preferred a cipher with known cryptographic weaknesses.",
            evidence=f"{cipher[0]} ({cipher[1]}, {cipher[2]} bits)", cvss_vector=V["tls_weak"],
            confidence="confirmed"))

    # 4) Legacy protocols still accepted?
    legacy = []
    for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        try:
            await loop.run_in_executor(None, _connect, ctx.host, ip, ctx.port, False, version, 4.0)
            legacy.append(version.name)
        except (OSError, ssl.SSLError, ValueError):
            continue
    if legacy:
        await ctx.add(Finding(
            "tls.legacy_protocol", "Deprecated TLS protocol versions enabled", A02, "CWE-326",
            ctx.target,
            f"The server still accepts {', '.join(legacy)}, which are deprecated (RFC 8996) and "
            "vulnerable to downgrade attacks. Allow only TLS 1.2 and 1.3.",
            evidence=", ".join(legacy) + " handshake succeeded", cvss_vector=V["tls_weak"],
            confidence="confirmed"))
    await ctx.log(f"TLS: {info['version']} {cipher[0]}, certificate "
                  f"{'trusted' if verified else 'NOT trusted'}")
