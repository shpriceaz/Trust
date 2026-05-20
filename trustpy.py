"""TrustPy — TLS certificate trust checker.

Verifies that a host presents a certificate chain trusted by the system,
and reports the chain, validity dates, hostname match, and common issues.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import socket
import ssl
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse


CERT_DATE_FMT = "%b %d %H:%M:%S %Y %Z"


@dataclass
class CheckResult:
    host: str
    port: int
    trusted: bool
    hostname_matches: bool
    leaf: dict
    chain: list[dict] = field(default_factory=list)
    negotiated_protocol: Optional[str] = None
    negotiated_cipher: Optional[tuple] = None
    issues: list[str] = field(default_factory=list)
    error: Optional[str] = None


def _parse_target(target: str) -> tuple[str, int]:
    if "://" in target:
        u = urlparse(target)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme in ("https", "wss", "") else 443)
        return host, port
    if ":" in target and not target.startswith("["):
        host, _, port_s = target.rpartition(":")
        return host, int(port_s)
    return target, 443


def _parse_cert_dt(s: str) -> Optional[dt.datetime]:
    try:
        return dt.datetime.strptime(s, CERT_DATE_FMT).replace(tzinfo=dt.timezone.utc)
    except (ValueError, TypeError):
        return None


def _flatten_name(rdn_seq) -> dict:
    out: dict = {}
    for rdn in rdn_seq or ():
        for attr in rdn:
            k, v = attr
            out.setdefault(k, v)
    return out


def _summarize_cert(cert: dict) -> dict:
    subject = _flatten_name(cert.get("subject"))
    issuer = _flatten_name(cert.get("issuer"))
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    not_before = _parse_cert_dt(cert.get("notBefore", ""))
    not_after = _parse_cert_dt(cert.get("notAfter", ""))
    return {
        "subject": subject,
        "issuer": issuer,
        "sans": sans,
        "not_before": not_before,
        "not_after": not_after,
        "serial": cert.get("serialNumber"),
        "version": cert.get("version"),
    }


def _check_issues(leaf: dict, trusted: bool, hostname_matches: bool) -> list[str]:
    issues: list[str] = []
    now = dt.datetime.now(tz=dt.timezone.utc)

    nb, na = leaf.get("not_before"), leaf.get("not_after")
    if na and na < now:
        issues.append(f"certificate expired on {na.isoformat()}")
    elif na and (na - now) < dt.timedelta(days=14):
        days = (na - now).days
        issues.append(f"certificate expires in {days} day(s)")
    if nb and nb > now:
        issues.append(f"certificate not yet valid (starts {nb.isoformat()})")

    if not trusted:
        issues.append("chain is NOT trusted by the system trust store")
    if not hostname_matches:
        issues.append("hostname does not match certificate SAN/CN")

    if leaf and leaf.get("subject") and leaf["subject"] == leaf.get("issuer"):
        issues.append("certificate appears to be self-signed")

    return issues


def _decode_der(der: bytes) -> dict:
    """Parse a DER-encoded certificate into the same dict shape getpeercert() uses.

    Uses the private ssl._ssl._test_decode_cert which expects a PEM file path.
    Stable across CPython 3.x; the only stdlib option without extra deps.
    """
    try:
        from ssl import _ssl  # type: ignore[attr-defined]
    except ImportError:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        return _ssl._test_decode_cert(path)
    except Exception:
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _hostname_matches(parsed: dict, sni: str) -> bool:
    sans = [v for k, v in parsed.get("subjectAltName", ()) if k == "DNS"]
    cn = ""
    for rdn in parsed.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                cn = v
    candidates = sans or ([cn] if cn else [])
    sni_l = sni.lower()
    for pat in candidates:
        p = pat.lower()
        if p == sni_l:
            return True
        if p.startswith("*."):
            suffix = p[1:]
            if sni_l.endswith(suffix) and sni_l.count(".") == p.count("."):
                return True
    return False


def _retrieve(host: str, port: int, timeout: float, server_name: Optional[str]) -> CheckResult:
    sni = server_name or host
    leaf_summary: dict = {}
    chain_summary: list[dict] = []
    trusted = False
    hostname_matches = False
    proto: Optional[str] = None
    cipher: Optional[tuple] = None
    error: Optional[str] = None

    # First pass: strict verification against the system trust store.
    strict_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with strict_ctx.wrap_socket(raw, server_hostname=sni) as s:
                trusted = True
                hostname_matches = True
                proto = s.version()
                cipher = s.cipher()
                leaf = s.getpeercert()
                if leaf:
                    leaf_summary = _summarize_cert(leaf)
    except ssl.SSLCertVerificationError as e:
        error = f"verification failed: {e.verify_message or e.reason or str(e)}"
    except (socket.gaierror, socket.timeout, ConnectionError, OSError) as e:
        return CheckResult(
            host=host, port=port, trusted=False, hostname_matches=False,
            leaf={}, error=f"connection failed: {e}",
        )

    # Second pass: insecure fetch so we can still describe the cert on failure.
    if not leaf_summary:
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with insecure.wrap_socket(raw, server_hostname=sni) as s:
                    proto = proto or s.version()
                    cipher = cipher or s.cipher()
                    der = s.getpeercert(binary_form=True)
                    if der:
                        parsed = _decode_der(der)
                        if parsed:
                            leaf_summary = _summarize_cert(parsed)
                            hostname_matches = _hostname_matches(parsed, sni)
        except (socket.gaierror, socket.timeout, ConnectionError, OSError) as e:
            if not leaf_summary:
                return CheckResult(
                    host=host, port=port, trusted=trusted, hostname_matches=hostname_matches,
                    leaf={}, error=error or f"connection failed: {e}",
                )

    if leaf_summary:
        chain_summary = [leaf_summary]

    issues = _check_issues(leaf_summary, trusted, hostname_matches)
    return CheckResult(
        host=host, port=port, trusted=trusted, hostname_matches=hostname_matches,
        leaf=leaf_summary, chain=chain_summary,
        negotiated_protocol=proto, negotiated_cipher=cipher,
        issues=issues, error=error,
    )


def _fmt_dt(d: Optional[dt.datetime]) -> str:
    if not d:
        return "?"
    delta = d - dt.datetime.now(tz=dt.timezone.utc)
    days = delta.days
    rel = f"in {days}d" if days >= 0 else f"{-days}d ago"
    return f"{d.isoformat()}  ({rel})"


def _print_report(r: CheckResult) -> None:
    ok = r.trusted and r.hostname_matches and not any("expired" in i for i in r.issues)
    badge = "TRUSTED" if ok else "UNTRUSTED"
    print(f"=== {r.host}:{r.port} -- {badge} ===")

    if r.error:
        print(f"  error: {r.error}")

    if r.negotiated_protocol:
        suite = r.negotiated_cipher[0] if r.negotiated_cipher else "?"
        print(f"  protocol: {r.negotiated_protocol}   cipher: {suite}")

    if r.leaf:
        s = r.leaf
        cn = s["subject"].get("commonName", "?")
        iss_cn = s["issuer"].get("commonName", "?")
        iss_o = s["issuer"].get("organizationName", "")
        print(f"  subject CN: {cn}")
        print(f"  issuer:     {iss_cn}" + (f"  ({iss_o})" if iss_o else ""))
        print(f"  not before: {_fmt_dt(s['not_before'])}")
        print(f"  not after:  {_fmt_dt(s['not_after'])}")
        if s["sans"]:
            sans = ", ".join(s["sans"][:8])
            more = "" if len(s["sans"]) <= 8 else f" (+{len(s['sans']) - 8} more)"
            print(f"  SAN DNS:    {sans}{more}")
        if s.get("serial"):
            print(f"  serial:     {s['serial']}")

    print(f"  hostname match: {'yes' if r.hostname_matches else 'NO'}")
    print(f"  trusted by OS:  {'yes' if r.trusted else 'NO'}")

    if r.issues:
        print("  issues:")
        for i in r.issues:
            print(f"    - {i}")
    else:
        print("  issues: none")


def check_host(target: str, timeout: float = 10.0, server_name: Optional[str] = None) -> CheckResult:
    host, port = _parse_target(target)
    if not host:
        return CheckResult(
            host=target, port=0, trusted=False, hostname_matches=False,
            leaf={}, error="could not parse host from target",
        )
    return _retrieve(host, port, timeout, server_name)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="trustpy",
        description="Check TLS certificate trust for one or more hosts.",
    )
    p.add_argument(
        "targets", nargs="+",
        help="host[:port] or URL (e.g. example.com, https://example.com, example.com:8443)",
    )
    p.add_argument("--timeout", type=float, default=10.0, help="socket timeout seconds (default: 10)")
    p.add_argument("--sni", default=None, help="override Server Name Indication value")
    args = p.parse_args(argv)

    any_bad = False
    for t in args.targets:
        r = check_host(t, timeout=args.timeout, server_name=args.sni)
        _print_report(r)
        print()
        if not (r.trusted and r.hostname_matches) or any("expired" in i for i in r.issues):
            any_bad = True
    return 1 if any_bad else 0


if __name__ == "__main__":
    sys.exit(main())
