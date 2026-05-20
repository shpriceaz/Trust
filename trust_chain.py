"""TrustPy chain checker -- verifies a local certificate file against the system trust store.

Accepts a PEM bundle (leaf + intermediates) or a single DER cert. Optional
--ca-file appends more intermediates; --name overrides the DNS name used for
verification (otherwise the first SAN DNS entry from the leaf is used).
"""

from __future__ import annotations

import argparse
import datetime as dt
import ssl
import sys
import warnings
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import ExtensionOID, NameOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError


def _load_certs(path: Path) -> list[x509.Certificate]:
    data = path.read_bytes()
    if b"-----BEGIN" in data:
        return list(x509.load_pem_x509_certificates(data))
    return [x509.load_der_x509_certificate(data)]


def _load_der_quiet(ders) -> list[x509.Certificate]:
    out: list[x509.Certificate] = []
    with warnings.catch_warnings():
        # Some shipped roots have RFC-noncompliant serials; suppress the warning.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        for d in ders:
            try:
                out.append(x509.load_der_x509_certificate(d))
            except Exception:
                pass
    return out


def _system_anchors_and_intermediates() -> tuple[list[x509.Certificate], list[x509.Certificate]]:
    """Return (anchors, intermediates) from the OS trust stores.

    On Windows, distinguishes the ROOT store (real trust anchors) from the CA
    store (intermediates -- candidate parents only, never anchors). On other
    platforms, ssl.get_ca_certs() returns the system CA bundle which is treated
    as anchors (typical for Linux/macOS where only roots are exposed).
    """
    if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
        root_ders = [c for c, _enc, _trust in ssl.enum_certificates("ROOT")]
        ca_ders = [c for c, _enc, _trust in ssl.enum_certificates("CA")]
        return _load_der_quiet(root_ders), _load_der_quiet(ca_ders)
    ctx = ssl.create_default_context()
    return _load_der_quiet(ctx.get_ca_certs(binary_form=True)), []


def _system_anchors() -> list[x509.Certificate]:
    anchors, _ = _system_anchors_and_intermediates()
    return anchors


def _system_store(extra_anchors: Optional[list[x509.Certificate]] = None) -> Store:
    anchors = _system_anchors()
    if extra_anchors:
        anchors = anchors + extra_anchors
    return Store(anchors)


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        return list(ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        return []


def _first_dns_name(cert: x509.Certificate) -> Optional[str]:
    sans = _sans(cert)
    # Prefer a concrete (non-wildcard) SAN for verifier construction.
    for name in sans:
        if not name.startswith("*."):
            return name
    if sans:
        # Wildcard only: substitute a concrete leftmost label.
        return "www." + sans[0][2:]
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn:
        v = cn[0].value
        return ("www." + v[2:]) if v.startswith("*.") else v
    return None


def _not_before(cert: x509.Certificate) -> dt.datetime:
    nb = getattr(cert, "not_valid_before_utc", None)
    return nb if nb else cert.not_valid_before.replace(tzinfo=dt.timezone.utc)


def _not_after(cert: x509.Certificate) -> dt.datetime:
    na = getattr(cert, "not_valid_after_utc", None)
    return na if na else cert.not_valid_after.replace(tzinfo=dt.timezone.utc)


def _fmt_dt(d: dt.datetime) -> str:
    delta = d - dt.datetime.now(tz=dt.timezone.utc)
    days = delta.days
    rel = f"in {days}d" if days >= 0 else f"{-days}d ago"
    return f"{d.isoformat()}  ({rel})"


def _print_cert(cert: x509.Certificate, label: str) -> None:
    print(f"  [{label}]")
    print(f"    subject:    {cert.subject.rfc4514_string()}")
    print(f"    issuer:     {cert.issuer.rfc4514_string()}")
    print(f"    not before: {_fmt_dt(_not_before(cert))}")
    print(f"    not after:  {_fmt_dt(_not_after(cert))}")
    print(f"    serial:     {format(cert.serial_number, 'X')}")
    print(f"    sha256:     {cert.fingerprint(hashes.SHA256()).hex()}")
    sans = _sans(cert)
    if sans:
        shown = ", ".join(sans[:8])
        more = "" if len(sans) <= 8 else f" (+{len(sans) - 8} more)"
        print(f"    SAN DNS:    {shown}{more}")


def _date_issues(cert: x509.Certificate) -> list[str]:
    now = dt.datetime.now(tz=dt.timezone.utc)
    issues: list[str] = []
    nb, na = _not_before(cert), _not_after(cert)
    if na < now:
        issues.append(f"certificate expired on {na.isoformat()}")
    elif (na - now) < dt.timedelta(days=14):
        issues.append(f"certificate expires in {(na - now).days} day(s)")
    if nb > now:
        issues.append(f"certificate not yet valid (starts {nb.isoformat()})")
    return issues


def _verify_chain_only(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    anchors: list[x509.Certificate],
    max_depth: int = 16,
) -> tuple[list[x509.Certificate], Optional[str]]:
    """Walk leaf -> issuer -> ... -> self-signed root, signature-checking each link.

    Skips server-specific checks (SAN, EKU=serverAuth). Keeps climbing through
    trust anchors (rather than stopping at the first one) so the full PKI
    hierarchy is shown when intermediates are installed in the trust store.
    Returns the built chain and an error string (or None on success).
    """
    chain: list[x509.Certificate] = [leaf]
    pool = list(intermediates)
    current = leaf

    anchor_by_subject: dict[bytes, list[x509.Certificate]] = {}
    for a in anchors:
        anchor_by_subject.setdefault(a.subject.public_bytes(), []).append(a)
    anchor_fps = {a.fingerprint(hashes.SHA256()) for a in anchors}

    for _ in range(max_depth):
        # If self-signed: chain terminates here. Must be in anchors to be trusted.
        if current.subject == current.issuer:
            if current.fingerprint(hashes.SHA256()) in anchor_fps:
                return chain, None
            return chain, f"chain ends at untrusted self-signed cert: {current.subject.rfc4514_string()}"

        # Find parent: prefer supplied intermediates, fall back to anchors.
        parent: Optional[x509.Certificate] = None
        for c in pool:
            if c.subject == current.issuer:
                try:
                    current.verify_directly_issued_by(c)
                    parent = c
                    pool.remove(c)
                    break
                except (InvalidSignature, ValueError, TypeError):
                    continue
        if parent is None:
            for a in anchor_by_subject.get(current.issuer.public_bytes(), ()):
                try:
                    current.verify_directly_issued_by(a)
                    parent = a
                    break
                except (InvalidSignature, ValueError, TypeError):
                    continue

        if parent is None:
            # No parent found. If current itself is an anchor, accept as terminus.
            if current.fingerprint(hashes.SHA256()) in anchor_fps:
                return chain, None
            return chain, f"no trusted issuer found for: {current.subject.rfc4514_string()}"

        chain.append(parent)
        current = parent

    return chain, f"chain exceeded max depth of {max_depth}"


def check(
    cert_file: Path,
    ca_file: Optional[Path],
    name: Optional[str],
    chain_only: bool,
    trust_anchor_file: Optional[Path],
) -> int:
    certs = _load_certs(cert_file)
    if not certs:
        print(f"error: no certificates found in {cert_file}")
        return 2

    leaf = certs[0]
    intermediates = certs[1:]
    if ca_file:
        intermediates += _load_certs(ca_file)

    extra_anchors: list[x509.Certificate] = []
    if trust_anchor_file:
        extra_anchors = _load_certs(trust_anchor_file)

    print(f"=== {cert_file} ===")
    print(f"  certificates in file: {len(certs)} (1 leaf + {len(certs) - 1} intermediate(s))")
    if ca_file:
        print(f"  extra intermediates from --ca-file: {len(_load_certs(ca_file))}")
    if extra_anchors:
        print(f"  extra trust anchors from --trust-anchor: {len(extra_anchors)}")
    print(f"  mode: {'chain-only' if chain_only else 'server'}")
    print()

    print("LEAF:")
    _print_cert(leaf, "leaf")
    for i, c in enumerate(intermediates, start=1):
        print()
        print(f"INTERMEDIATE {i}:")
        _print_cert(c, f"intermediate {i}")
    print()

    issues: list[str] = []
    for i, c in enumerate(certs):
        for msg in _date_issues(c):
            issues.append(f"cert[{i}] {msg}")

    trusted = False
    chain: list[x509.Certificate] = []
    verify_error: Optional[str] = None
    verify_name: Optional[str] = None
    hint: Optional[str] = None

    if chain_only:
        sys_anchors, sys_intermediates = _system_anchors_and_intermediates()
        anchors = sys_anchors + extra_anchors
        pool = intermediates + sys_intermediates
        chain, err = _verify_chain_only(leaf, pool, anchors)
        if err is None:
            trusted = True
        else:
            verify_error = err
        print("Verification mode: chain-only (no SAN/EKU server checks)")
        if sys.platform == "win32":
            print(f"  OS anchors (ROOT store): {len(sys_anchors)} | "
                  f"OS intermediates (CA store): {len(sys_intermediates)}")
    else:
        verify_name = name or _first_dns_name(leaf)
        if verify_name is None:
            verify_error = "no DNS name available (no SAN, no CN); pass --name or use --chain-only"
        else:
            try:
                store = _system_store(extra_anchors)
                verifier = PolicyBuilder().store(store).build_server_verifier(x509.DNSName(verify_name))
                chain = list(verifier.verify(leaf, intermediates))
                trusted = True
            except VerificationError as e:
                verify_error = str(e)
                if "subjectAltName" in verify_error or "serverAuth" in verify_error:
                    hint = "this looks like a non-server cert; try --chain-only"
            except ValueError as e:
                verify_error = f"invalid DNS name {verify_name!r}: {e}"
        print(f"Verification name: {verify_name or '(none)'}")

    if trusted:
        print(f"Result: TRUSTED -- chain length {len(chain)}")
        print("Built chain (leaf -> root):")
        for i, c in enumerate(chain):
            tag = "leaf" if i == 0 else ("root" if i == len(chain) - 1 else f"int {i}")
            cn = ""
            cn_attrs = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if cn_attrs:
                cn = cn_attrs[0].value
            print(f"  {i}. [{tag}] {cn or c.subject.rfc4514_string()}")
    else:
        print(f"Result: UNTRUSTED -- {verify_error}")
        if hint:
            print(f"Hint: {hint}")

    if issues:
        print("Date issues:")
        for i in issues:
            print(f"  - {i}")
    elif trusted:
        print("Date issues: none")

    return 0 if trusted and not any("expired" in i for i in issues) else 1


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="trust_chain",
        description="Verify a local certificate file's trust chain against the system trust store.",
    )
    p.add_argument("cert_file", type=Path, help="path to certificate (PEM bundle or DER)")
    p.add_argument(
        "--ca-file", type=Path, default=None,
        help="optional PEM file with extra intermediate certificates",
    )
    p.add_argument(
        "--trust-anchor", type=Path, default=None, dest="trust_anchor",
        help="optional PEM file with additional trusted root CAs (added to system store)",
    )
    p.add_argument(
        "--name", default=None,
        help="DNS name to verify against (default: first SAN/CN from the leaf)",
    )
    p.add_argument(
        "--chain-only", action="store_true",
        help="verify chain + signatures + trust anchor only; skip server-cert rules (SAN, serverAuth EKU)",
    )
    args = p.parse_args(argv)

    if not args.cert_file.is_file():
        print(f"error: cert file not found: {args.cert_file}")
        return 2
    if args.ca_file and not args.ca_file.is_file():
        print(f"error: --ca-file not found: {args.ca_file}")
        return 2
    if args.trust_anchor and not args.trust_anchor.is_file():
        print(f"error: --trust-anchor not found: {args.trust_anchor}")
        return 2

    return check(args.cert_file, args.ca_file, args.name, args.chain_only, args.trust_anchor)


if __name__ == "__main__":
    sys.exit(main())
