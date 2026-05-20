"""read_cert.py -- display the contents of an X.509 certificate file (PEM or DER)."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa


def _load(path: Path) -> list[x509.Certificate]:
    data = path.read_bytes()
    if b"-----BEGIN" in data:
        return list(x509.load_pem_x509_certificates(data))
    return [x509.load_der_x509_certificate(data)]


def _not_before(c: x509.Certificate) -> dt.datetime:
    nb = getattr(c, "not_valid_before_utc", None)
    return nb if nb else c.not_valid_before.replace(tzinfo=dt.timezone.utc)


def _not_after(c: x509.Certificate) -> dt.datetime:
    na = getattr(c, "not_valid_after_utc", None)
    return na if na else c.not_valid_after.replace(tzinfo=dt.timezone.utc)


def _fmt_dt(d: dt.datetime) -> str:
    now = dt.datetime.now(tz=dt.timezone.utc)
    delta = d - now
    days = delta.days
    rel = f"in {days}d" if days >= 0 else f"EXPIRED {-days}d ago"
    return f"{d.strftime('%Y-%m-%d %H:%M:%S UTC')}  ({rel})"


def _key_info(c: x509.Certificate) -> str:
    pub = c.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size}-bit"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC {pub.curve.name} ({pub.key_size}-bit)"
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA {pub.key_size}-bit"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448"
    return type(pub).__name__




def _section(title: str) -> None:
    print(f"  -- {title} " + "-" * (50 - len(title)))


def display(cert: x509.Certificate, index: int | None = None) -> None:
    label = "" if index is None else f" #{index}"
    print(f"\n{'=' * 60}")
    print(f"  CERTIFICATE{label}")
    print(f"{'=' * 60}")

    # Identity
    _section("Subject")
    print(f"    {cert.subject.rfc4514_string()}")

    _section("Issuer")
    print(f"    {cert.issuer.rfc4514_string()}")

    # Validity
    _section("Validity")
    print(f"    Not Before : {_fmt_dt(_not_before(cert))}")
    print(f"    Not After  : {_fmt_dt(_not_after(cert))}")

    # Key & Signature
    _section("Public Key")
    print(f"    Algorithm  : {_key_info(cert)}")
    pub_bytes = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    print(f"    Size       : {len(pub_bytes)} bytes (DER)")

    _section("Signature")
    try:
        sig_str = f"{cert.signature_hash_algorithm.name.upper()} with {_key_info(cert).split()[0]}, OID {cert.signature_algorithm_oid.dotted_string}"
    except Exception:
        sig_str = cert.signature_algorithm_oid.dotted_string
    print(f"    {sig_str}")

    # Identifiers
    _section("Identifiers")
    print(f"    Version    : v{cert.version.value + 1}")
    print(f"    Serial     : {format(cert.serial_number, 'X')}")
    print(f"    SHA-256    : {cert.fingerprint(hashes.SHA256()).hex()}")
    print(f"    SHA-1      : {cert.fingerprint(hashes.SHA1()).hex()}")  # noqa: S303

    # Extensions
    if cert.extensions:
        _section("Extensions")

    for ext in cert.extensions:
        val = ext.value
        critical = " [critical]" if ext.critical else ""

        if isinstance(val, x509.SubjectAlternativeName):
            dns = val.get_values_for_type(x509.DNSName)
            ips = val.get_values_for_type(x509.IPAddress)
            emails = val.get_values_for_type(x509.RFC822Name)
            uris = val.get_values_for_type(x509.UniformResourceIdentifier)
            print(f"    Subject Alternative Names{critical}")
            for n in dns:
                print(f"      DNS : {n}")
            for ip in ips:
                print(f"      IP  : {ip}")
            for e in emails:
                print(f"      Email : {e}")
            for u in uris:
                print(f"      URI : {u}")

        elif isinstance(val, x509.BasicConstraints):
            ca = "Yes" if val.ca else "No"
            pl = str(val.path_length) if val.path_length is not None else "unlimited"
            print(f"    Basic Constraints{critical}")
            print(f"      CA             : {ca}")
            if val.ca:
                print(f"      Path Length    : {pl}")

        elif isinstance(val, x509.KeyUsage):
            uses = []
            for attr in ("digital_signature", "content_commitment", "key_encipherment",
                         "data_encipherment", "key_agreement", "key_cert_sign",
                         "crl_sign", "encipher_only", "decipher_only"):
                try:
                    if getattr(val, attr):
                        uses.append(attr.replace("_", " "))
                except x509.ExtensionNotFound:
                    pass
            print(f"    Key Usage{critical}")
            print(f"      {', '.join(uses) or '(none)'}")

        elif isinstance(val, x509.ExtendedKeyUsage):
            print(f"    Extended Key Usage{critical}")
            for oid in val:
                print(f"      {getattr(oid, '_name', oid.dotted_string)}")

        elif isinstance(val, x509.SubjectKeyIdentifier):
            print(f"    Subject Key Identifier{critical}")
            print(f"      {val.digest.hex()}")

        elif isinstance(val, x509.AuthorityKeyIdentifier):
            print(f"    Authority Key Identifier{critical}")
            if val.key_identifier:
                print(f"      {val.key_identifier.hex()}")

        elif isinstance(val, x509.CRLDistributionPoints):
            print(f"    CRL Distribution Points{critical}")
            for dp in val:
                if dp.full_name:
                    for name in dp.full_name:
                        print(f"      {name.value}")

        elif isinstance(val, x509.AuthorityInformationAccess):
            print(f"    Authority Information Access{critical}")
            for ad in val:
                print(f"      {ad.access_method._name if hasattr(ad.access_method, '_name') else ad.access_method.dotted_string}: {ad.access_location.value}")

        elif isinstance(val, x509.CertificatePolicies):
            print(f"    Certificate Policies{critical}")
            for policy in val:
                print(f"      {policy.policy_identifier.dotted_string}")

        else:
            print(f"    {ext.oid.dotted_string}{critical}")
            print(f"      (raw value -- {type(val).__name__})")

    print()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="read_cert",
        description="Display the contents of an X.509 certificate (PEM or DER).",
    )
    p.add_argument("cert_file", type=Path, help="path to certificate file")
    args = p.parse_args(argv)

    if not args.cert_file.is_file():
        print(f"error: file not found: {args.cert_file}")
        return 2

    certs = _load(args.cert_file)
    print(f"File: {args.cert_file}  ({len(certs)} certificate(s))")

    for i, cert in enumerate(certs):
        display(cert, index=i if len(certs) > 1 else None)

    return 0


if __name__ == "__main__":
    sys.exit(main())
