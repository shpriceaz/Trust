"""TrustPy chain checker (all-chains variant).

Verifies a local certificate file against the system trust store.

Accepts a PEM bundle (leaf + intermediates) or a single DER cert.
  --ca-file PATH        append more intermediates from a PEM file
  --trust-anchor PATH   add additional trusted root CAs (besides the OS store)
  --name DNS            override the DNS name used for server-mode verification
  --chain-only          skip server-specific rules (SAN required, EKU serverAuth)
  -all                  enumerate every valid trust chain, not just the first
                        (implies --chain-only; only meaningful in chain-only mode)
"""

# `from __future__ import annotations` makes ALL type hints in this file lazy
# (stored as strings). Lets you write Python 3.10+ generic syntax like
# `list[Certificate]` and `tuple[int, str]` even on older interpreters, and
# avoids the runtime cost of evaluating type expressions at function definition.
from __future__ import annotations

# -----------------------------------------------------------------------------
# Standard library imports
# -----------------------------------------------------------------------------
import argparse              # parsing command-line arguments
import datetime as dt        # certificate validity dates
import ssl                   # used to access the OS trust store on each platform
import sys                   # platform detection + process exit code
import warnings              # silence cryptography deprecation warnings
from pathlib import Path     # file-system paths (cross-platform, slash-friendly)
from typing import Optional  # Optional[X] is shorthand for "X or None"

# -----------------------------------------------------------------------------
# Third-party imports (cryptography library -- pip install cryptography)
# -----------------------------------------------------------------------------
# `x509` is the module for parsing/inspecting X.509 certificates.
from cryptography import x509
# Raised when verifying a digital signature fails. We catch it during chain
# walking when a candidate parent's public key does NOT validate a child cert.
from cryptography.exceptions import InvalidSignature
# `hashes` is used here for SHA-256 fingerprints (cert identity comparison).
from cryptography.hazmat.primitives import hashes
# This particular warning fires when loading some legacy CA certs with
# non-positive serial numbers. We silence it because we can't fix the certs --
# they ship with the OS trust store.
from cryptography.utils import CryptographyDeprecationWarning
# OIDs (Object Identifiers) are the unique numeric IDs that PKIX uses to name
# extensions and attributes. ExtensionOID gives constants for extension names;
# NameOID gives constants for Distinguished Name attributes (CN, O, C, ...).
from cryptography.x509.oid import ExtensionOID, NameOID
# The cryptography library's high-level path-validation API. PolicyBuilder
# constructs an RFC 5280-style verifier. Store is a set of trusted roots.
# VerificationError is raised when path validation fails.
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError


# -----------------------------------------------------------------------------
# Certificate loading helpers
# -----------------------------------------------------------------------------

def _load_certs(path: Path) -> list[x509.Certificate]:
    """Load one or more certificates from a file (auto-detect PEM vs DER vs P7B).

    PEM files start with `-----BEGIN CERTIFICATE-----` lines and can contain
    multiple certs concatenated (a "PEM bundle"). DER files are raw binary and
    contain exactly one cert. P7B (PKCS#7) files are a container format that
    wraps one or more certs inside a SignedData structure -- they come in both
    PEM (`-----BEGIN PKCS7-----`) and DER-encoded forms.
    """
    data = path.read_bytes()
    # Check for PEM-encoded P7B before the generic PEM check, because a P7B
    # PEM block starts with `-----BEGIN PKCS7-----`, not `-----BEGIN CERTIFICATE-----`.
    # load_pem_x509_certificates would silently return [] on a PKCS7 block.
    if b"-----BEGIN PKCS7-----" in data:
        return list(pkcs7.load_pem_pkcs7_certificates(data))
    if b"-----BEGIN" in data:
        # `load_pem_x509_certificates` returns an iterable -- wrap in list() so
        # callers can index/len/loop multiple times.
        return list(x509.load_pem_x509_certificates(data))
    # DER: could be a raw cert or a DER-encoded P7B. Try PKCS#7 first since
    # a raw cert would fail the PKCS#7 parser quickly with a clear exception.
    try:
        certs = list(pkcs7.load_der_pkcs7_certificates(data))
        if certs:
            return certs
    except Exception:
        pass
    return [x509.load_der_x509_certificate(data)]


def _load_der_quiet(ders) -> list[x509.Certificate]:
    """Load DER cert bytes into Certificate objects, suppressing legacy warnings.

    `warnings.catch_warnings()` is a context manager that snapshots and restores
    the warning filter list -- changes inside the `with` block are local.
    """
    out: list[x509.Certificate] = []
    with warnings.catch_warnings():
        # Some shipped roots have RFC-noncompliant serials; cryptography emits
        # CryptographyDeprecationWarning. We can't fix the OS certs, so silence.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        for d in ders:
            try:
                out.append(x509.load_der_x509_certificate(d))
            except Exception:
                # If a cert in the OS store is malformed we just skip it rather
                # than crash. Verification can still succeed via other roots.
                pass
    return out


def _system_anchors_and_intermediates() -> tuple[list[x509.Certificate], list[x509.Certificate]]:
    """Return (anchors, intermediates) from the OS trust stores.

    Why split them?
      - "Trust anchors" are self-signed (or otherwise designated) certs that
        the chain MUST terminate at. These are the actual trusted roots.
      - "Intermediates" are NOT trust anchors -- they're just candidate
        bridging certs that help complete a chain from leaf to root.

    Platform behavior:

    Windows: the OS exposes TWO distinct stores via Crypto API:
      - "ROOT" = Trusted Root Certification Authorities (real anchors)
      - "CA"   = Intermediate Certification Authorities (bridge certs only)
    Python's ssl.get_ca_certs() merges them into a flat list with no labels.
    To keep things correct we query each store separately via the lower-level
    `ssl.enum_certificates()` function (which only exists on Windows).

    Linux/macOS: OpenSSL's `set_default_verify_paths()` configures where
    OpenSSL itself looks for trust roots at verify time, but does NOT load
    them into Python's view. As a result `ssl.get_ca_certs()` typically
    returns an empty list on these platforms. Instead we read the CA bundle
    file directly using `ssl.get_default_verify_paths()`, which returns:
      .cafile - a single PEM file with all roots concatenated
                (e.g. /etc/ssl/certs/ca-certificates.crt on Debian/Ubuntu)
      .capath - a directory of individual PEM files (Fedora/RHEL-style)
    These platforms ship root anchors only -- there's no separate intermediate
    pool concept -- so the intermediates list is empty on non-Windows.

    On macOS specifically, the OpenSSL paths may NOT match the actual macOS
    Keychain trust store. For full Keychain integration you'd need the third-
    party `truststore` package; users can supplement with --trust-anchor.
    """
    if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
        # enum_certificates yields (cert_bytes, encoding, trust_purpose) tuples.
        # We only need the bytes here. The `_enc` and `_trust` names use a
        # leading underscore by convention to signal "intentionally unused".
        root_ders = [c for c, _enc, _trust in ssl.enum_certificates("ROOT")]
        ca_ders = [c for c, _enc, _trust in ssl.enum_certificates("CA")]
        return _load_der_quiet(root_ders), _load_der_quiet(ca_ders)

    # Linux/macOS path: read OpenSSL's configured CA bundle directly.
    # get_default_verify_paths() is part of stdlib `ssl` -- it returns a
    # DefaultVerifyPaths NamedTuple describing OpenSSL's compiled-in trust
    # locations. The cafile is the common case on Debian/Ubuntu/Alpine.
    paths = ssl.get_default_verify_paths()
    anchors: list[x509.Certificate] = []

    if paths.cafile:
        cafile = Path(paths.cafile)
        if cafile.is_file():
            try:
                anchors = _load_certs(cafile)
            except Exception:
                # If the file is unreadable or malformed we don't crash --
                # we fall through to capath / get_ca_certs below.
                pass

    if not anchors and paths.capath:
        # capath is a directory containing individual PEM files (one cert
        # per file, named by hash). Iterate the directory; load each file.
        # Catch per-file errors to be robust against junk entries.
        capath = Path(paths.capath)
        if capath.is_dir():
            for f in capath.iterdir():
                if f.is_file():
                    try:
                        anchors.extend(_load_certs(f))
                    except Exception:
                        pass

    if not anchors:
        # Last-resort fallback: get_ca_certs(). Typically empty on Linux/macOS
        # but may have content if some library called load_verify_locations()
        # earlier in the process.
        ctx = ssl.create_default_context()
        anchors = _load_der_quiet(ctx.get_ca_certs(binary_form=True))

    return anchors, []


def _system_anchors() -> list[x509.Certificate]:
    # Tuple-unpacking assignment: `_` is a throwaway variable name (Python
    # convention) for values we don't care about.
    anchors, _ = _system_anchors_and_intermediates()
    return anchors


def _system_store(extra_anchors: Optional[list[x509.Certificate]] = None) -> Store:
    """Build a cryptography `Store` from the OS anchors plus any extras.

    `Store` is what PolicyBuilder accepts as the trust root set in server mode.
    """
    anchors = _system_anchors()
    if extra_anchors:
        anchors = anchors + extra_anchors
    return Store(anchors)


# -----------------------------------------------------------------------------
# Certificate inspection helpers
# -----------------------------------------------------------------------------

def _sans(cert: x509.Certificate) -> list[str]:
    """Return DNS-typed Subject Alternative Names, or [] if extension missing."""
    try:
        # Extensions are accessed by OID. get_extension_for_oid raises
        # ExtensionNotFound if the cert doesn't carry this extension.
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        return list(ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        return []


def _first_dns_name(cert: x509.Certificate) -> Optional[str]:
    """Pick a concrete DNS name from the cert for use with build_server_verifier.

    cryptography's `DNSName()` constructor rejects wildcards like `*.foo.com`,
    so when only wildcards are present we substitute "www." in place of "*."
    to get a name the verifier will accept.
    """
    sans = _sans(cert)
    for name in sans:
        if not name.startswith("*."):
            return name
    if sans:
        return "www." + sans[0][2:]  # `s[2:]` slices off the first 2 chars ("*.")
    # Fall back to Common Name (CN) if no SAN present.
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn:
        v = cn[0].value
        # Ternary expression: `result_if_true if condition else result_if_false`
        return ("www." + v[2:]) if v.startswith("*.") else v
    return None


def _not_before(cert: x509.Certificate) -> dt.datetime:
    """Return notBefore as a timezone-aware UTC datetime.

    Newer cryptography versions (>= 42) expose `not_valid_before_utc` which is
    already tz-aware. Older versions had `not_valid_before` returning a naive
    datetime (no tz). We try the new name first and fall back -- the
    `getattr(obj, name, default)` form is the idiomatic way to handle that.
    """
    nb = getattr(cert, "not_valid_before_utc", None)
    return nb if nb else cert.not_valid_before.replace(tzinfo=dt.timezone.utc)


def _not_after(cert: x509.Certificate) -> dt.datetime:
    na = getattr(cert, "not_valid_after_utc", None)
    return na if na else cert.not_valid_after.replace(tzinfo=dt.timezone.utc)


def _fmt_dt(d: dt.datetime) -> str:
    """Format a datetime as ISO + relative-from-now (e.g. 'in 54d' / '43d ago')."""
    delta = d - dt.datetime.now(tz=dt.timezone.utc)
    days = delta.days
    rel = f"in {days}d" if days >= 0 else f"{-days}d ago"
    return f"{d.isoformat()}  ({rel})"


def _print_cert(cert: x509.Certificate, label: str) -> None:
    """Print a one-paragraph summary of a single cert."""
    print(f"  [{label}]")
    # `.rfc4514_string()` formats a Distinguished Name in RFC 4514 syntax,
    # e.g. "CN=example.com,O=Foo,C=US" -- standard one-line DN representation.
    print(f"    subject:    {cert.subject.rfc4514_string()}")
    print(f"    issuer:     {cert.issuer.rfc4514_string()}")
    print(f"    not before: {_fmt_dt(_not_before(cert))}")
    print(f"    not after:  {_fmt_dt(_not_after(cert))}")
    # format(n, 'X') produces hex uppercase without the "0x" prefix.
    print(f"    serial:     {format(cert.serial_number, 'X')}")
    # cert.fingerprint(hashes.SHA256()) returns raw bytes; .hex() makes it readable.
    print(f"    sha256:     {cert.fingerprint(hashes.SHA256()).hex()}")
    sans = _sans(cert)
    if sans:
        shown = ", ".join(sans[:8])
        more = "" if len(sans) <= 8 else f" (+{len(sans) - 8} more)"
        print(f"    SAN DNS:    {shown}{more}")


def _date_issues(cert: x509.Certificate) -> list[str]:
    """Return human-readable strings for any date-validity problems."""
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


# -----------------------------------------------------------------------------
# Chain validation -- single-chain walker (original behavior)
# -----------------------------------------------------------------------------

def _verify_chain_only(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    anchors: list[x509.Certificate],
    max_depth: int = 16,
) -> tuple[list[x509.Certificate], Optional[str]]:
    """Walk leaf -> issuer -> ... -> self-signed root, signature-checking each link.

    Returns (chain_built_so_far, error_string_or_None).
    Stops at the first successful chain it finds.
    """
    chain: list[x509.Certificate] = [leaf]
    pool = list(intermediates)
    current = leaf

    # Build an index of anchors keyed by their subject DN (in DER form).
    # `dict.setdefault(key, default)` is shorthand for "if key not in dict,
    # set it to default; then return dict[key]" -- here used to append-to-list.
    anchor_by_subject: dict[bytes, list[x509.Certificate]] = {}
    for a in anchors:
        anchor_by_subject.setdefault(a.subject.public_bytes(), []).append(a)
    # Set of SHA-256 fingerprints for O(1) "is this cert in the anchor set?".
    anchor_fps = {a.fingerprint(hashes.SHA256()) for a in anchors}

    # Bounded loop -- prevents infinite loops on adversarial inputs (loops).
    # `range(N)` produces 0..N-1; `for _ in range(N)` is "do N times without
    # needing the iteration index". The underscore is just a "don't care" name.
    for _ in range(max_depth):
        # If self-signed, this is as high as the chain can go.
        if current.subject == current.issuer:
            if current.fingerprint(hashes.SHA256()) in anchor_fps:
                return chain, None
            return chain, f"chain ends at untrusted self-signed cert: {current.subject.rfc4514_string()}"

        # Look for the issuer in the supplied intermediates first.
        parent: Optional[x509.Certificate] = None
        for c in pool:
            if c.subject == current.issuer:
                try:
                    # verify_directly_issued_by checks: signature is valid,
                    # subject DNs chain, and key-usage permits cert signing.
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
            if current.fingerprint(hashes.SHA256()) in anchor_fps:
                return chain, None
            return chain, f"no trusted issuer found for: {current.subject.rfc4514_string()}"

        chain.append(parent)
        current = parent

    return chain, f"chain exceeded max depth of {max_depth}"


# -----------------------------------------------------------------------------
# Chain validation -- ALL-CHAINS enumeration (new functionality)
# -----------------------------------------------------------------------------

def _find_all_chains(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    anchors: list[x509.Certificate],
    max_depth: int = 16,
) -> list[list[x509.Certificate]]:
    """Enumerate every valid trust chain from `leaf` to a trust anchor.

    A "valid trust chain" here is a sequence of certs c[0..n] where:
      - c[0] is the leaf
      - each c[i+1] is signed by c[i+1]'s key being the parent of c[i]
        (cryptographically verified)
      - c[n] is in the trust anchor set
      - no cert appears twice in the chain (no cycles)
      - n <= max_depth

    Differences from `_verify_chain_only`:
      - Explores ALL valid parents at each step (not just the first).
      - Records every termination, not just the first to succeed.
      - When a cert is non-self-signed but already in the anchor set, we record
        the chain there AND continue exploring upward -- this surfaces longer
        chains (e.g., installed intermediate -> its real root).

    Algorithm: depth-first search (DFS) with a recursive helper. The `path`
    list is mutated in place during recursion (push before recurse, pop after)
    which is the standard backtracking pattern.
    """
    # Pre-index intermediates and anchors by their subject DN so we can find
    # candidate parents for a given issuer in O(1) instead of scanning the
    # whole pool. Dict values are lists because multiple certs can share a DN
    # (renewed certs, cross-signs, etc.).
    intermediates_by_subject: dict[bytes, list[x509.Certificate]] = {}
    for c in intermediates:
        intermediates_by_subject.setdefault(c.subject.public_bytes(), []).append(c)
    anchors_by_subject: dict[bytes, list[x509.Certificate]] = {}
    for a in anchors:
        anchors_by_subject.setdefault(a.subject.public_bytes(), []).append(a)
    # Set of anchor fingerprints for O(1) "is this cert an anchor?" lookups.
    anchor_fps: set[bytes] = {a.fingerprint(hashes.SHA256()) for a in anchors}

    # Output list. We mutate this from inside the nested `dfs` closure.
    all_chains: list[list[x509.Certificate]] = []

    def dfs(path: list[x509.Certificate]) -> None:
        """Recursive DFS step. `path` is the chain built so far, leaf at [0]."""
        current = path[-1]                                # the topmost cert
        current_fp = current.fingerprint(hashes.SHA256())

        # CASE 1 -- self-signed cert (a possible "root").
        # If it's in the anchor set, this is a complete valid chain. If not,
        # the chain is untrusted and we abandon this branch.
        # Either way, we cannot climb higher: a self-signed cert is its own
        # parent, so following the issuer link would loop.
        if current.subject == current.issuer:
            if current_fp in anchor_fps:
                # list(path) makes a SHALLOW COPY -- we need a snapshot
                # because `path` keeps getting mutated by the backtracking.
                all_chains.append(list(path))
            return

        # CASE 2 -- safety net against pathological/adversarial inputs.
        # The cryptography library's policy module rejects chains longer than
        # 8; we use 16 here for diagnostics. Without this, malformed PKIs
        # with cycles could blow the stack.
        if len(path) > max_depth:
            return

        # Gather every candidate parent. A "candidate" is any cert (from
        # intermediates pool OR anchor set) whose subject DN matches the
        # current cert's issuer DN AND whose public key actually validates
        # the current cert's signature.
        issuer_key = current.issuer.public_bytes()
        candidates = (
            intermediates_by_subject.get(issuer_key, [])
            + anchors_by_subject.get(issuer_key, [])
        )

        # Deduplicate candidates by fingerprint -- the same cert may appear
        # in both the intermediates pool and the anchor set.
        seen_fps: set[bytes] = set()
        valid_parents: list[x509.Certificate] = []
        for cand in candidates:
            cand_fp = cand.fingerprint(hashes.SHA256())
            if cand_fp in seen_fps:
                continue
            seen_fps.add(cand_fp)

            # Cycle check: skip if this cert is already in the current path.
            # The walrus-operator-free form: build a set comprehension of
            # path fingerprints. Could be cached but rarely worth it at this
            # chain length.
            if any(c.fingerprint(hashes.SHA256()) == cand_fp for c in path):
                continue

            # CRYPTO CHECK: does the candidate's key actually sign `current`?
            # `verify_directly_issued_by` verifies: signature, name chaining,
            # and key usage permits issuance. Raises on failure.
            try:
                current.verify_directly_issued_by(cand)
            except (InvalidSignature, ValueError, TypeError):
                continue

            valid_parents.append(cand)

        # CASE 3 -- non-self-signed cert that's in the anchor set.
        # An installed intermediate (e.g., loaded as a trust anchor by the
        # user/OS) is itself a valid termination point. Record the chain here
        # AND keep exploring upward to find longer chains too.
        if current_fp in anchor_fps:
            all_chains.append(list(path))

        # CASE 4 -- recurse into every valid parent.
        # For each parent we push onto the path, recurse, then pop (the
        # backtracking pattern: push -> explore -> undo).
        for parent in valid_parents:
            path.append(parent)
            dfs(path)
            path.pop()

    dfs([leaf])
    return all_chains


# -----------------------------------------------------------------------------
# Reporting
# -----------------------------------------------------------------------------

def _chain_label(i: int, n: int) -> str:
    """Label a cert position in a chain: leaf, intN, or root."""
    if i == 0:
        return "leaf"
    if i == n - 1:
        return "root"
    return f"int {i}"


def _print_chain(chain: list[x509.Certificate]) -> None:
    """Print a single chain in human-readable form."""
    n = len(chain)
    for i, c in enumerate(chain):
        # Try to use Common Name for readability; fall back to RFC 4514 string.
        cn_attrs = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        # `cn_attrs[0].value if cn_attrs else ""` -- conditional expression
        # (Python's ternary). Read as: "first attribute's value, if any exist".
        cn = cn_attrs[0].value if cn_attrs else ""
        print(f"  {i}. [{_chain_label(i, n)}] {cn or c.subject.rfc4514_string()}")


def check(
    cert_file: Path,
    ca_file: Optional[Path],
    name: Optional[str],
    chain_only: bool,
    trust_anchor_file: Optional[Path],
    all_chains: bool,
) -> int:
    """Top-level: load files, run verification, print report. Returns exit code."""
    certs = _load_certs(cert_file)
    if not certs:
        print(f"error: no certificates found in {cert_file}")
        return 2

    leaf = certs[0]
    intermediates = certs[1:]
    if ca_file:
        # `+=` on a list extends it in place (equivalent to .extend()).
        intermediates += _load_certs(ca_file)

    extra_anchors: list[x509.Certificate] = []
    if trust_anchor_file:
        extra_anchors = _load_certs(trust_anchor_file)

    # `-all` implies chain-only mode (server-mode policy can't enumerate paths).
    if all_chains:
        chain_only = True

    print(f"=== {cert_file} ===")
    print(f"  certificates in file: {len(certs)} (1 leaf + {len(certs) - 1} intermediate(s))")
    if ca_file:
        print(f"  extra intermediates from --ca-file: {len(_load_certs(ca_file))}")
    if extra_anchors:
        print(f"  extra trust anchors from --trust-anchor: {len(extra_anchors)}")
    mode_label = "chain-only (all chains)" if all_chains else ("chain-only" if chain_only else "server")
    print(f"  mode: {mode_label}")
    print()

    print("LEAF:")
    _print_cert(leaf, "leaf")
    for i, c in enumerate(intermediates, start=1):
        print()
        print(f"INTERMEDIATE {i}:")
        _print_cert(c, f"intermediate {i}")
    print()

    # Collect date issues across every cert in the file.
    issues: list[str] = []
    for i, c in enumerate(certs):
        for msg in _date_issues(c):
            issues.append(f"cert[{i}] {msg}")

    # State for the result section.
    trusted = False
    chain: list[x509.Certificate] = []
    chains: list[list[x509.Certificate]] = []  # only used for `-all`
    verify_error: Optional[str] = None
    verify_name: Optional[str] = None
    hint: Optional[str] = None

    # ---------------- ALL-CHAINS MODE ----------------
    if all_chains:
        sys_anchors, sys_intermediates = _system_anchors_and_intermediates()
        anchors = sys_anchors + extra_anchors
        pool = intermediates + sys_intermediates
        chains = _find_all_chains(leaf, pool, anchors)
        trusted = len(chains) > 0
        if not trusted:
            verify_error = "no valid chain found from leaf to any trust anchor"
        print("Verification mode: chain-only (no SAN/EKU server checks), enumerating ALL chains")
        if sys.platform == "win32":
            print(f"  OS anchors (ROOT store): {len(sys_anchors)} | "
                  f"OS intermediates (CA store): {len(sys_intermediates)}")
    # ---------------- SINGLE-CHAIN CHAIN-ONLY MODE ----------------
    elif chain_only:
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
    # ---------------- SERVER MODE (default) ----------------
    else:
        verify_name = name or _first_dns_name(leaf)
        if verify_name is None:
            verify_error = "no DNS name available (no SAN, no CN); pass --name or use --chain-only"
        else:
            try:
                store = _system_store(extra_anchors)
                # build_server_verifier enforces full RFC 5280 + Web PKI rules:
                # the leaf must have a SAN, must declare serverAuth EKU, etc.
                verifier = PolicyBuilder().store(store).build_server_verifier(x509.DNSName(verify_name))
                chain = list(verifier.verify(leaf, intermediates))
                trusted = True
            except VerificationError as e:
                verify_error = str(e)
                if "subjectAltName" in verify_error or "serverAuth" in verify_error:
                    hint = "this looks like a non-server cert; try --chain-only or -all"
            except ValueError as e:
                verify_error = f"invalid DNS name {verify_name!r}: {e}"
        print(f"Verification name: {verify_name or '(none)'}")

    # ---------------- REPORT ----------------
    if all_chains:
        if trusted:
            print(f"Result: TRUSTED -- found {len(chains)} valid chain(s)")
            for idx, ch in enumerate(chains, start=1):
                print(f"\nChain #{idx} (length {len(ch)}):")
                _print_chain(ch)
        else:
            print(f"Result: UNTRUSTED -- {verify_error}")
    elif trusted:
        print(f"Result: TRUSTED -- chain length {len(chain)}")
        print("Built chain (leaf -> root):")
        _print_chain(chain)
    else:
        print(f"Result: UNTRUSTED -- {verify_error}")
        if hint:
            print(f"Hint: {hint}")

    if issues:
        print("\nDate issues:")
        for i in issues:
            print(f"  - {i}")
    elif trusted and not all_chains:
        print("Date issues: none")

    # Exit code: 0 = trusted & no expiry, 1 = anything else. `any(...)` is a
    # short-circuit OR across a generator -- True as soon as one item matches.
    return 0 if trusted and not any("expired" in i for i in issues) else 1


# -----------------------------------------------------------------------------
# Argument parsing + entry point
# -----------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="trust_chain_all",
        description="Verify a local certificate file's trust chain(s) against the system trust store.",
    )
    # Positional argument (no leading dashes). `type=Path` runs the input
    # through pathlib.Path() automatically.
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
    # `action="store_true"` makes a flag: presence -> True, absence -> False.
    p.add_argument(
        "--chain-only", action="store_true",
        help="verify chain + signatures + trust anchor only; skip server-cert rules",
    )
    # Single-dash long option. Note: `dest="all_chains"` is required because
    # `all` would shadow Python's built-in function of the same name, and
    # `args.all` would be confusing.
    p.add_argument(
        "-all", action="store_true", dest="all_chains",
        help="enumerate ALL valid trust chains (implies --chain-only)",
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

    return check(
        args.cert_file, args.ca_file, args.name,
        args.chain_only, args.trust_anchor, args.all_chains,
    )


# `__name__ == "__main__"` is True when this file is run directly, False when
# it's imported as a module from another file. Standard Python entry-point idiom.
if __name__ == "__main__":
    sys.exit(main())
