"""Small, dependency-light helpers shared by every module."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import socket
import threading
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

VIDEO_NSID = "org.consentvid.video"
CONSENT_NSID = "org.consentvid.consent"
# The V2 record formats (docs/lexicon-v2.md). Writers write only V2; readers
# accept both, and a consent only ever binds a video of its own version.
VIDEO_V2_NSID = "org.consentvid.videoV2"
CONSENT_V2_NSID = "org.consentvid.consentV2"
VIDEO_NSIDS = (VIDEO_NSID, VIDEO_V2_NSID)
CONSENT_NSIDS = (CONSENT_NSID, CONSENT_V2_NSID)
RECORD_NSIDS = VIDEO_NSIDS + CONSENT_NSIDS
# video collection -> its consent collection, and back.
CONSENT_FOR_VIDEO = {VIDEO_NSID: CONSENT_NSID, VIDEO_V2_NSID: CONSENT_V2_NSID}
VIDEO_FOR_CONSENT = {c: v for v, c in CONSENT_FOR_VIDEO.items()}

# Syntax per atproto.com/specs (did, nsid, record-key). Deliberately strict:
# these strings end up in public records and manifests.
# Always used with fullmatch: '$' also matches before a trailing newline.
_DID_RE = re.compile(r"did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]")
# Domain-authority segments may not end in '-' (atproto.com/specs/nsid);
# total length is capped separately (_NSID_MAX).
_NSID_RE = re.compile(
    r"[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+"
    r"\.[a-zA-Z]([a-zA-Z0-9]{0,62})?"
)
_DID_MAX, _NSID_MAX, _HANDLE_MAX = 2048, 317, 253
# Record keys of type 'tid' (atproto.com/specs/tid): 13 base32-sortable
# characters, the first limited so the top bit of the 64-bit value is 0.
TID_RE = re.compile(r"[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}")
_TID_ALPHABET = "234567abcdefghijklmnopqrstuvwxyz"
# Handles under these TLDs must never resolve (atproto.com/specs/handle).
# '.test' is for development only and also refused here.
DISALLOWED_HANDLE_TLDS = frozenset(
    {"alt", "arpa", "example", "internal", "invalid", "local", "localhost", "onion", "test"}
)
_RKEY_RE = re.compile(r"[a-zA-Z0-9._:~-]{1,512}")
_HANDLE_RE = re.compile(
    r"([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
)


# Strict IPFS CID syntax: CIDv1 in lowercase base32 ('b...') or CIDv0 ('Qm...').
# Anything else (paths, '../', query strings) must never be interpolated into
# a gateway or pinning-service URL.
_IPFS_CID_RE = re.compile(r"b[a-z2-7]{20,}|Qm[1-9A-HJ-NP-Za-km-z]{44}")


def is_ipfs_cid(s) -> bool:
    return isinstance(s, str) and bool(_IPFS_CID_RE.fullmatch(s))


def has_control_or_space(s: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or 0x7F <= ord(ch) < 0xA0 for ch in s)


# Characters that can change how a terminal (or a reader) displays text:
# C0/C1 controls (ESC, CR, BEL, ...), format characters (bidi overrides,
# zero-width joiners) and the Unicode line/paragraph separators.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def has_unsafe_chars(s: str) -> bool:
    return any(unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in s)


def safe_text(s) -> str:
    """``s`` (anything; non-strings via str()) with every control, format and
    line-separator character replaced by a visible escape (\\x1b, \\u202e).
    Use for every untrusted string printed to a terminal."""
    if not isinstance(s, str):
        s = str(s)
    out = []
    for ch in s:
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            o = ord(ch)
            out.append(f"\\x{o:02x}" if o < 0x100 else (f"\\u{o:04x}" if o < 0x10000 else f"\\U{o:08x}"))
        else:
            out.append(ch)
    return "".join(out)


_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".lan", ".home", ".corp", ".intranet")
_HEX_LABEL_RE = re.compile(r"0x[0-9a-f]*")
# A host name as an HTTP client will contact it: ASCII letters, digits and
# hyphens only (internationalised names in xn-- punycode form). Anything else
# ('%3F', '#', '@', U+3002 and other full stops that IDNA maps to '.') makes
# the string we check differ from the host the client connects to.
_LDH_LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def is_ldh_host(host) -> bool:
    """True if ``host`` (a trailing dot allowed) is a pure ASCII LDH name:
    labels of 1-63 letters/digits/hyphens, no leading or trailing hyphen."""
    if not isinstance(host, str) or not host.isascii():
        return False
    h = host.lower()
    h = h.removesuffix(".")
    return bool(h) and len(h) <= 253 and all(_LDH_LABEL_RE.fullmatch(lab) for lab in h.split("."))


def check_public_host(host: str | None, *, resolve: bool = False) -> None:
    """Raise ValueError unless ``host`` is a public DNS name.

    Refuses IP literals in every spelling a URL parser or ``inet_aton``
    accepts (127.1, 0x7f.0.0.1, 2130706433, [::1]), names whose last label is
    numeric (WHATWG "ends in a number": parsed as IPv4), localhost and
    private-use suffixes. With ``resolve=True`` the name is also looked up
    (:func:`public_addresses`): refused if ANY address is not public, and
    the lookup's own error (an OSError) is raised when it fails, so nothing
    is contacted unchecked."""
    h = _checked_host_name(host)
    if resolve:
        public_addresses(h)


def _checked_host_name(host) -> str:
    """``host`` lowercased without a trailing dot, if it is a public DNS
    name by syntax (see check_public_host); else ValueError."""
    if not host or not isinstance(host, str):
        raise ValueError("no host")
    h = host.lower().rstrip(".")
    bare = h.strip("[]")
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP address hosts are not allowed: {host}")
    try:
        socket.inet_aton(bare)
    except (OSError, ValueError):
        pass
    else:
        raise ValueError(f"IP address hosts are not allowed: {host}")
    last = h.rsplit(".", 1)[-1]
    if last.isdigit() or _HEX_LABEL_RE.fullmatch(last):
        raise ValueError(f"host ends in a number (parsed as an IP address): {host}")
    if h == "localhost" or h.endswith(_PRIVATE_SUFFIXES) or "." not in h:
        raise ValueError(f"non-public host: {host}")
    if any(ch in h for ch in "[]%/\\@ ") or has_control_or_space(h) or not is_ldh_host(host):
        raise ValueError(f"malformed host: {host!r}")
    return h


# IPv6 ranges that ipaddress calls global (on some Python versions) but that
# embed or reach an IPv4 address (so a private one can hide inside), are not
# one host at all, or are not public: NAT64 (RFC 6052, RFC 8215),
# IPv4-compatible, IPv4-mapped and IPv4-translated (RFC 2765 SIIT), 6to4,
# Teredo, and the deprecated site-local fec0::/10 (RFC 3879).
_NON_HOST_V6_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "::/96",
        "::ffff:0:0/96",
        "::ffff:0:0:0/96",
        "2002::/16",
        "2001::/32",
        "fec0::/10",
    )
)
# Public IPv6 unicast is allocated from 2000::/3 only (RFC 4291, IANA);
# anything else is refused before the exclusions above apply.
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")


def is_public_address(addr) -> bool:
    """Is ``addr`` (an IP address string) a public unicast host address?"""
    try:
        ip = ipaddress.ip_address(str(addr).split("%", 1)[0])
    except ValueError:
        return False
    if not ip.is_global or ip.is_multicast:
        return False
    if ip.version == 4:
        return True
    return ip in _GLOBAL_UNICAST_V6 and not any(ip in net for net in _NON_HOST_V6_NETS)


# Addresses a host name was checked at, reused by the connection that
# follows (identity's network backend) so the name is not looked up again
# between the check and the connect (DNS rebinding).
PIN_TTL = 300.0
# socket.getaddrinfo has no timeout of its own (a hostile authoritative DNS
# server could hold a lookup for the resolver's full retry schedule):
# lookups run in a helper thread and are given up after this many seconds.
DNS_TIMEOUT = 15.0
_pins: dict[str, tuple[float, tuple[str, ...]]] = {}
_pins_lock = threading.Lock()


def _getaddrinfo(host: str, timeout: float) -> list:
    """socket.getaddrinfo(host, 443) within ``timeout`` seconds; TimeoutError
    (an OSError, so callers treat it as a failed lookup) past it. The lookup
    thread is a daemon and finishes on its own."""
    box: dict = {}

    def run() -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except BaseException as e:  # noqa: BLE001 — handed to the caller
            box["error"] = e

    t = threading.Thread(target=run, name="consentvid-dns", daemon=True)
    t.start()
    t.join(max(0.0, timeout))
    if t.is_alive():
        raise TimeoutError(f"DNS lookup of {host} took longer than {timeout:.0f}s")
    if "error" in box:
        raise box["error"]
    return box["infos"]


def public_addresses(host: str, *, timeout: float | None = None) -> tuple[str, ...]:
    """The addresses of the public host name ``host``, every one checked
    with is_public_address, in resolver order. A lookup within PIN_TTL
    returns the same (pinned) answer. Raises ValueError for a non-public
    name or address, and the resolver's OSError when the lookup fails or
    takes longer than ``timeout`` (default DNS_TIMEOUT) seconds."""
    import time

    h = _checked_host_name(host)
    with _pins_lock:
        hit = _pins.get(h)
    if hit is not None and time.monotonic() - hit[0] <= PIN_TTL:
        return hit[1]
    try:
        infos = _getaddrinfo(h, DNS_TIMEOUT if timeout is None else min(timeout, DNS_TIMEOUT))
    except (UnicodeError, ValueError) as e:
        raise ValueError(f"cannot look up {host!r}: {e}") from None
    addrs: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if not is_public_address(addr):
            raise ValueError(f"{host} resolves to a non-public address {addr}")
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise socket.gaierror(socket.EAI_NONAME, f"no addresses for {host}")
    with _pins_lock:
        _pins[h] = (time.monotonic(), tuple(addrs))
    return tuple(addrs)


def clear_address_pins() -> None:
    with _pins_lock:
        _pins.clear()


def url_host_port_error(value: str) -> str | None:
    """Why the https URL ``value`` doesn't name a public host on the default
    port (no DNS lookup), or None."""
    from urllib.parse import urlsplit

    try:
        u = urlsplit(value)
        host, port = u.hostname, u.port
    except ValueError as e:
        return f"is not a valid URL ({e})"
    if port not in (None, 443):
        return f"must not name a port other than 443 (got {port})"
    try:
        check_public_host(host)
    except ValueError as e:
        return f"must name a public host ({e})"
    return None


def https_url_error(value) -> str | None:
    """Why ``value`` is not a plain public https URL, or None if it is."""
    from urllib.parse import urlsplit

    if not isinstance(value, str) or not value:
        return "must be a non-empty string"
    if has_control_or_space(value):
        return "must not contain whitespace or control characters"
    if not value.isascii():
        # IDNA maps U+3002 etc. to '.', so the host a client contacts would
        # differ from the one checked. Give internationalised names as xn--.
        return "must be ASCII (use xn-- punycode for internationalised names)"
    try:
        u = urlsplit(value)
        host = u.hostname
        userinfo = u.username is not None or u.password is not None
        u.port  # noqa: B018 — raises ValueError on a malformed port
    except ValueError as e:
        return f"is not a valid URL ({e})"
    if u.scheme != "https":
        return "must be an https:// URL"
    if not host:
        return "must name a host"
    if userinfo:
        return "must not contain credentials (user@host)"
    return None


@dataclass(frozen=True)
class AtUri:
    did: str
    collection: str
    rkey: str

    def __str__(self) -> str:
        return f"at://{self.did}/{self.collection}/{self.rkey}"


def parse_at_uri(uri: str, collection: str | None = None) -> AtUri:
    """Parse a record AT-URI (at://<did>/<nsid>/<rkey>). Raises ValueError.

    Only DID authorities are accepted: a handle-based URI is mutable (handles
    change hands), which is unacceptable for a consent reference.
    """
    if not isinstance(uri, str) or not uri.startswith("at://"):
        raise ValueError(f"not an at:// URI: {uri!r}")
    parts = uri[len("at://") :].split("/")
    if len(parts) != 3:
        raise ValueError(f"expected at://<did>/<collection>/<rkey>: {uri!r}")
    did, coll, rkey = parts
    if not is_did(did):
        raise ValueError(f"AT-URI authority must be a DID: {uri!r}")
    if not is_nsid(coll):
        raise ValueError(f"invalid collection NSID in {uri!r}")
    if not is_record_key(rkey):
        raise ValueError(f"invalid record key in {uri!r}")
    if collection and coll != collection:
        raise ValueError(f"expected a {collection} record, got {coll}: {uri}")
    return AtUri(did, coll, rkey)


def is_did(s: str) -> bool:
    return isinstance(s, str) and len(s) <= _DID_MAX and bool(_DID_RE.fullmatch(s))


def is_nsid(s: str) -> bool:
    return isinstance(s, str) and len(s) <= _NSID_MAX and bool(_NSID_RE.fullmatch(s))


def is_record_key(s) -> bool:
    """Record key syntax (atproto.com/specs/record-key): 1-512 characters
    from [A-Za-z0-9._:~-], and not '.' or '..'."""
    return isinstance(s, str) and bool(_RKEY_RE.fullmatch(s)) and s not in (".", "..")


def is_handle(s: str) -> bool:
    """Handle syntax (atproto.com/specs/handle). Syntax only: a handle under
    a disallowed TLD is well-formed but must not resolve (handle_tld_error)."""
    return isinstance(s, str) and len(s) <= _HANDLE_MAX and bool(_HANDLE_RE.fullmatch(s))


def handle_tld_error(handle: str) -> str | None:
    """Why ``handle`` must never resolve (its TLD is reserved), or None."""
    tld = handle.lower().rstrip(".").rsplit(".", 1)[-1]
    if tld in DISALLOWED_HANDLE_TLDS:
        return f"handles under .{tld} are reserved and never resolve"
    return None


def is_tid(s) -> bool:
    return isinstance(s, str) and bool(TID_RE.fullmatch(s))


_tid_lock = threading.Lock()
_last_tid = 0


def _encode_tid(value: int) -> str:
    out = []
    for _ in range(13):
        out.append(_TID_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(out))


def decode_tid(tid: str) -> int:
    value = 0
    for ch in tid:
        value = (value << 5) | _TID_ALPHABET.index(ch)
    return value


def new_tid() -> str:
    """A fresh record key of type 'tid': 53 bits of microseconds since the
    UNIX epoch, then a random 10-bit clock id, top bit 0. Monotonic within
    this process (atproto.com/specs/tid)."""
    import secrets
    import time

    global _last_tid
    value = ((time.time_ns() // 1000) & ((1 << 53) - 1)) << 10 | secrets.randbits(10)
    with _tid_lock:
        if value <= _last_tid:
            value = _last_tid + 1
        _last_tid = value
    return _encode_tid(value)


_DAG_CBOR_SHA256_PREFIX = b"\x01\x71\x12\x20"  # CIDv1, dag-cbor, sha2-256, 32 bytes


def _uvarint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def is_record_cid(s) -> bool:
    """Is ``s`` the CID of a repo record: CIDv1, dag-cbor, sha2-256?"""
    import libipld

    if not isinstance(s, str):
        return False
    try:
        info = libipld.decode_cid(s)
    except Exception:  # noqa: BLE001 — libipld raises various errors for non-CIDs
        return False
    h = info.get("hash") or {}
    return (
        info.get("version") == 1 and info.get("codec") == 0x71
        and h.get("code") == 0x12 and len(h.get("digest") or b"") == 32
    )


def _cid_link_bytes(cid: str) -> bytes:
    """Binary form of a CIDv1 string (what DAG-CBOR tag 42 carries, minus the
    0x00 multibase prefix that libipld adds)."""
    import libipld

    info = libipld.decode_cid(cid)
    h = info["hash"]
    if info["version"] != 1:
        raise ValueError(f"compute_cid: only CIDv1 links are supported, got {cid!r}")
    return _uvarint(1) + _uvarint(info["codec"]) + _uvarint(h["code"]) + _uvarint(len(h["digest"])) + h["digest"]


def _to_ipld(value):
    """atproto JSON -> the IPLD data model libipld encodes: {"$link": cid}
    becomes a CID link, {"$bytes": base64} becomes bytes (atproto.com/specs/
    data-model). libipld encodes any bytes that parse as a CID as a link, so
    $bytes that happen to look like one can't be represented: ValueError."""
    import base64

    import libipld

    if isinstance(value, dict):
        if set(value) == {"$link"} and isinstance(value["$link"], str):
            return _cid_link_bytes(value["$link"])
        if set(value) == {"$bytes"} and isinstance(value["$bytes"], str):
            raw = value["$bytes"]
            data = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
            if libipld.encode_dag_cbor(data)[:2] == b"\xd8\x2a":  # would be encoded as a CID link
                raise ValueError("compute_cid: $bytes value is indistinguishable from a CID; not supported")
            return data
        return {k: _to_ipld(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_ipld(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        raise ValueError("compute_cid: raw bytes are ambiguous; pass atproto JSON ($bytes / $link)")
    return value


def compute_cid(record: dict) -> str:
    """The CID a PDS assigns to ``record`` given in atproto JSON form: CIDv1,
    dag-cbor, sha-256 of its canonical DAG-CBOR encoding, in base32. Blob
    refs and other {"$link": ...} values are encoded as CID links and
    {"$bytes": ...} as byte strings, as the PDS does."""
    import libipld

    digest = hashlib.sha256(libipld.encode_dag_cbor(_to_ipld(record))).digest()
    return libipld.encode_cid(_DAG_CBOR_SHA256_PREFIX + digest)


def raw_cid_from_sha256(content_hash: str) -> str:
    """The CIDv1 (raw codec, sha-256) of bytes whose ``contentHash`` is
    'sha256-<hex>' (or bare hex): the value a PDS blob ref would carry
    (bafkrei...)."""
    import libipld

    hexdigest = content_hash.removeprefix("sha256-")
    digest = bytes.fromhex(hexdigest)
    if len(digest) != 32:
        raise ValueError("expected a sha-256 digest (64 hex characters)")
    return libipld.encode_cid(b"\x01\x55\x12\x20" + digest)


def now_iso() -> str:
    """Current UTC time as an atproto datetime (millisecond precision, 'Z')."""
    return format_dt(datetime.now(UTC))


def format_dt(dt: datetime) -> str:
    """Canonical, fixed-width UTC form. Fixed width makes stored timestamps
    lexicographically comparable (the AppView relies on this). Built field by
    field: strftime('%Y') is not zero-padded for years < 1000 on glibc."""
    dt = dt.astimezone(UTC)
    return (
        f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:"
        f"{dt.second:02d}.{dt.microsecond // 1000:03d}Z"
    )


_FRACTION_RE = re.compile(r"\.(\d+)(?=[+-]\d\d:\d\d$)")
# RFC 3339 profile required by atproto (atproto.com/specs/lexicon#datetime):
# uppercase 'T' and 'Z', whole seconds required, explicit offset, no '-00:00'.
# Anything else Python's fromisoformat would also take (ISO week dates, basic
# format, hour-only, comma fractions, second offsets) is refused.
_RFC3339_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,20})?(Z|[+-]\d{2}:\d{2})", re.ASCII)


def parse_dt(s) -> datetime | None:
    """Parse an atproto datetime. Requires an explicit timezone (per spec);
    returns None for anything else. Years 0001-9999 are accepted (format_dt
    zero-pads them, so stored timestamps stay fixed width). Year 0000 is
    valid per the spec but refused: Python's datetime can't represent it."""
    if not isinstance(s, str) or not _RFC3339_RE.fullmatch(s) or s.endswith("-00:00"):
        return None
    if int(s[:4]) < 1:
        return None
    s = s.replace("Z", "+00:00")
    # Python 3.10's fromisoformat only takes 3- or 6-digit fractions; pad/trim.
    s = _FRACTION_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6], s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    try:
        # e.g. 9999-12-31T23:59:59-05:00 parses but overflows in UTC; reject
        # it here so normalize_dt/format_dt can never raise on parsed values.
        dt.astimezone(UTC)
    except (OverflowError, ValueError):
        return None
    return dt


def normalize_dt(s) -> str | None:
    dt = parse_dt(s)
    return format_dt(dt) if dt else None


def is_expired(record: dict, now: datetime | None = None) -> bool:
    exp = parse_dt(record.get("expiresAt"))
    return bool(exp and exp <= (now or datetime.now(UTC)))


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return f"sha256-{h.hexdigest()}"


def _bytes_json(value: bytes) -> dict:
    """atproto JSON for bytes from a decoded DAG-CBOR value: a CID link
    ({"$link": ...}) when the bytes parse as a CID (libipld decodes tag-42
    links to bytes, and encodes such bytes back as links), else
    {"$bytes": unpadded base64}."""
    import base64

    import libipld

    raw = bytes(value)
    try:
        return {"$link": libipld.encode_cid(raw)}
    except Exception:  # noqa: BLE001 — not a CID: plain bytes
        return {"$bytes": base64.b64encode(raw).decode("ascii").rstrip("=")}


def cbor_to_json(value):
    """A decoded DAG-CBOR record value (a verified read) as atproto JSON
    (CID links and bytes per _bytes_json). Raises TypeError for anything
    JSON can't carry (a non-string map key, a non-finite float, another
    type) instead of guessing."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"map key {k!r} is not a string")
            out[k] = cbor_to_json(v)
        return out
    if isinstance(value, list):
        return [cbor_to_json(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return _bytes_json(value)
    if isinstance(value, float) and not math.isfinite(value):
        raise TypeError(f"non-finite float {value!r}")
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    raise TypeError(f"unexpected {type(value).__name__} in a record")


def to_dict(value):
    """Recursively coerce an atproto SDK record value to plain JSON types.

    The SDK returns Pydantic models for known lexicons and DotDict wrappers for
    unknown ones. DotDict.__getattr__ returns None for missing keys, so a
    hasattr() check for model_dump lies — check callable instead. Bytes
    (from a decoded DAG-CBOR value) become {"$link": ...} or {"$bytes": ...}.
    """
    if isinstance(value, (bytes, bytearray)):
        return _bytes_json(value)
    mdump = getattr(value, "model_dump", None)
    if callable(mdump):
        return mdump(by_alias=True, exclude_none=True)
    to_d = getattr(value, "to_dict", None)
    if callable(to_d):
        return to_dict(to_d())
    if isinstance(value, dict):
        return {k: to_dict(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_dict(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return {k: to_dict(v) for k, v in dict(value).items()}


_MIME_BY_SUFFIX = {
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".mov": "video/quicktime",
    ".webm": "video/webm",
    ".mkv": "video/x-matroska",
    ".avi": "video/x-msvideo",
    ".mpg": "video/mpeg",
    ".mpeg": "video/mpeg",
    ".ts": "video/mp2t",
    ".3gp": "video/3gpp",
}


# The only values a video record's mimeType may take. It is copied into
# manifests as encodingFormat, which Croissant loaders act on (e.g.
# 'git+https' makes mlcroissant git-clone the URL and skip the hash check).
# Readers also accept the registered names a PDS's file-type sniffing reports
# (video/matroska, video/vnd.avi); writers (mime_for) keep the x- spellings.
VIDEO_MIME_TYPES = frozenset(_MIME_BY_SUFFIX.values()) | {"video/matroska", "video/vnd.avi"}


# Container types that name the same format: a PDS stores the type its own
# file-type sniffing reports for a blob (registered names such as
# video/matroska), while writers (mime_for) use the common x- spellings.
_MIME_CLASSES = (
    frozenset({"video/matroska", "video/x-matroska"}),
    frozenset({"video/vnd.avi", "video/x-msvideo", "video/avi", "video/msvideo"}),
    frozenset({"video/mp4", "video/x-m4v"}),
    frozenset({"video/mpeg", "video/MP1S", "video/MP2P"}),
)


def same_container(a: str | None, b: str | None) -> bool:
    """Do two video MIME types name the same container (see _MIME_CLASSES)?"""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    a, b = a.split(";", 1)[0].strip(), b.split(";", 1)[0].strip()
    if a.lower() == b.lower():
        return True
    return any(a in cls and b in cls for cls in _MIME_CLASSES)


def mime_for(path_or_name) -> str | None:
    return _MIME_BY_SUFFIX.get(Path(str(path_or_name)).suffix.lower())
