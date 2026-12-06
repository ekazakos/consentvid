"""Fail if the dispute list (web/disputed.json) is not exactly the format
the tools accept: version 1, an atproto 'updated' time, and entries that
each name one content hash, video/consent AT-URI or DID, with a reason
code from a closed set and a 'listedAt' time. No free text, no unknown
keys, no duplicates, at most 100,000 entries and 8 MiB.

The same rules as consentvid.disputes.parse_dispute_list, written again
with the standard library only: deploy-pages.yml runs this before every
deploy, without installing anything. tests/test_disputes.py checks that
the two agree.

Usage: python3 .github/check_disputed.py web/disputed.json"""

import base64
import json
import re
import sys
from datetime import UTC, datetime

VERSION = 1
REASONS = ("disputed-bystander", "disputed-rights", "disputed-minor", "disputed-other")
MAX_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 100_000
SUBJECT_KEYS = ("contentHash", "uri", "did")
COLLECTIONS = ("org.consentvid.video", "org.consentvid.videoV2", "org.consentvid.consent", "org.consentvid.consentV2")

DID = re.compile(r"did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]")
DID_MAX = 2048
RKEY = re.compile(r"[a-zA-Z0-9._:~-]{1,512}")
HEX64 = re.compile(r"[0-9a-f]{64}")
B32 = re.compile(r"b[a-z2-7]+")
RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,20})?(Z|[+-]\d{2}:\d{2})", re.ASCII)
FRACTION = re.compile(r"\.(\d+)(?=[+-]\d\d:\d\d$)")
RAW_SHA256_CID_PREFIX = b"\x01\x55\x12\x20"


class Bad(Exception):
    pass


def parse_dt(s):
    """An atproto datetime, or None (as consentvid.records.parse_dt)."""
    if not isinstance(s, str) or not RFC3339.fullmatch(s) or s.endswith("-00:00") or int(s[:4]) < 1:
        return None
    s = FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], s.replace("Z", "+00:00"))
    try:
        dt = datetime.fromisoformat(s)
        dt.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return dt if dt.tzinfo is not None else None


def hash_hex(value):
    """The sha-256 hex digest of 'sha256-<hex>' or a raw sha-256 CIDv1, or None."""
    if not isinstance(value, str):
        return None
    if HEX64.fullmatch(value):
        return value
    if value.startswith("sha256-"):
        return value[7:] if HEX64.fullmatch(value[7:]) else None
    if len(value) == 59 and B32.fullmatch(value):
        body = value[1:]
        try:
            raw = base64.b32decode(body.upper() + "=" * (-len(body) % 8))
        except ValueError:
            return None
        if base64.b32encode(raw).decode("ascii").lower().rstrip("=") != body:
            return None
        if len(raw) == 36 and raw.startswith(RAW_SHA256_CID_PREFIX):
            return raw[4:].hex()
    return None


def is_did(s):
    return isinstance(s, str) and len(s) <= DID_MAX and bool(DID.fullmatch(s))


def is_record_uri(s):
    if not isinstance(s, str) or not s.startswith("at://"):
        return False
    parts = s[5:].split("/")
    return (
        len(parts) == 3
        and is_did(parts[0])
        and parts[1] in COLLECTIONS
        and bool(RKEY.fullmatch(parts[2]))
        and parts[2] not in (".", "..")
    )


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Bad(f"duplicate key {k!r}")
        out[k] = v
    return out


def _constant(name):
    raise Bad(f"{name} is not JSON")


def check(data):
    """Raise Bad with the first problem of the list in ``data`` (bytes)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > MAX_BYTES:
        raise Bad(f"larger than {MAX_BYTES} bytes")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except Bad:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise Bad(f"not JSON ({type(e).__name__})") from None
    if not isinstance(doc, dict) or set(doc) != {"version", "updated", "entries"}:
        raise Bad("must be an object with exactly the keys version, updated, entries")
    if type(doc["version"]) is not int or doc["version"] != VERSION:
        raise Bad(f"version must be {VERSION}")
    updated = parse_dt(doc["updated"])
    if updated is None:
        raise Bad("updated must be an atproto datetime")
    entries = doc["entries"]
    if not isinstance(entries, list):
        raise Bad("entries must be a list")
    if len(entries) > MAX_ENTRIES:
        raise Bad(f"more than {MAX_ENTRIES} entries")
    seen = set()
    for i, e in enumerate(entries):
        where = f"entries[{i}]"
        if not isinstance(e, dict):
            raise Bad(f"{where} must be an object")
        subjects = [k for k in SUBJECT_KEYS if k in e]
        if len(subjects) != 1:
            raise Bad(f"{where} must name exactly one of {', '.join(SUBJECT_KEYS)}")
        kind = subjects[0]
        if set(e) != {kind, "reason", "listedAt"}:
            raise Bad(f"{where} must have exactly the keys {kind}, reason, listedAt (no free text)")
        if e["reason"] not in REASONS:
            raise Bad(f"{where}.reason must be one of {', '.join(REASONS)}")
        listed = parse_dt(e["listedAt"])
        if listed is None:
            raise Bad(f"{where}.listedAt must be an atproto datetime")
        if listed > updated:
            raise Bad(f"{where}.listedAt is after updated")
        value = e[kind]
        if kind == "contentHash":
            key = hash_hex(value)
            if key is None or HEX64.fullmatch(value):  # bare hex is no record's spelling
                raise Bad(f"{where}.contentHash must be 'sha256-<64 hex>' or a raw sha-256 CID")
        elif kind == "uri":
            if not is_record_uri(value):
                raise Bad(f"{where}.uri must be an at:// URI of a ConsentVid video or consent record")
            key = value
        else:
            if not is_did(value):
                raise Bad(f"{where}.did must be a DID")
            key = value
        if (kind, key) in seen:
            raise Bad(f"{where} lists the same {kind} as an earlier entry")
        seen.add((kind, key))
    return len(entries)


def problems(data):
    """[] if ``data`` is a valid dispute list, else [the first problem]."""
    try:
        check(data)
    except Bad as e:
        return [str(e)]
    return []


def main(argv):
    if len(argv) != 2:
        print("usage: check_disputed.py web/disputed.json", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as f:
            data = f.read(MAX_BYTES + 1)
        n = check(data)
    except (OSError, Bad) as e:
        print(f"::error::{argv[1]}: {e}")
        return 1
    print(f"{argv[1]}: valid dispute list, {n} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
