"""Fail if the dispute list (web/disputed.json) is not exactly the format
the tools accept: version 1, an atproto 'updated' time, and entries that
each name one content hash, video/consent AT-URI or DID, with a reason
code from a closed set and a 'listedAt' time. No free text, no unknown
keys, no duplicates, at most 100,000 entries and 8 MiB.

The same rules as consentvid.disputes.parse_dispute_list, written again
with the standard library only: deploy-pages.yml runs this before every
deploy, without installing anything. tests/test_disputes.py checks that
the two agree.

Two more rules, which the tools apply only to a fetched list (they refuse
it and keep their cached copy), so a deploy must never publish one that
breaks them:
* 'updated' must not be more than a day in the future (UTC);
* with --previous (the version in the previous commit), a changed list
  must have an 'updated' strictly newer than the previous one's: the
  tools refuse a list older than their cached copy as a rollback, and an
  equal time would hide the change.

Usage: python3 .github/check_disputed.py web/disputed.json [--previous OLD.json]"""

import base64
import json
import re
import sys
from datetime import UTC, datetime, timedelta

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
MAX_FUTURE_SKEW = timedelta(days=1)  # as consentvid.disputes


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


def check(data, now=None):
    """Raise Bad with the first problem of the list in ``data`` (bytes).
    ``now``: the current time (default: the clock, UTC)."""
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
    if updated > (now or datetime.now(UTC)) + MAX_FUTURE_SKEW:
        raise Bad(
            f"updated {doc['updated']} is more than a day in the future (the tools would refuse the list)"
        )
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


def check_newer(data, previous):
    """Raise Bad if ``data`` differs from ``previous`` (the last committed
    version, bytes) but its 'updated' is not strictly newer. Call after
    check(data). Returns 'unchanged', 'newer', or 'not compared' when the
    previous version's 'updated' can't be read (that version was never
    deployable: this check refused it)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if isinstance(previous, str):
        previous = previous.encode("utf-8")
    if data == previous:
        return "unchanged"
    try:
        old = json.loads(previous.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except (Bad, UnicodeDecodeError, ValueError, RecursionError):
        old = None
    old_updated = parse_dt(old.get("updated")) if isinstance(old, dict) else None
    if old_updated is None:
        return "not compared"
    new = json.loads(data.decode("utf-8"))
    if parse_dt(new["updated"]) <= old_updated:
        raise Bad(
            f"the list changed but its updated ({new['updated']}) is not later than the previous version's "
            f"({old['updated']}): bump updated on every change, removals included"
        )
    return "newer"


def problems(data, previous=None, now=None):
    """[] if ``data`` is a valid dispute list (and, with ``previous``, a
    valid successor of it), else [the first problem]."""
    try:
        check(data, now=now)
        if previous is not None:
            check_newer(data, previous)
    except Bad as e:
        return [str(e)]
    return []


def _read(path):
    with open(path, "rb") as f:
        return f.read(MAX_BYTES + 1)


def main(argv):
    args = argv[1:]
    previous_path = None
    if len(args) == 3 and args[1] == "--previous":
        previous_path = args[2]
    elif len(args) != 1:
        print("usage: check_disputed.py web/disputed.json [--previous OLD.json]", file=sys.stderr)
        return 2
    path = args[0]
    try:
        data = _read(path)
        n = check(data)
        against = check_newer(data, _read(previous_path)) if previous_path else None
    except (OSError, Bad) as e:
        print(f"::error::{path}: {e}")
        return 1
    if against == "not compared":
        print(f"::warning::{path}: the previous version has no readable updated time; not compared")
    elif against:
        print(f"{path}: {against} (compared with the previous version)")
    print(f"{path}: valid dispute list, {n} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
