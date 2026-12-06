"""The project-run dispute list: clips the tools leave out by default.

A person who appears in a clip, or a rights holder, can dispute it. When the
contributor does not respond, or the dispute is upheld, the maintainer lists
the clip in ``web/disputed.json``, served at DEFAULT_URL. Records in someone
else's repo cannot be deleted; the list only excludes them: ``resync``
reports a listed clip ``disputed`` (dropped, never written by ``--write``),
``export`` and ``appview export`` leave it out, ``api.check`` returns
``disputed``, and the AppView's queries hide it.

Format (``version`` 1; nothing else is accepted)::

    {"version": 1, "updated": "<atproto datetime>", "entries": [
      {"contentHash": "sha256-<hex> | <raw sha-256 CID>", "reason": ..., "listedAt": ...},
      {"uri": "at://<did>/<video or consent collection>/<rkey>", "reason": ..., "listedAt": ...},
      {"did": "did:...", "reason": ..., "listedAt": ...}]}

Each entry names exactly one subject; ``reason`` is one of REASONS. The list
is public and about people, so it carries no free text at all: unknown keys,
other values, duplicates (the same bytes in either spelling count once),
a ``listedAt`` after ``updated``, more than MAX_ENTRIES entries or more than
MAX_BYTES are errors. .github/check_disputed.py applies the same rules with
the standard library only (CI runs it before every deploy).

Where the list comes from: ``--dispute-list URL|FILE``, else
$CONSENTVID_DISPUTE_LIST, else DEFAULT_URL. A URL must be public https: it
is read like every other untrusted host (identity.capped_get: size and time
caps, no redirects, no proxy, pinned public addresses). Each good copy is
cached under $CONSENTVID_HOME/dispute-lists/ (0600). When the URL can't be
read, the cached copy is used with a warning naming its age; with no cached
copy, loading fails (DisputeListError): a dataset builder must not silently
skip disputes. ``--no-dispute-list`` turns the list off, and says so.

Freshness (R3V-02, R3V-03):
* A cached copy fetched more than MAX_COPY_AGE (30 days, the longest the
  terms allow between resyncs) ago is refused (DisputeListError) unless the
  caller passes ``allow_stale=True`` (CLI ``--allow-stale-dispute-list``).
* A fetched list whose ``updated`` is older than the cached copy's is a
  rollback: it is refused and the cached copy is used, with a warning. So
  is one whose ``updated`` lies more than MAX_FUTURE_SKEW ahead (it would
  make every later list look like a rollback). The maintainer bumps
  ``updated`` on every change, removals included.
* When the URL can't be read, the process remembers that for
  FAILURE_BACKOFF_S and uses the cached copy without asking again, so
  bulk ``api.check`` calls don't each wait for the failure.
* Every DisputeList says whether it is a cached copy (``stale``) and when
  it was fetched (``fetched_at``; ``age_seconds()``).

Matching needs no network: a clip is listed if its content hash, its video
or consent URI, or its contributor's DID is.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from consentvid.errors import ConsentVidError
from consentvid.records import CONSENT_NSIDS, VIDEO_NSIDS, format_dt, is_did, parse_at_uri, parse_dt

DEFAULT_URL = "https://consentvid.org/disputed.json"
ENV_VAR = "CONSENTVID_DISPUTE_LIST"
VERSION = 1
REASONS = ("disputed-bystander", "disputed-rights", "disputed-minor", "disputed-other")
MAX_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 100_000
SUBJECT_KEYS = ("contentHash", "uri", "did")
_TOP_KEYS = frozenset({"version", "updated", "entries"})
# The API reuses a list it loaded this recently (one fetch for many checks).
MEMO_TTL_S = 300.0
# After a failed fetch, the cached copy is used without fetching again for
# this long (per URL, per process).
FAILURE_BACKOFF_S = 300.0
# The oldest cached copy used when the URL can't be read (the terms require
# a resync at least every 30 days), unless allow_stale.
MAX_COPY_AGE = timedelta(days=30)
# A fetched list dated further ahead than this is refused.
MAX_FUTURE_SKEW = timedelta(days=1)

_HEX64 = re.compile(r"[0-9a-f]{64}")
_B32 = re.compile(r"b[a-z2-7]+")
_RAW_SHA256_CID_PREFIX = b"\x01\x55\x12\x20"  # CIDv1, raw codec, sha2-256, 32 bytes


class DisputeListError(ConsentVidError):
    """The dispute list is malformed, or no copy of it can be had."""


def hash_hex(value) -> str | None:
    """The sha-256 hex digest a content hash names: 'sha256-<hex>' (V1
    records), a raw-codec sha-256 CIDv1 ('bafkrei...', V2 records) or bare
    lowercase hex. None for anything else."""
    if not isinstance(value, str):
        return None
    if _HEX64.fullmatch(value):
        return value
    if value.startswith("sha256-"):
        return value[7:] if _HEX64.fullmatch(value[7:]) else None
    if len(value) == 59 and _B32.fullmatch(value):
        body = value[1:]
        try:
            raw = base64.b32decode(body.upper() + "=" * (-len(body) % 8))
        except ValueError:
            return None
        # Only the canonical spelling (no stray trailing bits).
        if base64.b32encode(raw).decode("ascii").lower().rstrip("=") != body:
            return None
        if len(raw) == 36 and raw.startswith(_RAW_SHA256_CID_PREFIX):
            return raw[4:].hex()
    return None


@dataclass(frozen=True)
class Entry:
    kind: str  # 'contentHash', 'uri' or 'did'
    value: str  # as listed
    reason: str
    listed_at: str


@dataclass(frozen=True)
class DisputeList:
    version: int
    updated: str
    entries: tuple[Entry, ...]
    source: str | None = None  # the URL, or 'file <absolute path>' (never written to a manifest)
    fetched_at: str | None = None  # when a URL was read (the cached copy's time, if stale)
    stale: bool = False  # the URL could not be read: this is the cached copy
    # (kind, normalised value) -> entry; content hashes keyed by hex digest.
    _index: dict = field(default_factory=dict, repr=False, compare=False)

    def __len__(self) -> int:
        return len(self.entries)

    def match(
        self, *, content_hash: str | None = None, uris: Iterable[str | None] = (), dids: Iterable[str | None] = ()
    ) -> tuple[str, str] | None:
        """(reason code, what matched) if any subject is listed, else None.
        ``content_hash`` in any spelling hash_hex takes."""
        digest = hash_hex(content_hash.lower() if isinstance(content_hash, str) else None)
        if digest and (e := self._index.get(("contentHash", digest))):
            return e.reason, "content hash"
        for uri in uris:
            if isinstance(uri, str) and (e := self._index.get(("uri", uri))):
                return e.reason, "consent URI" if parse_at_uri(uri).collection in CONSENT_NSIDS else "video URI"
        for did in dids:
            if isinstance(did, str) and (e := self._index.get(("did", did))):
                return e.reason, "account"
        return None

    def age_seconds(self, now: datetime | None = None) -> int | None:
        """Seconds since this copy was fetched from its URL (None for a
        local file)."""
        fetched = parse_dt(self.fetched_at) if self.fetched_at else None
        if fetched is None:
            return None
        return max(0, int(((now or datetime.now(UTC)) - fetched).total_seconds()))

    def state(self) -> dict:
        """What output reports about the list applied: where it came from,
        its own ``updated``, when the copy was fetched, whether it is a
        cached copy (the URL could not be read) and the copy's age."""
        return {
            "applied": True,
            "source": self.source,
            "updated": self.updated,
            "entries": len(self),
            "fetchedAt": self.fetched_at,
            "stale": self.stale,
            "ageSeconds": self.age_seconds(),
        }

    def note(self) -> str:
        """What a manifest says about the list (rai:dataReleaseMaintenancePlan)."""
        where = self.source if self.source and self.source.startswith("https://") else "a local dispute list file"
        note = (
            f"Dispute list applied: clips listed on {where} (updated {self.updated}, {len(self)} entries) "
            "were left out."
        )
        if self.stale:
            note += (
                f" The list could not be fetched; its copy fetched {self.fetched_at} "
                f"({_age(self.fetched_at)} earlier) was used."
            )
        return note


OFF_STATE = {"applied": False}


OFF_NOTE = (
    "No dispute list was applied (--no-dispute-list): clips disputed by people who appear in them or by "
    "rights holders may be included. Run `consentvid resync` with the dispute list before use."
)
OFF_WARNING = (
    "the dispute list is off (--no-dispute-list): clips disputed by people who appear in them or by "
    "rights holders are not left out"
)


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise DisputeListError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_constant(name):
    raise DisputeListError(f"{name} is not JSON")


def _datetime(value, where: str) -> str:
    if not isinstance(value, str) or parse_dt(value) is None:
        raise DisputeListError(f"{where} must be an atproto datetime (e.g. 2026-12-05T00:00:00.000Z)")
    return value


def _entry(i: int, e) -> Entry:
    where = f"entries[{i}]"
    if not isinstance(e, dict):
        raise DisputeListError(f"{where} must be an object")
    subjects = [k for k in SUBJECT_KEYS if k in e]
    if len(subjects) != 1:
        raise DisputeListError(f"{where} must name exactly one of {', '.join(SUBJECT_KEYS)}")
    kind = subjects[0]
    extra = sorted(set(e) - {kind, "reason", "listedAt"})
    if extra:
        raise DisputeListError(f"{where} has an unknown key {extra[0][:40]!r} (no free text is allowed)")
    if e.get("reason") not in REASONS:
        raise DisputeListError(f"{where}.reason must be one of {', '.join(REASONS)}")
    listed_at = _datetime(e.get("listedAt"), f"{where}.listedAt")
    value = e[kind]
    if not isinstance(value, str):
        raise DisputeListError(f"{where}.{kind} must be a string")
    if kind == "contentHash":
        if hash_hex(value) is None or _HEX64.fullmatch(value):  # bare hex is no record's spelling
            raise DisputeListError(f"{where}.contentHash must be 'sha256-<64 hex>' or a raw sha-256 CID (bafkrei...)")
    elif kind == "uri":
        try:
            at = parse_at_uri(value)
        except ValueError:
            raise DisputeListError(f"{where}.uri must be an at://<did>/<collection>/<rkey> URI") from None
        if at.collection not in (*VIDEO_NSIDS, *CONSENT_NSIDS):
            raise DisputeListError(f"{where}.uri must name a ConsentVid video or consent record")
    elif not is_did(value):
        raise DisputeListError(f"{where}.did must be a DID")
    return Entry(kind, value, e["reason"], listed_at)


def _key(entry: Entry) -> tuple[str, str]:
    return (entry.kind, hash_hex(entry.value) if entry.kind == "contentHash" else entry.value)


def parse_dispute_list(text: str | bytes, *, source: str | None = None) -> DisputeList:
    """Validate a dispute list strictly (see the module docstring). Raises
    DisputeListError."""
    if isinstance(text, str):
        text = text.encode("utf-8")
    if len(text) > MAX_BYTES:
        raise DisputeListError(f"the dispute list is larger than {MAX_BYTES} bytes")
    try:
        doc = json.loads(
            text.decode("utf-8"), object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constant
        )
    except DisputeListError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise DisputeListError(f"the dispute list is not JSON ({type(e).__name__})") from None
    if not isinstance(doc, dict):
        raise DisputeListError("the dispute list must be a JSON object")
    if set(doc) != _TOP_KEYS:
        odd = sorted(set(doc) ^ _TOP_KEYS)
        raise DisputeListError(f"the dispute list must have exactly the keys version, updated, entries (not {odd[0][:40]!r})")
    if type(doc["version"]) is not int or doc["version"] != VERSION:
        raise DisputeListError(f"unsupported dispute list version (expected {VERSION})")
    updated = _datetime(doc["updated"], "updated")
    entries = doc["entries"]
    if not isinstance(entries, list):
        raise DisputeListError("entries must be a list")
    if len(entries) > MAX_ENTRIES:
        raise DisputeListError(f"the dispute list has more than {MAX_ENTRIES} entries")
    parsed, index = [], {}
    updated_dt = parse_dt(updated)
    for i, e in enumerate(entries):
        entry = _entry(i, e)
        if parse_dt(entry.listed_at) > updated_dt:
            raise DisputeListError(f"entries[{i}].listedAt is after the list's updated time")
        key = _key(entry)
        if key in index:
            raise DisputeListError(f"entries[{i}] lists the same {entry.kind} as an earlier entry")
        index[key] = entry
        parsed.append(entry)
    return DisputeList(VERSION, updated, tuple(parsed), source=source, _index=index)


# ---------------------------------------------------------------- loading ----


def _home() -> Path:
    return Path(os.environ.get("CONSENTVID_HOME", Path.home() / ".consentvid"))


def default_source() -> str:
    return os.environ.get(ENV_VAR) or DEFAULT_URL


def _is_url(source: str) -> bool:
    return "://" in source


def _fetch_impl(url: str) -> bytes:
    """GET ``url`` like any untrusted host (identity.capped_get)."""
    from consentvid.identity import capped_get, with_retry
    from consentvid.records import check_public_host, https_url_error, url_host_port_error

    why = https_url_error(url) or url_host_port_error(url)
    if why:
        raise DisputeListError(f"the dispute list URL {why}")
    check_public_host(urlsplit(url).hostname, resolve=True)
    return with_retry(lambda: capped_get(url), what="the dispute list").content


_fetch = _fetch_impl  # tests replace this (offline by default)


def _cache_path(url: str) -> Path:
    return _home() / "dispute-lists" / f"{hashlib.sha256(url.encode()).hexdigest()[:16]}.json"


def _write_cache(url: str, body: bytes, fetched_at: str) -> None:
    from consentvid.paths import secure_dir, write_private

    path = _cache_path(url)
    secure_dir(path.parent)
    doc = {"url": url, "fetchedAt": fetched_at, "body": body.decode("utf-8")}
    write_private(path, json.dumps(doc))


def _read_cache(url: str) -> DisputeList | None:
    """The cached copy of ``url``'s list, or None (missing or damaged)."""
    path = _cache_path(url)
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * MAX_BYTES:
            return None
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("url") != url or parse_dt(doc.get("fetchedAt")) is None:
            return None
        dl = parse_dispute_list(doc["body"], source=url)
    except (OSError, ValueError, KeyError, TypeError, ConsentVidError):
        return None
    return DisputeList(dl.version, dl.updated, dl.entries, url, doc["fetchedAt"], True, dl._index)


def _age(fetched_at: str) -> str:
    seconds = max(0, int((datetime.now(UTC) - parse_dt(fetched_at)).total_seconds()))
    if seconds >= 2 * 86400:
        return f"{seconds // 86400} days"
    if seconds >= 2 * 3600:
        return f"{seconds // 3600} hours"
    return f"{seconds // 60} minutes"


def check_copy_age(dl: DisputeList, *, allow_stale: bool = False) -> DisputeList:
    """``dl``, unless it is a cached copy fetched more than MAX_COPY_AGE ago
    and not ``allow_stale``: then DisputeListError (fail closed)."""
    age = dl.age_seconds()
    if dl.stale and not allow_stale and age is not None and age > MAX_COPY_AGE.total_seconds():
        raise DisputeListError(
            f"the dispute list could not be fetched from {dl.source}, and the only copy was fetched "
            f"{dl.fetched_at}, {_age(dl.fetched_at)} ago (more than {MAX_COPY_AGE.days} days). Retry when "
            "the list can be reached, or pass --allow-stale-dispute-list to use the old copy anyway."
        )
    return dl


class _Rollback(DisputeListError):
    """A fetched list older than the cached copy, or dated in the future."""


def _check_not_rolled_back(dl: DisputeList, cached: DisputeList | None) -> None:
    updated = parse_dt(dl.updated)
    if updated > datetime.now(UTC) + MAX_FUTURE_SKEW:
        raise _Rollback(f"the list's updated time {dl.updated} is in the future")
    if cached is not None and updated < parse_dt(cached.updated):
        raise _Rollback(
            f"the fetched list (updated {dl.updated}) is older than the cached copy (updated {cached.updated}): "
            "refused as a rollback"
        )


def _load_url(url: str, on_warning: Callable[[str], None]) -> DisputeList:
    cached = _read_cache(url)
    try:
        body = _fetch(url)
        dl = parse_dispute_list(body, source=url)
        _check_not_rolled_back(dl, cached)
    except Exception as e:  # any failure: fall back to the cached copy
        why = f"{type(e).__name__}: {e}"[:300]
        if cached is None:
            raise DisputeListError(
                f"could not get the dispute list from {url} ({why}) and there is no cached copy. "
                "Retry later, or pass --no-dispute-list to go without it (disputed clips are then kept)."
            ) from e
        on_warning(
            f"could not get the dispute list from {url} ({why}); using the cached copy from "
            f"{_age(cached.fetched_at)} ago (fetched {cached.fetched_at}, list updated {cached.updated})"
        )
        return cached
    fetched_at = format_dt(datetime.now(UTC))
    try:
        _write_cache(url, body if isinstance(body, bytes) else body.encode(), fetched_at)
    except OSError as e:
        on_warning(f"could not cache the dispute list ({type(e).__name__}: {e})")
    return DisputeList(dl.version, dl.updated, dl.entries, url, fetched_at, False, dl._index)


def _load_file(path: str) -> DisputeList:
    try:
        with open(path, "rb") as f:
            body = f.read(MAX_BYTES + 1)
    except OSError as e:
        raise DisputeListError(f"cannot read the dispute list file {path}: {e.strerror or e}") from None
    return parse_dispute_list(body, source=f"file {Path(path).resolve()}")


_memo: dict[str, tuple[float, DisputeList]] = {}
_memo_lock = threading.Lock()


def load_dispute_list(
    source: str | None = None,
    *,
    on_warning: Callable[[str], None] | None = None,
    fresh: bool = False,
    allow_stale: bool = False,
) -> DisputeList:
    """The dispute list from ``source`` (an https URL or a local file path;
    default: $CONSENTVID_DISPUTE_LIST, else DEFAULT_URL). A URL that can't
    be read, or that serves a list older than the cached copy (a rollback),
    falls back to its cached copy, with a warning; with no cached copy, or
    one fetched more than MAX_COPY_AGE ago (unless ``allow_stale``), this
    raises DisputeListError. A list fetched from a URL in this process
    within MEMO_TTL_S is reused unless ``fresh``; after a failed fetch the
    cached copy is reused for FAILURE_BACKOFF_S without fetching again
    (unless ``fresh``). A file is read every time."""
    if on_warning is None:
        from consentvid._core import _warn

        on_warning = _warn
    src = source or default_source()
    if _is_url(src) and not src.startswith("https://"):
        raise DisputeListError(f"the dispute list must be an https:// URL or a local file, not {src[:80]!r}")
    with _memo_lock:
        hit = _memo.get(src)
    if hit is not None and not fresh:
        ttl = FAILURE_BACKOFF_S if hit[1].stale else MEMO_TTL_S
        if time.monotonic() - hit[0] <= ttl:
            return check_copy_age(hit[1], allow_stale=allow_stale)
    if not _is_url(src):
        return _load_file(src)
    dl = _load_url(src, on_warning)
    # A cached copy is remembered too: until FAILURE_BACKOFF_S has passed,
    # later calls use it without waiting for the URL to fail again.
    with _memo_lock:
        _memo[src] = (time.monotonic(), dl)
    return check_copy_age(dl, allow_stale=allow_stale)


def clear_cache() -> None:
    """Forget lists loaded in this process, and failed fetches (not the
    cached copies on disk)."""
    with _memo_lock:
        _memo.clear()
