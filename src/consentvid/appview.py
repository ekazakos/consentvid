"""AppView: index org.consentvid.* records from the whole network into SQLite.

Subscribes to Jetstream v2 (``network.bsky.jetstream.subscribeEvents``, the
JSON firehose), validates every record on ingest, and keeps a queryable index
at ~/.consentvid/appview.db. The index is a discovery tool: Jetstream strips
repo signatures, so before *using* clips found here, export a manifest and run
``consentvid resync`` (which verifies proofs).

Each video has at most one consent: the consent's record key equals the
video's (the sidecar rule). Consents keyed otherwise are stored as invalid
rows and grant nothing.

Revocation semantics in the index:
* consent record deleted          -> consent revoked (and tombstoned)
* video record deleted            -> video removed, its consents revoked
* account deleted                 -> all its consents revoked, videos removed
* account deactivated/taken down  -> excluded from queries until reactivated;
  reactivation queues the repo for a backfill (pending_backfill)
* #sync (broken commit chain)     -> fail closed WITHOUT revoking: the repo is
  hidden from queries (accounts.desync_since) and queued for a backfill. Only
  a backfill that starts after the #sync unhides it; records the backfill no
  longer finds are then revoked like any other delete. A #sync says the
  commit chain broke, not that anything was deleted, so it never writes a
  revocation itself. A replayed #sync (same or older rev) is ignored.
* relay processing status (#account throttled / host-throttled /
  desynchronized)                 -> NOT a deactivation: the relay describes
  its own handling of the repo. The repo is hidden (desync_since) and queued,
  since its live events may be missing; a backfill reads it from the PDS and
  keeps it hidden (re-checked hourly) until the relay reports it active.

The indexer re-reads queued repos itself (index_loop's drain task, one repo
at a time, with backoff), so hiding normally lasts seconds to minutes;
``appview backfill --pending`` forces it.
* consent rewritten into an invalid record -> kept as an invalid row
  (valid=0): never usable, listed in the revocation feed

Revoked rows keep only what the revocation feed needs (uri, did, video_uri,
revoked_at, reason): a withdrawn statement about people is not kept.

Jetstream keeps 36 h of replay. The indexer resumes by Jetstream seq (and skips
events at or below the stored seq, since seq cursors are inclusive). A seq
past the retention floor (HTTP 400 CursorTooOld) or from another archive
(#info FutureCursor) falls back to the stored witnessedAt timestamp, which
Jetstream clamps to its floor (#info OutdatedCursor). Every such clamp records
a gap, which ``appview backfill --all`` repairs.

Both record versions are indexed (org.consentvid.video/consent and
videoV2/consentV2); a consent binds only a video of its own version, so
queries join them by URI as before.

Account signals (consentvid.signals): accounts carry bot / training_denied
flags, read with proofs from the contributor's PDS whenever the repo is
backfilled. Queries leave out consents of bot accounts, and consents
granting 'training' from accounts whose community.lexicon.preference.ai
denies it. Fail closed: an account whose signals were never checked is left
out too, and queued for a re-read (which checks them). The indexer also
follows the two signal collections (community.lexicon.preference.ai and
app.bsky.actor.profile) for known contributors: a record that sets a bot
label or denies training flags the account at once (unverified, but only
ever in the restrictive direction); any other change queues a verified
re-read. Videos carrying a sensitive self-label (porn, sexual, nudity,
graphic-media) are left out unless ``include_labeled``.

Jetstream failover: $CONSENTVID_JETSTREAM_URL may list several instances,
comma-separated (default: the two public v2 instances, us-east and
us-west). After repeated connection failures the indexer moves to the next
one. Seq cursors belong to one instance, so the new one is resumed from the
stored witnessedAt timestamp (rewound), like any other host change.

Results are ordered by sort_at = min(createdAt, first time we saw the record)
(Bluesky's rule for untrusted createdAt): a future-dated record sorts as of
when it was first indexed, so it can't push everyone else past --limit.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import websockets

from consentvid.errors import ConsentVidError
from consentvid.paths import secure_dir
from consentvid.records import (
    CONSENT_NSIDS,
    RECORD_NSIDS,
    VIDEO_FOR_CONSENT,
    cbor_to_json,
    decode_tid,
    format_dt,
    is_record_cid,
    is_tid,
    normalize_dt,
    now_iso,
    parse_at_uri,
    parse_dt,
)
from consentvid.signals import AI_PREF_NSID, PROFILE_NSID, _scope, is_bot_profile, training_allow
from consentvid.validate import validate_in_repo
from consentvid.versions import consent_view, video_view
from consentvid.vocab import SENSITIVE_SELF_LABELS

_log = logging.getLogger(__name__)

DEFAULT_JETSTREAMS = (
    "wss://jetstream.us-east.bsky.network/xrpc/network.bsky.jetstream.subscribeEvents",
    "wss://jetstream.us-west.bsky.network/xrpc/network.bsky.jetstream.subscribeEvents",
)
JETSTREAM_URLS = tuple(
    u.strip() for u in (os.environ.get("CONSENTVID_JETSTREAM_URL") or ",".join(DEFAULT_JETSTREAMS)).split(",") if u.strip()
) or DEFAULT_JETSTREAMS
JETSTREAM_URL = JETSTREAM_URLS[0]  # the instance tried first
# Consecutive failed connections to one instance before moving to the next.
FAILOVER_AFTER = 2
# Fail closed: hide consents of accounts whose signals were never checked.
REQUIRE_SIGNAL_CHECK = True
# Jetstream events are unsigned (anyone between the relay and us could
# forge them), so a live create, update or reactivation is only a hint: it
# hides what it touches and queues a re-read of the repo, and only that
# re-read makes anything usable. Deletions and other restrictive events
# apply at once.
REQUIRE_VERIFIED_READ = True
SIGNAL_COLLECTIONS = (AI_PREF_NSID, PROFILE_NSID)
_V2_PREFIX = "network.bsky.jetstream.subscribeEvents#"
CURSOR_KEY = "jetstream_cursor"  # unix microseconds (witnessedAt / v1 time_us)
SEQ_KEY = "jetstream_seq"  # Jetstream v2 seq: exact, but only on one instance
HOST_KEY = "jetstream_host"  # the instance SEQ_KEY belongs to
# Timestamp cursors: rewind to cover events in flight when we stopped and
# clock skew between instances. Replays are harmless: every write below is
# idempotent. (Seq cursors are inclusive and need no rewind.)
CURSOR_REWIND_US = 5_000_000
SEQ_MAX = 10**15  # Jetstream: values >= 1e15 are timestamps, not seqs
LOOKBACK_US = 36 * 3600 * 1_000_000  # Jetstream's replay window
GAP_WARN_US = 35 * 3600 * 1_000_000  # a timestamp cursor this old may already be past it
GAP_KEY = "gap_since"
# Bumped on every record_gap call, even one that keeps the earlier gap time,
# so a backfill can tell whether a gap was recorded while it ran (R2-07).
GAP_GEN_KEY = "gap_generation"
# Largest Jetstream message we accept. We never ask Jetstream to drop big
# messages (maxMessageSizeBytes is lossy); a frame over this limit closes the
# connection with 1009, and after MAX_1009_RETRIES at the same cursor the
# indexer records a gap and goes live (R3-06).
MAX_FRAME = 16 * 1024 * 1024
MAX_1009_RETRIES = 3
# A cursor (Jetstream time_us) further ahead than this is implausible (R3-08).
MAX_CURSOR_SKEW_US = 86_400_000_000


class StreamError(ConnectionError):
    """Jetstream sent an error frame (it closes the connection next)."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS videos (
  uri TEXT PRIMARY KEY, did TEXT NOT NULL, rkey TEXT NOT NULL, cid TEXT NOT NULL,
  title TEXT, content_hash TEXT, duration_ms INTEGER, tags TEXT,
  created_at TEXT, indexed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consents (
  uri TEXT PRIMARY KEY, did TEXT NOT NULL, rkey TEXT NOT NULL, cid TEXT NOT NULL,
  video_uri TEXT NOT NULL, purposes TEXT, model_classes TEXT, modalities TEXT,
  expires_at TEXT, created_at TEXT, indexed_at TEXT NOT NULL, revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS accounts (
  did TEXT PRIMARY KEY, active INTEGER NOT NULL, status TEXT, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS video_tombstones (
  uri TEXT PRIMARY KEY, did TEXT NOT NULL, deleted_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consent_tombstones (
  uri TEXT PRIMARY KEY, did TEXT NOT NULL, deleted_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_backfill (
  did TEXT PRIMARY KEY, reason TEXT, since TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS withdrawn_bytes (
  uri TEXT PRIMARY KEY, content_hash TEXT NOT NULL, withdrawn_at TEXT NOT NULL
);
-- The project's dispute list (consentvid.disputes), as last applied:
-- key = 'hash:<sha256 hex>', 'uri:<at-uri>' or 'did:<did>'.
CREATE TABLE IF NOT EXISTS disputed (key TEXT PRIMARY KEY, reason TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS consents_video_uri ON consents(video_uri);
CREATE INDEX IF NOT EXISTS consents_did ON consents(did);
CREATE INDEX IF NOT EXISTS videos_did ON videos(did);
CREATE INDEX IF NOT EXISTS videos_content_hash ON videos(content_hash);
CREATE INDEX IF NOT EXISTS withdrawn_bytes_hash ON withdrawn_bytes(content_hash);
-- For the retention prune's "nothing left of this account" test.
CREATE INDEX IF NOT EXISTS video_tombstones_did ON video_tombstones(did);
CREATE INDEX IF NOT EXISTS consent_tombstones_did ON consent_tombstones(did);
"""

# Columns added after the first release; _migrate adds any that are missing.
_LATER_COLUMNS = {
    "videos": [
        ("description", "TEXT"),
        ("width", "INTEGER"),
        ("height", "INTEGER"),
        ("language", "TEXT"),
        ("storage_ref", "TEXT"),
        ("mime_type", "TEXT"),
        ("record", "TEXT"),
        ("first_seen_at", "TEXT"),  # first time this URI was indexed
        ("sort_at", "TEXT"),  # min(createdAt, first_seen_at): see _sort_at
        ("self_labels", "TEXT"),  # JSON list of the contributor's self-label values
        # Set when the row came from a live (unsigned) Jetstream event: not
        # usable until a re-read of the repo stores it again (V-04).
        ("unverified_since", "TEXT"),
    ],
    "consents": [
        ("compensation", "TEXT"),
        ("revocable", "INTEGER"),
        ("authorship_attested", "INTEGER"),
        ("rights_basis", "TEXT"),
        ("capture_provenance", "TEXT"),
        ("video_cid", "TEXT"),
        ("revoke_reason", "TEXT"),
        ("record", "TEXT"),
        # 0: the repo holds this record but it fails validation. Such a row
        # grants nothing.
        ("valid", "INTEGER NOT NULL DEFAULT 1"),
        ("invalid_at", "TEXT"),
        ("first_seen_at", "TEXT"),
        ("sort_at", "TEXT"),
        ("unverified_since", "TEXT"),  # as for videos
    ],
    "accounts": [
        # Set by a #sync event: the repo is hidden until a backfill that
        # started after this time re-reads it (R2-05).
        ("desync_since", "TEXT"),
        # rev of the last #sync applied: a replayed #sync is ignored.
        ("sync_rev", "TEXT"),
        # Account signals (consentvid.signals): 1 = bot self-label / AI
        # training denied; signals_at = when they were last read with
        # proofs (NULL: never, so the account's consents are hidden).
        ("bot", "INTEGER NOT NULL DEFAULT 0"),
        ("training_denied", "INTEGER NOT NULL DEFAULT 0"),
        ("signals_at", "TEXT"),
        # Last restrictive flag from a live (unverified) event: a verified
        # read that started before it must not clear it.
        ("flagged_at", "TEXT"),
        # Newest commit rev applied from the live stream: older commit
        # events (a replay) are not applied, but queue a verified re-read.
        # Only revs no further ahead of the local clock than
        # MAX_EVENT_REV_SKEW_US are stored, and a verified backfill resets
        # it (and sync_rev) to the rev it read (R2V-02).
        ("last_rev", "TEXT"),
    ],
    "pending_backfill": [
        # The indexer re-reads pending repos itself (R3-02): failed attempts
        # so far, and when the next one is due ('' = now).
        ("attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("next_try", "TEXT NOT NULL DEFAULT ''"),
        # Last time the row was (re)queued: a backfill only clears rows
        # queued before it started reading the repo.
        ("queued_at", "TEXT NOT NULL DEFAULT ''"),
    ],
}
# A createdAt this far past the first sighting is treated as untrusted.
SORT_SKEW = timedelta(minutes=2)
# How long a statement waits for another connection's write lock. The default
# (5 s) made a busy database look like a bad event (R2-05).
BUSY_TIMEOUT_S = 60.0
# How long the one-time VACUUM of an index from before auto_vacuum waits for
# other connections; if they are busy it is tried again on the next connect.
VACUUM_BUSY_TIMEOUT_S = 1.0
# How long the identifying traces of a withdrawal are kept: tombstones (URI,
# DID, time), revoked consent rows (URI, DID, video URI, time, reason) and
# the URI that withdrew each content hash. They guard against replayed or
# late events (Jetstream keeps days, not months) and feed `revocations`.
# After this, only the content hash and the date stay, as a suppression
# list (the minimum that keeps copies of withdrawn bytes hidden, the
# withdrawal's own purpose); the rest is deleted. That suppression is
# permanent: no later record, not even the same account's, makes those
# bytes usable in the index again (R3V-05). Also deleted after it: the
# account row (DID, status, signals) of an account with nothing left in
# the index (deleted, or every record withdrawn), and consent rows that
# have been invalid that long (R3V-C01). None: keep everything.
TOMBSTONE_RETENTION: timedelta | None = timedelta(days=90)
# How often a long-running index prunes (it also prunes on every connect).
PRUNE_EVERY_S = 3600.0
# How often a long-running index re-reads the dispute list (at most hourly).
DISPUTES_EVERY_S = PRUNE_EVERY_S
DISPUTES_UPDATED_KEY = "dispute_list_updated"  # the applied list's own 'updated'
DISPUTES_FETCHED_KEY = "dispute_list_fetched_at"  # when that copy was read
DISPUTES_PROBLEM_KEY = "dispute_list_problem"  # why the last refresh failed ('' if it didn't)
DISPUTES_SOURCE_KEY = "dispute_list_source"  # where the applied list came from (URL or file)
DISPUTES_APPLIED_KEY = "dispute_list_applied_at"  # when it was stored in this index


def db_path() -> Path:
    return Path(os.environ.get("CONSENTVID_HOME", Path.home() / ".consentvid")) / "appview.db"


def _private_files(p: Path) -> None:
    """Make the database and its -wal/-shm files owner-only (0600), the
    database from its creation: SQLite creates -wal/-shm with the
    database file's mode."""
    if not p.exists():
        os.close(os.open(p, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600))
    for f in (p, p.with_name(p.name + "-wal"), p.with_name(p.name + "-shm")):
        with contextlib.suppress(FileNotFoundError):
            os.chmod(f, 0o600)


def connect(path: Path | None = None, *, timeout: float = BUSY_TIMEOUT_S) -> sqlite3.Connection:
    p = path or db_path()
    if path is None:
        secure_dir(p.parent)  # CONSENTVID_HOME also holds the session and keys
    else:
        p.parent.mkdir(parents=True, exist_ok=True)
    _private_files(p)
    conn = sqlite3.connect(str(p), timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
    # Withdrawn statements are overwritten, not just unlinked: deleted and
    # scrubbed content is zeroed in the file (P-05). Per connection.
    conn.execute("PRAGMA secure_delete = ON")
    if conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 0:
        # Free pages go back to the file system. Effective at once on a new
        # database; an existing one needs a VACUUM, which also rewrites
        # what earlier deletes left in free pages.
        conn.execute("PRAGMA auto_vacuum = FULL")
        if conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone() is not None:
            _vacuum_once(conn, timeout)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    _migrate(conn)
    prune_withdrawals(conn, wait=False)
    _private_files(p)  # the -wal and -shm files exist now
    return conn


def _vacuum_once(conn, timeout: float) -> None:
    conn.execute(f"PRAGMA busy_timeout = {int(VACUUM_BUSY_TIMEOUT_S * 1000)}")
    try:
        conn.execute("VACUUM")
    except sqlite3.OperationalError:
        pass  # other connections are busy: auto_vacuum stays off until a later connect manages it
    finally:
        conn.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")


def checkpoint(conn) -> None:
    """Copy the write-ahead log into the database and truncate it, so the
    pre-delete images of withdrawn records don't linger in appview.db-wal
    (P-05). Call after a commit that deleted or scrubbed something. Never
    waits or raises: while another connection reads, the checkpoint does
    what it can (the frames are copied, the log is reused from the start)
    and the next one truncates."""
    if conn.in_transaction:
        return
    timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
    conn.execute("PRAGMA busy_timeout = 0")
    try:
        with contextlib.suppress(sqlite3.Error):
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    finally:
        conn.execute(f"PRAGMA busy_timeout = {int(timeout)}")


# Consent rows invalid since before the cutoff (?1): they grant nothing,
# but keep the record and the DID.
_OLD_INVALID_CONSENTS = (
    "SELECT uri FROM consents WHERE valid = 0 AND revoked_at IS NULL AND invalid_at IS NOT NULL AND invalid_at < ?1"
)
# Account rows with nothing left in the index (no videos, consents,
# tombstones or queued re-read) and no change since the cutoff (?1): a
# deleted account, or an active one whose every record was withdrawn. The
# row of an account that is taken down, suspended or deactivated is kept:
# it is what keeps the account's records hidden if they are read again
# while the relay says nothing.
_EMPTY_ACCOUNTS = (
    "SELECT a.did FROM accounts a WHERE (a.active = 1 OR a.status = 'deleted') AND "
    "MAX(COALESCE(a.updated_at, ''), COALESCE(a.signals_at, ''), COALESCE(a.flagged_at, ''), "
    "COALESCE(a.desync_since, '')) < ?1 "
    "AND NOT EXISTS (SELECT 1 FROM videos x WHERE x.did = a.did) "
    "AND NOT EXISTS (SELECT 1 FROM consents x WHERE x.did = a.did) "
    "AND NOT EXISTS (SELECT 1 FROM video_tombstones x WHERE x.did = a.did) "
    "AND NOT EXISTS (SELECT 1 FROM consent_tombstones x WHERE x.did = a.did) "
    "AND NOT EXISTS (SELECT 1 FROM pending_backfill x WHERE x.did = a.did)"
)


def prune_withdrawals(conn, now: datetime | None = None, *, wait: bool = True) -> int:
    """Apply TOMBSTONE_RETENTION: delete tombstones and revoked consent rows
    older than it, consent rows invalid for longer than it, and then the
    account rows (DID, status, signals) of accounts with nothing left in
    the index; reduce older withdrawn_bytes rows to the content hash and the
    earliest withdrawal date (their URI, which names the account, becomes
    ``hash:<content hash>``). Returns the number of rows changed;
    commits and checkpoints if any. Writes nothing (takes no write lock)
    when nothing is due; with ``wait=False`` it gives up at once, changing
    nothing, if another connection holds the write lock (the next prune
    does it)."""
    if TOMBSTONE_RETENTION is None or conn.in_transaction:
        return 0
    cutoff = format_dt((now or datetime.now(UTC)) - TOMBSTONE_RETENTION)
    due = conn.execute(
        "SELECT EXISTS (SELECT 1 FROM consent_tombstones WHERE deleted_at < ?1) "
        "OR EXISTS (SELECT 1 FROM video_tombstones WHERE deleted_at < ?1) "
        "OR EXISTS (SELECT 1 FROM consents WHERE revoked_at IS NOT NULL AND revoked_at < ?1) "
        f"OR EXISTS ({_OLD_INVALID_CONSENTS}) "
        "OR EXISTS (SELECT 1 FROM withdrawn_bytes WHERE withdrawn_at < ?1 AND uri NOT LIKE 'hash:%') "
        f"OR EXISTS ({_EMPTY_ACCOUNTS})",
        (cutoff,),
    ).fetchone()[0]
    if not due:
        return 0
    if wait:
        return _prune(conn, cutoff)
    timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
    conn.execute("PRAGMA busy_timeout = 0")
    try:
        return _prune(conn, cutoff)
    except sqlite3.OperationalError:  # locked or busy: leave it to the next prune
        conn.rollback()
        return 0
    finally:
        conn.execute(f"PRAGMA busy_timeout = {int(timeout)}")


def _prune(conn, cutoff: str) -> int:
    changed = 0
    for table in ("consent_tombstones", "video_tombstones"):
        changed += conn.execute(f"DELETE FROM {table} WHERE deleted_at < ?", (cutoff,)).rowcount
    changed += conn.execute(
        "DELETE FROM consents WHERE revoked_at IS NOT NULL AND revoked_at < ?", (cutoff,)
    ).rowcount
    changed += conn.execute(f"DELETE FROM consents WHERE uri IN ({_OLD_INVALID_CONSENTS})", (cutoff,)).rowcount
    old = conn.execute(
        "SELECT content_hash, MIN(withdrawn_at) AS at FROM withdrawn_bytes "
        "WHERE withdrawn_at < ? AND uri NOT LIKE 'hash:%' GROUP BY content_hash",
        (cutoff,),
    ).fetchall()
    for row in old:
        changed += conn.execute(
            "DELETE FROM withdrawn_bytes WHERE content_hash = ? AND withdrawn_at < ? AND uri NOT LIKE 'hash:%'",
            (row["content_hash"], cutoff),
        ).rowcount
        conn.execute(
            "INSERT INTO withdrawn_bytes (uri, content_hash, withdrawn_at) VALUES (?, ?, ?) "
            "ON CONFLICT(uri) DO UPDATE SET withdrawn_at = MIN(withdrawn_at, excluded.withdrawn_at)",
            ("hash:" + row["content_hash"], row["content_hash"], row["at"]),
        )
    # Last: the steps above may have removed an account's last traces.
    changed += conn.execute(f"DELETE FROM accounts WHERE did IN ({_EMPTY_ACCOUNTS})", (cutoff,)).rowcount
    if changed:
        conn.commit()
        checkpoint(conn)
    return changed


def _migrate(conn) -> None:
    added = set()
    for table, cols in _LATER_COLUMNS.items():
        have = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
        for name, decl in cols:
            if name not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
                added.add((table, name))
    if ("accounts", "signals_at") in added:
        # An index from before account signals: every contributor needs a
        # check before their consents show again (the indexer drains these).
        for row in conn.execute("SELECT DISTINCT did FROM consents WHERE revoked_at IS NULL").fetchall():
            queue_backfill(conn, row["did"], "account signals not checked yet")
    if ("videos", "self_labels") in added:
        for row in conn.execute("SELECT uri, record FROM videos WHERE record IS NOT NULL").fetchall():
            try:
                labels = video_view(parse_at_uri(row["uri"]).collection, json.loads(row["record"])).get("labels")
            except (ValueError, TypeError, AttributeError):
                labels = []
            conn.execute("UPDATE videos SET self_labels = ? WHERE uri = ?", (json.dumps(labels or []), row["uri"]))
    # Normalise legacy timestamps so string comparison == time comparison.
    for table, col in (("consents", "expires_at"), ("consents", "created_at"), ("videos", "created_at")):
        for row in conn.execute(f"SELECT uri, {col} AS v FROM {table} WHERE {col} IS NOT NULL").fetchall():
            norm = normalize_dt(row["v"])
            if norm and norm != row["v"]:
                conn.execute(f"UPDATE {table} SET {col} = ? WHERE uri = ?", (norm, row["uri"]))
    # Rows from before first_seen_at existed: indexed_at is the best guess.
    # (Revoked consents are scrubbed: their times are gone on purpose.)
    for table, live in (("consents", "revoked_at IS NULL"), ("videos", "1")):
        for row in conn.execute(
            f"SELECT uri, created_at, indexed_at FROM {table} WHERE first_seen_at IS NULL AND {live}"
        ).fetchall():
            conn.execute(
                f"UPDATE {table} SET first_seen_at = ?, sort_at = ? WHERE uri = ?",
                (row["indexed_at"], _sort_at(row["created_at"], row["indexed_at"]), row["uri"]),
            )
    conn.execute("CREATE INDEX IF NOT EXISTS consents_sort_at ON consents(sort_at)")
    # Revoked rows scrubbed by an older version (or not at all): drop what
    # they still hold.
    conn.execute(
        f"UPDATE consents SET {_SCRUB} WHERE revoked_at IS NOT NULL AND "
        "(record IS NOT NULL OR sort_at IS NOT NULL OR first_seen_at IS NOT NULL OR indexed_at != '')"
    )
    conn.commit()


# ---------------------------------------------------------------- writes -----


def _sort_at(created_at: str | None, first_seen_at: str) -> str:
    """When a record sorts: its createdAt, unless that is more than SORT_SKEW
    after we first saw the record (createdAt is chosen by the contributor and
    untrusted), in which case the first sighting. Bluesky's AppView does the
    same (sortAt = min(createdAt, indexedAt))."""
    created, seen = parse_dt(created_at), parse_dt(first_seen_at)
    if seen is None:
        return normalize_dt(created_at) or first_seen_at
    if created is None or created > seen + SORT_SKEW:
        return format_dt(seen)
    return format_dt(created)


def _first_seen(conn, table: str, uri: str, now: str) -> str:
    row = conn.execute(f"SELECT first_seen_at FROM {table} WHERE uri = ?", (uri,)).fetchone()
    return row["first_seen_at"] if row is not None and row["first_seen_at"] else now


def _record_exists_again(conn, table: str, uri: str) -> None:
    """A read of the repo found the record at ``uri``: an earlier delete of
    it (its tombstone, its withdrawal of the bytes) no longer applies."""
    conn.execute(f"DELETE FROM {table} WHERE uri = ?", (uri,))
    conn.execute("DELETE FROM withdrawn_bytes WHERE uri = ?", (uri,))


def upsert_video(
    conn, uri, did, rkey, cid, v: dict, raw: dict | None = None, *, unverified: str | None = None
) -> None:
    """Store a valid video. ``v`` is its internal view (versions.py);
    ``raw`` the record as published (default: ``v``, i.e. a V1 record).
    ``unverified``: when a live (unsigned) event said so; the row is not
    usable until a re-read stores it without this."""
    raw = v if raw is None else raw
    now = now_iso()
    first_seen = _first_seen(conn, "videos", uri, now)
    created = normalize_dt(v.get("createdAt"))
    if unverified is None:
        _record_exists_again(conn, "video_tombstones", uri)
    conn.execute(
        """
        INSERT INTO videos (uri, did, rkey, cid, title, description, content_hash, duration_ms,
                            width, height, language, tags, storage_ref, mime_type, created_at,
                            indexed_at, record, first_seen_at, sort_at, self_labels, unverified_since)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(uri) DO UPDATE SET
          cid=excluded.cid, title=excluded.title, description=excluded.description,
          content_hash=excluded.content_hash, duration_ms=excluded.duration_ms,
          width=excluded.width, height=excluded.height, language=excluded.language,
          tags=excluded.tags, storage_ref=excluded.storage_ref, mime_type=excluded.mime_type,
          created_at=excluded.created_at, indexed_at=excluded.indexed_at, record=excluded.record,
          first_seen_at=excluded.first_seen_at, sort_at=excluded.sort_at, self_labels=excluded.self_labels,
          unverified_since=excluded.unverified_since
        """,
        (
            uri,
            did,
            rkey,
            cid,
            v.get("title"),
            v.get("description"),
            v.get("contentHash"),
            v.get("durationMs"),
            v.get("width"),
            v.get("height"),
            v.get("language"),
            json.dumps(v.get("tags") or []),
            json.dumps(v.get("storageRef") or {}),
            v.get("mimeType"),
            created or v.get("createdAt"),
            now,
            json.dumps(raw),
            first_seen,
            _sort_at(created, first_seen),
            json.dumps(v.get("labels") or []),
            unverified,
        ),
    )


def upsert_consent(
    conn, uri, did, rkey, cid, c: dict, *, valid: bool = True, raw: dict | None = None,
    unverified: str | None = None,
) -> None:
    """Store a consent. ``c`` is its internal view (versions.py), ``raw``
    the record as published (default: ``c``, i.e. a V1 record).
    ``valid=False`` stores a record that fails validation with no terms at
    all, so it can never be returned as usable. ``unverified``: as for
    upsert_video."""
    raw = c if raw is None else raw
    now = now_iso()
    first_seen = _first_seen(conn, "consents", uri, now)
    created = normalize_dt(c.get("createdAt"))
    sort_at = _sort_at(created, first_seen)
    if unverified is None:
        _record_exists_again(conn, "consent_tombstones", uri)
    if not valid:
        conn.execute(
            """
            INSERT INTO consents (uri, did, rkey, cid, video_uri, purposes, model_classes, modalities,
                                  created_at, indexed_at, record, revoked_at, revoke_reason, valid,
                                  invalid_at, first_seen_at, sort_at)
            VALUES (?, ?, ?, ?, ?, '[]', '[]', '[]', ?, ?, ?, NULL, NULL, 0, ?, ?, ?)
            ON CONFLICT(uri) DO UPDATE SET
              cid=excluded.cid, video_uri=excluded.video_uri, video_cid=NULL, purposes='[]',
              model_classes='[]', modalities='[]', expires_at=NULL, compensation=NULL,
              revocable=NULL, authorship_attested=NULL, rights_basis=NULL, capture_provenance=NULL,
              created_at=excluded.created_at, indexed_at=excluded.indexed_at, record=excluded.record,
              revoked_at=NULL, revoke_reason=NULL, valid=0,
              invalid_at=CASE WHEN consents.valid = 0 AND consents.revoked_at IS NULL
                              THEN consents.invalid_at ELSE excluded.invalid_at END,
              first_seen_at=excluded.first_seen_at, sort_at=excluded.sort_at
            """,
            (uri, did, rkey, cid, c["videoUri"], created, now, json.dumps(raw), now, first_seen, sort_at),
        )
        return
    conn.execute(
        """
        INSERT INTO consents (uri, did, rkey, cid, video_uri, video_cid, purposes, model_classes,
                              modalities, expires_at, compensation, revocable, authorship_attested,
                              rights_basis, capture_provenance, created_at, indexed_at, record,
                              revoked_at, revoke_reason, valid, invalid_at, first_seen_at, sort_at,
                              unverified_since)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 1, NULL, ?, ?, ?)
        ON CONFLICT(uri) DO UPDATE SET
          cid=excluded.cid, video_uri=excluded.video_uri, video_cid=excluded.video_cid,
          purposes=excluded.purposes, model_classes=excluded.model_classes,
          modalities=excluded.modalities, expires_at=excluded.expires_at,
          compensation=excluded.compensation, revocable=excluded.revocable,
          authorship_attested=excluded.authorship_attested, rights_basis=excluded.rights_basis,
          capture_provenance=excluded.capture_provenance, created_at=excluded.created_at,
          indexed_at=excluded.indexed_at, record=excluded.record,
          revoked_at=NULL, revoke_reason=NULL, valid=1, invalid_at=NULL,
          first_seen_at=excluded.first_seen_at, sort_at=excluded.sort_at,
          unverified_since=excluded.unverified_since
        """,
        (
            uri,
            did,
            rkey,
            cid,
            c.get("videoUri"),
            c.get("videoCid"),
            json.dumps(c.get("purposes") or []),
            json.dumps(c.get("modelClasses") or []),
            json.dumps(c.get("modalities") or []),
            normalize_dt(c.get("expiresAt")),
            c.get("compensation"),
            int(bool(c.get("revocable"))),
            int(c.get("authorshipAttested") is True),
            c.get("rightsBasis"),
            c.get("captureProvenance"),
            created or c.get("createdAt"),
            now,
            json.dumps(raw),
            first_seen,
            sort_at,
            unverified,
        ),
    )


# Everything a revoked row no longer needs (the revocation feed keeps uri,
# did, video_uri, revoked_at and the reason). A withdrawn consent is a
# statement about people; the index should not keep it, nor when it was
# made or first seen (indexed_at is NOT NULL: '' for a scrubbed row).
_SCRUB = (
    "record = NULL, purposes = '[]', model_classes = '[]', modalities = '[]', video_cid = NULL, "
    "expires_at = NULL, compensation = NULL, revocable = NULL, authorship_attested = NULL, "
    "rights_basis = NULL, capture_provenance = NULL, created_at = NULL, "
    "sort_at = NULL, first_seen_at = NULL, indexed_at = ''"
)


def revoke_consent(conn, uri: str, reason: str) -> None:
    """Idempotent: a replayed delete keeps the original revoked_at."""
    conn.execute(
        f"UPDATE consents SET revoked_at = ?, revoke_reason = ?, {_SCRUB} WHERE uri = ? AND revoked_at IS NULL",
        (now_iso(), reason, uri),
    )


def tombstone_consent(conn, uri: str, did: str | None = None, now: str | None = None) -> None:
    """Remember that the consent at ``uri`` was deleted, whether or not it
    was ever indexed, so a backfill that listed it before the delete cannot
    bring it back."""
    if did is None:
        try:
            did = parse_at_uri(uri).did
        except ValueError:
            return
    conn.execute(
        "INSERT INTO consent_tombstones (uri, did, deleted_at) VALUES (?, ?, ?) "
        "ON CONFLICT(uri) DO UPDATE SET deleted_at = excluded.deleted_at",
        (uri, did, now or now_iso()),
    )


def withdraw_bytes(conn, uri: str, video_uri: str | None, now: str | None = None) -> None:
    """Remember that the record at ``uri`` (a consent, or the video itself)
    withdrew the bytes of the video at ``video_uri``: no other registration
    of the same bytes is returned by query_consents (V-01). A no-op if the
    video was never indexed (its hash is unknown)."""
    conn.execute(
        "INSERT INTO withdrawn_bytes (uri, content_hash, withdrawn_at) "
        "SELECT ?, content_hash, ? FROM videos WHERE uri = ? AND content_hash IS NOT NULL "
        "ON CONFLICT(uri) DO UPDATE SET content_hash = excluded.content_hash",
        (uri, now or now_iso(), video_uri),
    )


def _video_of_consent(conn, uri: str) -> str | None:
    """The video a consent binds: from its row, else by the sidecar rule
    (same record key, the video collection of the same version)."""
    row = conn.execute("SELECT video_uri FROM consents WHERE uri = ?", (uri,)).fetchone()
    if row is not None:
        return row["video_uri"]
    try:
        at = parse_at_uri(uri)
    except ValueError:
        return None
    video = VIDEO_FOR_CONSENT.get(at.collection)
    return f"at://{at.did}/{video}/{at.rkey}" if video else None


def delete_consent(conn, uri: str, reason: str = "consent deleted") -> None:
    withdraw_bytes(conn, uri, _video_of_consent(conn, uri))
    tombstone_consent(conn, uri)
    revoke_consent(conn, uri, reason)


def _tombstone_videos(conn, where: str, args: tuple, now: str) -> None:
    """Remember when videos were removed, so a backfill that listed them
    before the removal does not bring them back (R3-07)."""
    conn.execute(
        f"INSERT INTO video_tombstones (uri, did, deleted_at) SELECT uri, did, ? FROM videos WHERE {where} "
        "ON CONFLICT(uri) DO UPDATE SET deleted_at = excluded.deleted_at",
        (now, *args),
    )


def delete_video(conn, uri: str, reason: str = "video deleted", *, withdrawn: bool = True) -> None:
    """Remove the video at ``uri`` and revoke its consents. ``withdrawn``
    (a delete, not an invalid rewrite) also withdraws its bytes."""
    now = now_iso()
    if withdrawn:
        withdraw_bytes(conn, uri, uri, now)
    try:
        did = parse_at_uri(uri).did
    except ValueError:
        did = None
    if did is None:
        _tombstone_videos(conn, "uri = ?", (uri,), now)
    else:  # also when the row was never indexed: the delete still happened now
        conn.execute(
            "INSERT INTO video_tombstones (uri, did, deleted_at) VALUES (?, ?, ?) "
            "ON CONFLICT(uri) DO UPDATE SET deleted_at = excluded.deleted_at",
            (uri, did, now),
        )
    conn.execute("DELETE FROM videos WHERE uri = ?", (uri,))
    conn.execute(
        f"UPDATE consents SET revoked_at = ?, revoke_reason = ?, {_SCRUB} "
        "WHERE video_uri = ? AND revoked_at IS NULL",
        (now, reason, uri),
    )


def _purge_repo(conn, did: str, reason: str, now: str) -> None:
    """Revoke (and tombstone) every consent of ``did`` and remove its videos
    (withdrawing their bytes)."""
    conn.execute(
        "INSERT INTO withdrawn_bytes (uri, content_hash, withdrawn_at) "
        "SELECT uri, content_hash, ? FROM videos WHERE did = ? AND content_hash IS NOT NULL "
        "ON CONFLICT(uri) DO UPDATE SET content_hash = excluded.content_hash",
        (now, did),
    )
    conn.execute(
        "INSERT INTO consent_tombstones (uri, did, deleted_at) SELECT uri, did, ? FROM consents WHERE did = ? "
        "ON CONFLICT(uri) DO UPDATE SET deleted_at = excluded.deleted_at",
        (now, did),
    )
    conn.execute(
        f"UPDATE consents SET revoked_at = ?, revoke_reason = ?, {_SCRUB} WHERE did = ? AND revoked_at IS NULL",
        (now, reason, did),
    )
    _tombstone_videos(conn, "did = ?", (did,), now)
    conn.execute("DELETE FROM videos WHERE did = ?", (did,))


def queue_backfill(conn, did: str, reason: str, next_try: str = "") -> None:
    """Queue ``did`` for a re-read, due at ``next_try`` ('' = now). A row
    that already exists keeps its place (since) and its failed attempts."""
    now = now_iso()
    conn.execute(
        "INSERT INTO pending_backfill (did, reason, since, attempts, next_try, queued_at) VALUES (?, ?, ?, 0, ?, ?) "
        "ON CONFLICT(did) DO UPDATE SET reason = excluded.reason, next_try = excluded.next_try, "
        "queued_at = excluded.queued_at",
        (did, reason, now, next_try, now),
    )


def mark_relay_lag(conn, did: str, status: str | None, next_try: str = "") -> None:
    """The relay reports a processing status (throttled, host-throttled,
    desynchronized) for ``did``: its live events may not reach us, so the
    repo is hidden like after a #sync (desync_since) and queued for a
    re-read. Not a withdrawal, and the account stays active."""
    conn.execute(
        "INSERT INTO accounts (did, active, status, updated_at, desync_since) VALUES (?, 1, NULL, '', ?) "
        "ON CONFLICT(did) DO UPDATE SET desync_since = excluded.desync_since",
        (did, now_iso()),
    )
    queue_backfill(conn, did, relay_lag_reason(status), next_try)


def relay_lag_reason(status: str | None) -> str:
    return f"relay {status}: live events may not be relayed"


def set_account_status(conn, did: str, active: bool, status: str | None) -> None:
    if not active and status == "deleted":
        _purge_repo(conn, did, "account deleted", now_iso())
    conn.execute(
        "INSERT INTO accounts (did, active, status, updated_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(did) DO UPDATE SET active=excluded.active, status=excluded.status, "
        "updated_at=excluded.updated_at",
        (did, int(active), status, now_iso()),
    )


def resync_repo(conn, did: str, rev: str | None = None) -> bool:
    """A #sync event: the commit chain broke, so the commits we indexed may no
    longer describe the repo. Fail closed without claiming a withdrawal: hide
    the repo (desync_since) and queue a backfill. Only a backfill that starts
    after this unhides it, and records it no longer finds are then revoked
    like any delete. Returns False (and changes nothing) for a replayed #sync
    whose rev is not newer than the last one applied. The event is unsigned:
    a rev too far in the future (trusted_rev) still hides the repo but is
    never stored, so it can't make later genuine #sync events look replayed
    (R2V-02)."""
    row = conn.execute("SELECT sync_rev FROM accounts WHERE did = ?", (did,)).fetchone()
    old = trusted_rev(row["sync_rev"]) if row is not None else None
    new = trusted_rev(rev)
    if new is not None and old is not None and new <= old:
        return False
    now = now_iso()
    conn.execute(
        # A new row says nothing about the account's status: updated_at ''
        # lets the next backfill set it.
        "INSERT INTO accounts (did, active, status, updated_at, desync_since, sync_rev) VALUES (?, 1, NULL, '', ?, ?) "
        "ON CONFLICT(did) DO UPDATE SET desync_since = excluded.desync_since, sync_rev = excluded.sync_rev",
        (did, now, new or old),
    )
    queue_backfill(conn, did, "commit chain broken (#sync)")
    return True


def clear_desync(conn, did: str, started: str) -> None:
    """A backfill that started at ``started`` re-read the repo: a #sync seen
    before then no longer hides it, and the newest commit rev its verified
    reads came from (read_verified) becomes the repo's last_rev and sync_rev
    (apply_verified_rev)."""
    conn.execute(
        "UPDATE accounts SET desync_since = NULL WHERE did = ? AND desync_since IS NOT NULL AND desync_since < ?",
        (did, started),
    )
    apply_verified_rev(conn, did, started)


# Newest commit rev each repo's verified reads came from (read_verified),
# and when the newest of those reads was made, until a backfill's
# clear_desync applies it. read_verified runs before the backfill takes the
# database's write lock, so it has no connection.
_verified_revs: dict[str, tuple[str, str]] = {}
_verified_revs_lock = threading.Lock()


def _note_verified_rev(did: str, rev) -> None:
    if trusted_rev(rev) is None:
        return
    now = now_iso()
    with _verified_revs_lock:
        old = _verified_revs.get(did)
        _verified_revs[did] = (max(rev, old[0]) if old else rev, now)


def apply_verified_rev(conn, did: str, since: str | None = None) -> str | None:
    """Reset ``did``'s last_rev and sync_rev to the commit rev its verified
    reads came from (the signed state now indexed), whatever unsigned
    events stored before: a forged far-ahead rev can't outlive a verified
    re-read (R2V-02). ``since``: only reads made at or after it count (the
    backfill's start). Returns the rev applied, or None."""
    with _verified_revs_lock:
        hit = _verified_revs.pop(did, None)
    if hit is None or (since is not None and hit[1] < since):
        return None
    conn.execute("UPDATE accounts SET last_rev = ?, sync_rev = ? WHERE did = ?", (hit[0], hit[0], did))
    return hit[0]


def ingest(
    conn, collection: str, uri: str, did: str, rkey: str, cid: str, value: dict, *, hint: bool = False
) -> list[str]:
    """Validate and store one record. Returns validation errors (empty =
    stored). ``hint``: the record comes from a live, unsigned event; it is
    stored but not usable (unverified_since) and the repo is queued for a
    re-read. An invalid record never leaves older terms usable: a consent
    for a video in the same repo is stored as an invalid row, any other
    invalid consent revokes the row it replaces, and an invalid video is
    removed together with its consents."""
    errors = validate_in_repo(collection, value, did, rkey=rkey)
    consent = collection in CONSENT_NSIDS
    if not errors:
        unverified = now_iso() if hint else None
        if consent:
            upsert_consent(conn, uri, did, rkey, cid, consent_view(collection, value), raw=value, unverified=unverified)
            _queue_signal_check(conn, did)
        else:
            upsert_video(conn, uri, did, rkey, cid, video_view(collection, value, did), raw=value, unverified=unverified)
        if hint:
            queue_backfill(conn, did, "live update: re-read to verify")
        return []
    view = consent_view(collection, value) if consent and isinstance(value, dict) else {}
    if consent and _same_repo_video(view, did, collection):
        upsert_consent(conn, uri, did, rkey, cid, view, valid=False, raw=value)
    else:
        invalidate(conn, collection, uri)
    return errors


def _same_repo_video(view, did: str, collection: str) -> bool:
    if not isinstance(view, dict) or not isinstance(view.get("videoUri"), str):
        return False
    try:
        return parse_at_uri(view["videoUri"], VIDEO_FOR_CONSENT[collection]).did == did
    except ValueError:
        return False


def _queue_signal_check(conn, did: str) -> None:
    """A contributor whose account signals were never checked: queue the
    re-read that checks them (their consents stay hidden until then)."""
    if not REQUIRE_SIGNAL_CHECK:
        return
    row = conn.execute("SELECT signals_at FROM accounts WHERE did = ?", (did,)).fetchone()
    unchecked = row is None or row["signals_at"] is None
    if unchecked and conn.execute("SELECT 1 FROM pending_backfill WHERE did = ?", (did,)).fetchone() is None:
        queue_backfill(conn, did, "account signals not checked yet")


def set_account_signals(conn, did: str, bot: bool, training_denied: bool, checked_at: str | None = None) -> None:
    """Record the account's signals as read with proofs at ``checked_at``
    (default now)."""
    conn.execute(
        "INSERT INTO accounts (did, active, status, updated_at, bot, training_denied, signals_at) "
        "VALUES (?, 1, NULL, '', ?, ?, ?) "
        "ON CONFLICT(did) DO UPDATE SET "
        # A live flag newer than this read wins until the next read.
        "bot = CASE WHEN COALESCE(accounts.flagged_at, '') >= excluded.signals_at "
        "THEN MAX(accounts.bot, excluded.bot) ELSE excluded.bot END, "
        "training_denied = CASE WHEN COALESCE(accounts.flagged_at, '') >= excluded.signals_at "
        "THEN MAX(accounts.training_denied, excluded.training_denied) ELSE excluded.training_denied END, "
        "signals_at = excluded.signals_at",
        (did, int(bot), int(training_denied), checked_at or now_iso()),
    )


def flag_account(conn, did: str, *, bot: bool = False, training_denied: bool = False) -> None:
    """Restrictive-only update from an unverified live event: set a flag
    now, never clear one (a verified re-read does that)."""
    conn.execute(
        "INSERT INTO accounts (did, active, status, updated_at, bot, training_denied, flagged_at) "
        "VALUES (?, 1, NULL, '', ?, ?, ?) "
        "ON CONFLICT(did) DO UPDATE SET bot = MAX(accounts.bot, excluded.bot), "
        "training_denied = MAX(accounts.training_denied, excluded.training_denied), "
        "flagged_at = excluded.flagged_at",
        (did, int(bot), int(training_denied), now_iso()),
    )


def handle_signal_event(conn, collection: str, did: str, rkey: str, op: str, record) -> tuple[str, str] | None:
    """A commit to a signal collection (profile / AI preference) by a
    known contributor: flag restrictive changes at once, and queue a
    verified re-read for every change."""
    if not known_did(conn, did):
        return None
    if collection == PROFILE_NSID and rkey != "self":
        return None
    restrictive = ""
    if op in ("create", "update") and isinstance(record, dict):
        if collection == PROFILE_NSID and is_bot_profile(record):
            flag_account(conn, did, bot=True)
            restrictive = "bot self-label"
        elif collection == AI_PREF_NSID and training_allow(record) is False:
            scope = _scope(record)
            ours = scope is not None and (
                (scope[0] == "global" and rkey == "self")
                or (scope[0] == "collection" and scope[1] in RECORD_NSIDS)
            )
            if ours:
                flag_account(conn, did, training_denied=True)
                restrictive = "AI training denied"
    queue_backfill(conn, did, f"{collection} changed")
    what = f"{restrictive}; hidden until re-read" if restrictive else "re-read queued"
    return ("signal", f"{did}: {collection} {op} ({what})")


def invalidate(conn, collection: str, uri: str) -> None:
    """Make sure the record at ``uri`` is no longer usable (it was rewritten
    into something we can't store)."""
    if collection in CONSENT_NSIDS:
        revoke_consent(conn, uri, "rewritten as an invalid record")
    else:
        delete_video(conn, uri, "video rewritten as an invalid record", withdrawn=False)


def _now_us() -> int:
    return time.time_ns() // 1000


# How far ahead of the local clock an unsigned event's rev may be and still
# be stored (as last_rev / sync_rev); verify.MAX_REV_SKEW_US for commits.
MAX_EVENT_REV_SKEW_US = 5 * 60 * 1_000_000


def trusted_rev(rev) -> str | None:
    """``rev`` if it is a TID no more than MAX_EVENT_REV_SKEW_US ahead of the
    local clock, else None. A rev is a timestamp: one far in the future would
    sort after every genuine commit, so an unsigned event carrying it must
    not become the repo's last_rev or sync_rev (R2V-02); a stored one from
    before this check is ignored the same way."""
    if not is_tid(rev):
        return None
    return rev if (decode_tid(rev) >> 10) <= _now_us() + MAX_EVENT_REV_SKEW_US else None


def plausible_time_us(time_us) -> bool:
    """A Jetstream time_us we may persist as the cursor: a positive int no
    more than a day in the future (R3-08: an untrusted stream must not store
    a cursor that later crashes datetime conversion)."""
    return (
        isinstance(time_us, int)
        and not isinstance(time_us, bool)
        and 0 < time_us <= _now_us() + MAX_CURSOR_SKEW_US
    )


def plausible_seq(seq) -> bool:
    return isinstance(seq, int) and not isinstance(seq, bool) and 0 < seq < SEQ_MAX


def _meta(conn, key: str) -> str | None:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def _set_meta(conn, key: str, value) -> None:
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )


def _raw_cursor(conn) -> str | None:
    return _meta(conn, CURSOR_KEY)


def get_cursor(conn) -> int | None:
    """The stored timestamp cursor (unix µs), or None if there is none or it
    is implausible (an already-poisoned database recovers by resuming live)."""
    raw = _raw_cursor(conn)
    try:
        value = int(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None
    return value if plausible_time_us(value) else None


def get_seq(conn) -> int | None:
    raw = _meta(conn, SEQ_KEY)
    try:
        value = int(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None
    return value if plausible_seq(value) else None


def get_gap(conn) -> str | None:
    return _meta(conn, GAP_KEY)


def gap_token(conn) -> tuple[str | None, str | None]:
    """The stored gap and its generation: changes whenever a gap is
    recorded, even when the earliest gap time stays the same."""
    return _meta(conn, GAP_KEY), _meta(conn, GAP_GEN_KEY)


def set_cursor(conn, time_us: int) -> None:
    _set_meta(conn, CURSOR_KEY, time_us)


def record_gap(conn, at_time_us: int | None = None) -> None:
    """Remember that events after ``at_time_us`` (default: the stored
    cursor, else now) may be missing. The earliest gap is kept."""
    when = at_time_us or get_cursor(conn) or _now_us()
    try:
        generation = int(_meta(conn, GAP_GEN_KEY) or 0) + 1
    except ValueError:
        generation = 1
    _set_meta(conn, GAP_GEN_KEY, generation)
    old = get_gap(conn)
    try:
        if old is not None and int(old) <= when:
            return
    except ValueError:
        pass
    _set_meta(conn, GAP_KEY, when)


def clear_gap(conn) -> None:
    conn.execute("DELETE FROM meta WHERE key IN (?, ?)", (GAP_KEY, GAP_GEN_KEY))


def clear_gap_if(conn, token: tuple[str | None, str | None]) -> bool:
    """Clear the gap only if it is still the one ``token`` (from gap_token)
    describes: a gap recorded meanwhile covers events after what a running
    backfill already read, so it must survive. Returns True if cleared (or
    there was none)."""
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        if gap_token(conn) != token:
            conn.rollback()
            return False
        clear_gap(conn)
        conn.commit()
        return True
    except BaseException:
        conn.rollback()
        raise


def _drop_cursors(conn) -> None:
    conn.execute("DELETE FROM meta WHERE key IN (?, ?, ?)", (CURSOR_KEY, SEQ_KEY, HOST_KEY))


def _drop_seq_cursor(conn) -> None:
    """Forget the seq cursor but keep the witnessedAt timestamp, so the next
    connection resumes by time (Jetstream clamps an old one to its floor)."""
    conn.execute("DELETE FROM meta WHERE key IN (?, ?)", (SEQ_KEY, HOST_KEY))


def _dt_to_us(value) -> int | None:
    dt = parse_dt(value)
    if dt is None:
        return None
    return (dt - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(microseconds=1)


def parse_frame(obj) -> dict | None:
    """Normalise one Jetstream frame into the event shape handle_event takes
    ({'kind', 'did', 'seq', 'time_us', 'commit'|'account'|...}), or None to
    skip it. Accepts Jetstream v2 (xrpc.v1.json framing: {"$type":
    "message", "payload": {"$type": "...subscribeEvents#commit", ...}}) and
    the legacy v1 shape (top-level 'kind'). Raises StreamError for an error
    frame."""
    if not isinstance(obj, dict):
        return None
    frame_type = obj.get("$type")
    if frame_type is None and "kind" in obj:
        return obj  # Jetstream v1
    if frame_type == "error":
        raise StreamError(f"Jetstream error {str(obj.get('error'))[:80]}: {str(obj.get('message'))[:200]}")
    if frame_type != "message":
        return None
    p = obj.get("payload")
    if not isinstance(p, dict) or not isinstance(p.get("$type"), str):
        return None
    if not p["$type"].startswith(_V2_PREFIX):
        return None
    kind = p["$type"][len(_V2_PREFIX) :]
    if kind == "info":
        return {"kind": "info", "name": p.get("name"), "message": p.get("message")}
    base = {"did": p.get("did"), "seq": p.get("seq"), "time_us": _dt_to_us(p.get("witnessedAt") or p.get("time"))}
    if kind == "commit":
        commit = {k: p.get(k) for k in ("rev", "operation", "collection", "rkey", "cid", "record") if k in p}
        return {"kind": "commit", **base, "rev": p.get("rev"), "commit": commit}
    if kind == "account":
        acct = p.get("account") if isinstance(p.get("account"), dict) else {}
        return {"kind": "account", **base, "account": {"active": acct.get("active"), "status": acct.get("status")}}
    if kind == "sync":
        # The subscribeRepos#sync body (did, rev, blocks) sits under 'sync'.
        body = p.get("sync") if isinstance(p.get("sync"), dict) else {}
        return {"kind": "sync", **base, "rev": body.get("rev", p.get("rev"))}
    if kind == "identity":
        return {"kind": kind, **base}
    return None  # unknown message types: skip (forward compatibility)


def known_did(conn, did: str) -> bool:
    """Is ``did`` one of our contributors (or queued for a backfill)?"""
    return (
        conn.execute(
            "SELECT 1 FROM consents WHERE did = ? UNION SELECT 1 FROM videos WHERE did = ? "
            "UNION SELECT 1 FROM accounts WHERE did = ? UNION SELECT 1 FROM pending_backfill WHERE did = ? LIMIT 1",
            (did, did, did, did),
        ).fetchone()
        is not None
    )


def handle_event(conn, event: dict) -> tuple[str, str] | None:
    """Apply one (normalised) Jetstream event (no commit). Returns (op,
    subject) for events that concern us; op is create/update/delete/invalid/
    account/sync."""
    if not isinstance(event, dict):
        return None
    kind = event.get("kind")
    did = event.get("did")
    if kind == "account" and isinstance(did, str) and did:
        acct = event.get("account") or {}
        if not isinstance(acct, dict) or not known_did(conn, did):
            return None  # not one of our contributors
        active = bool(acct.get("active"))
        status = acct.get("status")
        if is_operational((active, status)):
            # The relay's own processing state (R3-01), not the account's:
            # never a deactivation. Its events may be missing, though, so
            # hide the repo until the indexer has re-read it.
            mark_relay_lag(conn, did, status)
            return ("account", f"{did}: relay reports {status}; hidden until the indexer re-reads the repo")
        was = conn.execute("SELECT active, desync_since FROM accounts WHERE did = ?", (did,)).fetchone()
        set_account_status(conn, did, active, status)
        if active and was is not None and (not was["active"] or was["desync_since"] is not None):
            # Records may have changed while we ignored the account (or
            # while the relay was not forwarding its events). The event is
            # unsigned: the repo stays hidden until that re-read.
            if REQUIRE_VERIFIED_READ:
                conn.execute("UPDATE accounts SET desync_since = ? WHERE did = ?", (now_iso(), did))
            queue_backfill(conn, did, "account reactivated" if not was["active"] else "relay caught up")
            if REQUIRE_VERIFIED_READ:
                return ("account", f"{did} active={acct.get('active')}; hidden until the indexer re-reads the repo")
        return ("account", f"{did} active={acct.get('active')} status={status}")
    if kind == "sync" and isinstance(did, str) and did:
        if not known_did(conn, did):
            return None
        rev = event.get("rev")
        if not resync_repo(conn, did, rev if isinstance(rev, str) else None):
            return None  # a replayed #sync
        return (
            "sync",
            f"{did}: commit chain broken; its consents are hidden until the indexer re-reads the repo "
            "(normally within a minute; `appview backfill --pending` forces it)",
        )
    if kind != "commit":
        return None
    commit = event.get("commit") or {}
    if not isinstance(commit, dict):
        return None
    collection, rkey, op = commit.get("collection"), commit.get("rkey"), commit.get("operation")
    if not (did and rkey and op) or not (isinstance(did, str) and isinstance(rkey, str)):
        return None
    rev = event.get("rev") or commit.get("rev")
    if is_tid(rev) and _older_than_applied(conn, did, rev):
        # The sync spec: ignore commits older than the newest one processed
        # for the repo. Not "or equal": Jetstream splits one commit (a video
        # and its consent are written together) into events sharing its rev.
        # The newest rev came from unsigned events too, so instead of
        # dropping the event silently the repo is re-read with proofs, and
        # a delete hides its record meanwhile (R2V-02).
        _older_event(conn, did, collection, rkey, op)
        return None
    if collection in SIGNAL_COLLECTIONS:
        result = handle_signal_event(conn, collection, did, rkey, op, commit.get("record"))
    else:
        result = _handle_record_event(conn, collection, did, rkey, op, commit)
    if result is not None and is_tid(rev):
        _note_rev(conn, did, rev)
    return result


def _older_than_applied(conn, did: str, rev: str) -> bool:
    row = conn.execute("SELECT last_rev FROM accounts WHERE did = ?", (did,)).fetchone()
    last = trusted_rev(row["last_rev"]) if row is not None else None
    return last is not None and rev < last


def _older_event(conn, did: str, collection, rkey, op) -> None:
    """An event older than the repo's last_rev: not applied. With verified
    re-reads on, the repo is queued for one (it settles what the event
    claimed, with proofs), and a delete hides the record until then without
    writing a revocation: a forged newer rev can then never keep a genuine
    delete from taking effect."""
    if not REQUIRE_VERIFIED_READ:
        return
    if op == "delete" and collection in RECORD_NSIDS and isinstance(rkey, str):
        uri = f"at://{did}/{collection}/{rkey}"
        table = "consents" if collection in CONSENT_NSIDS else "videos"
        conn.execute(
            f"UPDATE {table} SET unverified_since = COALESCE(unverified_since, ?) WHERE uri = ?", (now_iso(), uri)
        )
    queue_backfill(conn, did, "event older than the last applied revision: re-read to verify")


def _note_rev(conn, did: str, rev: str) -> None:
    """Store ``rev`` as the repo's last_rev if it is newer and trusted_rev
    accepts it (a stored rev trusted_rev refuses is replaced)."""
    if trusted_rev(rev) is None:
        return
    row = conn.execute("SELECT last_rev FROM accounts WHERE did = ?", (did,)).fetchone()
    last = trusted_rev(row["last_rev"]) if row is not None else None
    if last is not None and rev <= last:
        return
    conn.execute(
        # A new row says nothing about the account's status (updated_at '').
        "INSERT INTO accounts (did, active, status, updated_at, last_rev) VALUES (?, 1, NULL, '', ?) "
        "ON CONFLICT(did) DO UPDATE SET last_rev = excluded.last_rev",
        (did, rev),
    )


def _withdrawn(conn, collection: str, uri: str) -> bool:
    """Was the record at ``uri`` deleted (a tombstone) or, for a consent,
    revoked or rewritten as an invalid record?"""
    if collection in CONSENT_NSIDS:
        sql = (
            "SELECT 1 FROM consent_tombstones WHERE uri = ? UNION ALL "
            "SELECT 1 FROM consents WHERE uri = ? AND (revoked_at IS NOT NULL OR valid = 0) LIMIT 1"
        )
        return conn.execute(sql, (uri, uri)).fetchone() is not None
    return conn.execute("SELECT 1 FROM video_tombstones WHERE uri = ?", (uri,)).fetchone() is not None


def _handle_record_event(conn, collection: str, did: str, rkey: str, op: str, commit: dict):
    if collection not in RECORD_NSIDS:
        return None
    try:
        parse_at_uri(f"at://{did}/{collection}/{rkey}")
    except ValueError:
        return None
    uri = f"at://{did}/{collection}/{rkey}"
    if op in ("create", "update"):
        cid = commit.get("cid")
        if not is_record_cid(cid):
            return ("invalid", f"{uri}: the event's cid is not a record CID")
        hint = REQUIRE_VERIFIED_READ
        if hint and _withdrawn(conn, collection, uri):
            # An unsigned event never undoes a withdrawal (nor removes it
            # from the revocation feed): only the re-read can, by finding
            # the record in the repo.
            queue_backfill(conn, did, "live update of a withdrawn record: re-read to verify")
            return (op, f"{uri}: after a withdrawal; ignored until the indexer re-reads the repo")
        # ingest never leaves the old terms live after an invalid rewrite.
        errors = ingest(conn, collection, uri, did, rkey, cid, commit.get("record") or {}, hint=hint)
        if errors:
            return ("invalid", f"{uri}: {errors[0]}")
        return (op, f"{uri} (hidden until the indexer re-reads the repo)" if hint else uri)
    if op == "delete":
        if collection in CONSENT_NSIDS:
            delete_consent(conn, uri)
        else:
            delete_video(conn, uri)
        return (op, uri)
    return None


def _is_v2(url: str) -> bool:
    return "/xrpc/" in urlsplit(url).path


# Event kinds the indexer acts on. #identity is not needed (handles are
# resolved on demand) and would cost a database commit per frame.
STREAM_KINDS = ("commit", "account", "sync")
# handle_event results that may have deleted or scrubbed rows: the indexer
# truncates the write-ahead log after them (checkpoint).
_SCRUBBING_OPS = ("delete", "invalid", "account")


def stream_url(base: str | None = None) -> str:
    """The subscription URL: our two collections, no lossy size limit. On
    Jetstream v2, collections= filters only commits; kinds= asks for exactly
    the commit, account and sync events the indexer uses."""
    base = base or JETSTREAM_URL
    collections = RECORD_NSIDS + SIGNAL_COLLECTIONS
    if _is_v2(base):
        params = "&".join([f"collections={c}" for c in collections] + [f"kinds={k}" for k in STREAM_KINDS])
    else:  # legacy v1 /subscribe
        params = "&".join(f"wantedCollections={c}" for c in collections)
    return f"{base}?{params}"


def _resume_cursor(conn, base: str, on_event) -> int | None:
    """The cursor to connect with: the stored seq when it belongs to this
    Jetstream instance, else the stored timestamp (rewound). A timestamp
    older than GAP_WARN_US may already be past the replay window: the gap
    is recorded up front."""
    host = urlsplit(base).hostname
    if _is_v2(base) and _meta(conn, HOST_KEY) == host:
        seq = get_seq(conn)
        if seq is not None:
            return seq
    time_us = get_cursor(conn)
    raw = _raw_cursor(conn)
    if time_us is None:
        if raw is not None and on_event:
            on_event("invalid", f"ignoring implausible stored cursor {raw!r}; resuming live")
        return None
    if _now_us() - time_us > GAP_WARN_US:
        record_gap(conn, time_us)
        conn.commit()
        if on_event:
            on_event("gap", _gap_message(time_us, "the stored cursor is older than Jetstream's 36 h replay"))
    return max(time_us - CURSOR_REWIND_US, 0)


def _gap_message(at_us, why: str) -> str:
    return (
        f"{why}: events after {_fmt_cursor(_int_or_none(at_us))} may be missing. "
        "Repair with `consentvid appview backfill --all`."
    )


def _cursor_too_old(e: BaseException) -> bool:
    """A v2 handshake refused with HTTP 400 CursorTooOld."""
    response = getattr(e, "response", None)
    status = getattr(response, "status_code", None)
    if status != 400:
        return False
    body = getattr(response, "body", b"") or b""
    if isinstance(body, str):
        body = body.encode()
    return b"CursorTooOld" in body or "CursorTooOld" in str(e)


def _note_position(conn, event: dict, host: str | None, on_event) -> None:
    seq, time_us = event.get("seq"), event.get("time_us")
    if seq is not None:
        if plausible_seq(seq):
            _set_meta(conn, SEQ_KEY, seq)
            if host:
                _set_meta(conn, HOST_KEY, host)
        elif on_event:
            on_event("invalid", f"implausible seq {str(seq)[:40]!r}; cursor not moved")
    if time_us is not None or "time_us" in event:
        if plausible_time_us(time_us):
            set_cursor(conn, time_us)
        elif on_event and seq is None:
            on_event("invalid", f"implausible time_us {str(time_us)[:40]!r}; cursor not moved")


async def index_loop(
    conn,
    on_event: Callable[[str, str], None] | None = None,
    stop_after: int | None = None,
    max_backoff: float = 60.0,
    drain: Callable[[str], object] | None = None,
    drain_interval: float = 5.0,
    disputes: Callable[[], object] | None = None,
) -> int:
    """Follow Jetstream forever (or until ``stop_after`` relevant events),
    persisting the cursor so restarts and dropped connections resume without
    missing revocations. Resumes by seq on the same Jetstream instance, else
    by witnessedAt time. Jetstream keeps 36 h of replay; a resume past it
    (CursorTooOld / OutdatedCursor) records a gap, shown by ``appview stats``
    and ``doctor``, which ``appview backfill --all`` repairs.

    ``drain(did)``: re-read one pending repo (#sync, reactivation, relay
    lag). With it, a background task works through pending_backfill every
    ``drain_interval`` seconds, one repo at a time in a worker thread, so a
    hidden repo comes back without an operator (R3-02). The global gap is
    never cleared by it: only ``backfill --all`` does that.

    ``disputes()``: load the dispute list (consentvid.disputes). With it, a
    background task applies the list at start and every DISPUTES_EVERY_S
    (refresh_disputes); when no list can be had, the index keeps serving
    with the one it has, and ``stats`` says so."""
    tasks = []
    if drain is not None:
        tasks.append(asyncio.create_task(_drain_loop(conn, drain, drain_interval, on_event)))
    if disputes is not None:
        tasks.append(asyncio.create_task(_disputes_loop(conn, disputes, DISPUTES_EVERY_S, on_event)))
    try:
        return await _index_loop(conn, on_event, stop_after, max_backoff)
    finally:
        for task in tasks:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):  # stopping anyway
                await task


def jetstream_urls() -> list[str]:
    """The instances to use, in order. A JETSTREAM_URL set apart from the
    list (e.g. a test or a private instance) is used alone."""
    if JETSTREAM_URL not in JETSTREAM_URLS:
        return [JETSTREAM_URL]
    return [JETSTREAM_URL] + [u for u in JETSTREAM_URLS if u != JETSTREAM_URL]


def _start_index(urls: list[str], stored_host: str | None) -> int:
    """Start on the instance the stored seq belongs to, if it is listed:
    its seq resumes exactly; any other start resumes by time."""
    for i, u in enumerate(urls):
        if urlsplit(u).hostname == stored_host:
            return i
    return 0


async def _index_loop(conn, on_event, stop_after, max_backoff) -> int:
    n, backoff = 0, min(1.0, max_backoff)
    too_big_at, too_big_count = None, 0
    urls = jetstream_urls()
    which = _start_index(urls, _meta(conn, HOST_KEY))
    base = urls[which]
    host = urlsplit(base).hostname
    failures = 0  # consecutive connections to this instance that got no frame
    last_prune = time.monotonic()
    if _meta(conn, HOST_KEY) not in (None, host):
        # Seqs are per instance: another instance's seq would skip or replay.
        conn.execute("DELETE FROM meta WHERE key IN (?, ?)", (SEQ_KEY, HOST_KEY))
        conn.commit()
    while True:
        got_frame = False
        url = stream_url(base)
        cursor = _resume_cursor(conn, base, on_event)
        if cursor is not None:
            url += f"&cursor={cursor}"
        by_seq = cursor is not None and cursor < SEQ_MAX  # else a timestamp (or live)
        # Seq cursors are inclusive: skip what we already applied (R2-05).
        last_seq = get_seq(conn) if _is_v2(base) and _meta(conn, HOST_KEY) == host else None
        kwargs = {"ping_interval": 30, "max_size": MAX_FRAME + 64 * 1024}
        if _is_v2(base):
            kwargs["subprotocols"] = ["xrpc.v1.json"]
        try:
            async with websockets.connect(url, **kwargs) as ws:
                backoff = 1.0
                async for raw in ws:
                    got_frame, failures = True, 0
                    try:
                        obj = json.loads(raw)
                    except (ValueError, RecursionError):
                        continue
                    event = parse_frame(obj)  # StreamError: reconnect
                    if event is None:
                        continue
                    if event.get("kind") == "info":
                        name = str(event.get("name"))[:40]
                        if name == "OutdatedCursor":
                            record_gap(conn)
                            conn.commit()
                            if on_event:
                                on_event("gap", _gap_message(get_gap(conn), "Jetstream clamped an outdated cursor"))
                        elif name == "FutureCursor":
                            # Our seq is from another (or a rebuilt) archive and
                            # Jetstream started at its live tip: everything since
                            # our last event would be skipped (R2-04).
                            _drop_seq_cursor(conn)
                            conn.commit()
                            last_seq = None
                            if by_seq and get_cursor(conn) is not None:
                                if on_event:
                                    on_event("info", "FutureCursor: reconnecting from the stored timestamp")
                                raise StreamError("FutureCursor: seq cursor unknown to this archive")
                            record_gap(conn)
                            conn.commit()
                            if on_event:
                                on_event("gap", _gap_message(get_gap(conn), "Jetstream started at its live tip (FutureCursor)"))
                        elif on_event:
                            on_event("info", f"{name}: {str(event.get('message'))[:200]}")
                        continue
                    seq = event.get("seq")
                    if last_seq is not None and plausible_seq(seq) and seq <= last_seq:
                        continue  # already applied (inclusive cursor / overlap)
                    try:
                        result = handle_event(conn, event)
                    except sqlite3.OperationalError:
                        # The database, not the event: locked, busy, disk full.
                        # Don't advance the cursor; reconnect and replay it.
                        conn.rollback()
                        raise
                    except Exception as e:  # noqa: BLE001 — a poison event must not halt the index
                        conn.rollback()
                        result = ("invalid", f"event skipped: {type(e).__name__}: {e}")
                    _note_position(conn, event, host if _is_v2(base) else None, on_event)
                    conn.commit()
                    if result is not None and result[0] in _SCRUBBING_OPS:
                        checkpoint(conn)
                    if time.monotonic() - last_prune >= PRUNE_EVERY_S:
                        last_prune = time.monotonic()
                        prune_withdrawals(conn)
                    if _is_v2(base) and plausible_seq(seq):
                        last_seq = seq
                    if result is None:
                        continue
                    if on_event:
                        on_event(*result)
                    if result[0] != "invalid":
                        n += 1
                    if stop_after and n >= stop_after:
                        return n
        except (OSError, websockets.exceptions.WebSocketException, sqlite3.OperationalError) as e:
            with contextlib.suppress(sqlite3.Error):
                conn.rollback()
            if _cursor_too_old(e):
                # The seq is past Jetstream's retention. A timestamp cursor is
                # clamped to the retention floor instead of refused, so resume
                # from the stored witnessedAt: that replays everything still
                # available (revocations included) and keeps the gap minimal.
                # The gap is recorded either way; a backfill repairs it.
                record_gap(conn)
                gap = get_gap(conn)
                if by_seq and get_cursor(conn) is not None:
                    _drop_seq_cursor(conn)
                    why = "Jetstream refused the seq cursor (CursorTooOld); resuming from its retention floor"
                else:
                    _drop_cursors(conn)  # nothing older to fall back to: go live
                    why = "Jetstream refused the cursor (CursorTooOld)"
                conn.commit()
                if on_event:
                    on_event("gap", _gap_message(gap, why))
            elif _close_code(e) == 1009:
                # A frame over our limit: replaying from the same cursor would
                # hit it again forever, and no later revocation would apply.
                at = (get_seq(conn), get_cursor(conn))
                too_big_count = too_big_count + 1 if at == too_big_at else 1
                too_big_at = at
                if too_big_count >= MAX_1009_RETRIES:
                    too_big_at, too_big_count = None, 0
                    if at != (None, None):
                        # Record the gap and drop the cursor: the next
                        # connection is a live tail (no cursor, no rewind).
                        record_gap(conn, at[1])
                        _drop_cursors(conn)
                        conn.commit()
                    if on_event:
                        on_event(
                            "gap",
                            f"a Jetstream message over {MAX_FRAME} bytes at cursor {_fmt_cursor(at[1])} failed "
                            f"{MAX_1009_RETRIES} times; skipping to live. Events after it may be "
                            "missing: run `consentvid appview backfill --all`.",
                        )
            else:
                too_big_at, too_big_count = None, 0
            if not got_frame and not _cursor_too_old(e):
                failures += 1
            if failures >= FAILOVER_AFTER and len(urls) > 1:
                # Move to the next instance. Its seqs are unrelated, so the
                # next connection resumes from the stored timestamp, rewound
                # (_resume_cursor ignores a seq stored for another host).
                which, failures = (which + 1) % len(urls), 0
                base = urls[which]
                host = urlsplit(base).hostname
                backoff = min(1.0, max_backoff)
                if on_event:
                    on_event("failover", f"switching to Jetstream {host}")
                continue
            if on_event:
                on_event("reconnect", f"{type(e).__name__}: {e} (retry in {backoff:.0f}s)")
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, max_backoff)


def _close_code(e: BaseException) -> int | None:
    if not isinstance(e, websockets.exceptions.ConnectionClosed):
        return None
    for frame in (getattr(e, "rcvd", None), getattr(e, "sent", None)):
        if frame is not None and getattr(frame, "code", None) == 1009:
            return 1009
    return None


# ------------------------------------------------------- relay discovery -----

DEFAULT_RELAY = "https://relay1.us-east.bsky.network"
RELAY_PAGE_LIMIT = 2000
# Statuses a relay reports about its OWN processing of a repo, not about the
# account (atproto.com/specs/account: for these "active may be true"; the
# indigo relay reports active=false for them anyway). 'host-throttled' is
# set whenever the PDS exceeds the relay's per-host account limit (100 for a
# new host by default), which a community or university PDS easily does.
# They never mean withdrawal or takedown: the PDS stays authoritative, and
# only the live firehose may lag. Every other inactive status (including
# unknown strings and None) stays authoritative, so unknown values fail closed.
RELAY_OPERATIONAL_STATUSES = frozenset({"throttled", "host-throttled", "desynchronized"})


def is_operational(answer) -> bool:
    """Is ``answer`` ((active, status) from getRepoStatus or an #account
    event) a relay-processing status rather than an account status?"""
    return (
        isinstance(answer, tuple)
        and len(answer) == 2
        and answer[0] is False
        and answer[1] in RELAY_OPERATIONAL_STATUSES
    )


def _relay_get(relay: str, nsid_path: str, params: dict):
    """GET a relay XRPC endpoint through the size/time-capped client.
    Returns (status, parsed JSON or None)."""
    import httpx

    from consentvid.identity import _http, capped_send

    client = _http()
    request = client.build_request("GET", f"{relay.rstrip('/')}/xrpc/{nsid_path}", params=params)
    resp = capped_send(client, request)
    try:
        body = json.loads(resp.content) if resp.content else None
    except (ValueError, RecursionError):
        body = None
    if resp.status_code >= 500:
        raise httpx.HTTPStatusError(f"{nsid_path}: HTTP {resp.status_code}", request=request, response=resp)
    return resp.status_code, body


def list_repos_by_collection(relay: str, collection: str, *, max_pages: int | None = None) -> list[str]:
    """DIDs the relay lists as holding records of ``collection``
    (com.atproto.sync.listReposByCollection). A candidate list: it can be
    stale, so every DID is still read from its own PDS. Non-DIDs are dropped;
    a repeated cursor or too many pages raises."""
    from consentvid.errors import ConsentVidError
    from consentvid.identity import MAX_PAGES, with_retry
    from consentvid.records import is_did

    max_pages = max_pages or MAX_PAGES
    out, seen, cursor = [], set(), None
    for _ in range(max_pages):
        params = {"collection": collection, "limit": RELAY_PAGE_LIMIT}
        if cursor:
            params["cursor"] = cursor
        status, body = with_retry(
            lambda params=params: _relay_get(relay, "com.atproto.sync.listReposByCollection", params),
            what="listReposByCollection",
        )
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("repos", []), list):
            raise ConsentVidError(f"relay {relay} answered listReposByCollection with HTTP {status}")
        for repo in body.get("repos") or []:
            did = repo.get("did") if isinstance(repo, dict) else None
            if is_did(did) and did not in out:
                out.append(did)
        cursor = body.get("cursor")
        if not cursor or not isinstance(cursor, str):
            return out
        if cursor in seen:
            raise ConsentVidError(f"relay {relay} repeated listReposByCollection cursor {cursor[:40]!r}")
        seen.add(cursor)
    raise ConsentVidError(f"relay {relay} returned more than {max_pages} pages for {collection}")


def relay_repo_status(relay: str, did: str) -> tuple[bool, str | None]:
    """(active, status) of ``did`` per the relay (com.atproto.sync.getRepoStatus).
    Raises RepoUnavailable(did, "not-found") for RepoNotFound (a relay only
    knows repos it crawls, so that alone doesn't prove a deletion), and
    ConsentVidError / network errors on any other failure."""
    from consentvid.errors import ConsentVidError, RepoUnavailable
    from consentvid.identity import with_retry

    status, body = with_retry(
        lambda: _relay_get(relay, "com.atproto.sync.getRepoStatus", {"did": did}), what="getRepoStatus"
    )
    if status in (400, 404) and isinstance(body, dict) and body.get("error") == "RepoNotFound":
        raise RepoUnavailable(did, "not-found", f"relay {relay} doesn't know {did}")
    if status != 200 or not isinstance(body, dict) or not isinstance(body.get("active"), bool):
        raise ConsentVidError(f"relay {relay} answered getRepoStatus with HTTP {status}")
    st = body.get("status")
    return body["active"], st if isinstance(st, str) else None


def relay_latest_rev(relay: str, did: str) -> str | None:
    """The newest repo rev the relay has seen for ``did``
    (com.atproto.sync.getLatestCommit), or None if it doesn't know the repo
    or answers without a TID. Network errors raise."""
    from consentvid.identity import with_retry

    status, body = with_retry(
        lambda: _relay_get(relay, "com.atproto.sync.getLatestCommit", {"did": did}), what="getLatestCommit"
    )
    rev = body.get("rev") if status == 200 and isinstance(body, dict) else None
    return rev if is_tid(rev) else None


def known_dids(conn) -> set[str]:
    rows = conn.execute(
        "SELECT did FROM consents UNION SELECT did FROM videos UNION SELECT did FROM accounts "
        "UNION SELECT did FROM pending_backfill"
    )
    return {r["did"] for r in rows}


def pending_dids(conn) -> list[str]:
    return [r["did"] for r in conn.execute("SELECT did FROM pending_backfill ORDER BY since")]


def pending_rows(conn) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT did, reason, since, attempts, next_try FROM pending_backfill ORDER BY since"
    ).fetchall()


def clear_pending(conn, did: str, started: str | None = None) -> None:
    """Forget the pending re-read of ``did``. With ``started`` (when a
    backfill began reading the repo), only a row queued before then: one
    queued while the backfill ran (a #sync, a reactivation) still needs a
    re-read."""
    if started is None:
        conn.execute("DELETE FROM pending_backfill WHERE did = ?", (did,))
    else:
        conn.execute("DELETE FROM pending_backfill WHERE did = ? AND queued_at < ?", (did, started))


def due_pending(conn, now: str | None = None) -> str | None:
    """The oldest pending DID whose next attempt is due."""
    row = conn.execute(
        "SELECT did FROM pending_backfill WHERE next_try <= ? ORDER BY since, did LIMIT 1", (now or now_iso(),)
    ).fetchone()
    return row["did"] if row is not None else None


def read_verified(did: str, collection: str, listed, fetch=None) -> list:
    """The records a listRecords of ``did``'s ``collection`` named, each
    re-read with verify.fetch_verified (signature and Merkle proof, against
    the DID's own key): those proven present, as VerifiedRecords (uri, cid,
    value), so a backfill stores the proven CID and value and never what a
    listing or a firehose claimed. Values are converted from DAG-CBOR to
    atproto JSON (records.cbor_to_json: CID links such as a #pdsBlobRef blob
    become {"$link": ...}). Entries naming another repo or collection are
    passed through as listed (the backfill refuses them). Any failed read,
    or a value that can't be converted, raises (and is logged): the backfill
    fails as a whole and is retried, so nothing already indexed is revoked
    or removed because of it (R2V-05). The newest commit rev read is kept
    for the backfill's clear_desync (apply_verified_rev)."""
    if fetch is None:
        from consentvid.verify import fetch_verified as fetch
    out = []
    for r in listed:
        try:
            at = parse_at_uri(getattr(r, "uri", None))
        except (ValueError, TypeError):
            out.append(r)
            continue
        if at.did != did or at.collection != collection:
            out.append(r)
            continue
        rec = fetch(at)
        if getattr(rec, "proven", False):
            _note_verified_rev(did, getattr(rec, "rev", None))
        if rec.present:
            try:
                value = cbor_to_json(rec.value)
            except (TypeError, ValueError, RecursionError) as e:
                msg = (
                    f"{at}: its verified record could not be converted ({type(e).__name__}: {e}); "
                    "the repo is not updated"
                )
                _log.warning(msg)
                raise ConsentVidError(msg) from e
            out.append(dataclasses.replace(rec, value=value) if dataclasses.is_dataclass(rec) else rec)
    return out


DRAIN_BACKOFF_BASE_S = 30
DRAIN_BACKOFF_MAX_S = 6 * 3600
RELAY_LAG_RECHECK_S = 3600


def note_drain_failure(conn, did: str) -> str:
    """Count a failed re-read of ``did`` and push its next attempt back
    (30 s, 60 s, ... at most 6 h). Returns when it is due."""
    row = conn.execute("SELECT attempts FROM pending_backfill WHERE did = ?", (did,)).fetchone()
    attempts = (row["attempts"] if row is not None else 0) + 1
    delay = min(DRAIN_BACKOFF_BASE_S * 2**attempts, DRAIN_BACKOFF_MAX_S)
    due = format_dt(datetime.now(UTC) + timedelta(seconds=delay))
    conn.execute("UPDATE pending_backfill SET attempts = ?, next_try = ? WHERE did = ?", (attempts, due, did))
    return due


async def drain_once(conn, drain: Callable[[str], object], on_event=None) -> str | None:
    """One drain tick: re-read the oldest due pending repo with ``drain(did)``
    in a worker thread (``drain`` opens its own database connection and
    settles the pending row itself on success). A failure is counted and
    retried later with backoff. Returns the DID it worked on, if any."""
    did = due_pending(conn)
    if did is None:
        return None
    try:
        await asyncio.to_thread(drain, did)
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001 — one bad repo must not stop the indexer
        due = note_drain_failure(conn, did)
        conn.commit()
        if on_event:
            on_event("drain", f"{did}: re-read failed ({type(e).__name__}: {e}); next try {due}")
        return did
    checkpoint(conn)  # the re-read may have revoked or removed rows
    if on_event:
        on_event("drain", f"{did}: re-read")
    return did


async def _drain_loop(conn, drain, interval: float, on_event) -> None:
    while True:
        await asyncio.sleep(interval)
        try:
            await drain_once(conn, drain, on_event)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 — e.g. a busy database: try again next tick
            if conn.in_transaction:
                conn.rollback()
            if on_event:
                on_event("drain", f"drain tick failed ({type(e).__name__}: {e}); retrying")


# ------------------------------------------------------------ dispute list ---


def _dispute_keys(dl) -> list[tuple[str, str]]:
    from consentvid.disputes import hash_hex

    out = []
    for e in dl.entries:
        if e.kind == "contentHash":
            out.append(("hash:" + hash_hex(e.value), e.reason))
        else:
            out.append((f"{e.kind}:{e.value}", e.reason))
    return out


def apply_dispute_list(conn, dl, *, source: str | None = None, allow_older: bool = False) -> None:
    """Replace the stored dispute list with ``dl`` (a disputes.DisputeList),
    in one transaction: queries see the old list or the new one, never a
    mix. ``source`` (default ``dl.source``): where it came from, shown by
    ``stats`` with its fetch time and its own ``updated``. A list from the
    same source as the stored one but older than it is refused
    (DisputeListError) unless ``allow_older`` (R3V-04)."""
    from consentvid.disputes import DisputeListError

    source = source or dl.source or "unknown"
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        had_source, had_updated = _meta(conn, DISPUTES_SOURCE_KEY), parse_dt(_meta(conn, DISPUTES_UPDATED_KEY))
        if not allow_older and had_source == source and had_updated and parse_dt(dl.updated) < had_updated:
            raise DisputeListError(
                f"the dispute list from {source} (updated {dl.updated}) is older than the one this index "
                f"already applied from there (updated {format_dt(had_updated)}): not applied"
            )
        conn.execute("DELETE FROM disputed")
        conn.executemany("INSERT INTO disputed (key, reason) VALUES (?, ?)", _dispute_keys(dl))
        _set_meta(conn, DISPUTES_UPDATED_KEY, dl.updated)
        _set_meta(conn, DISPUTES_FETCHED_KEY, dl.fetched_at or now_iso())
        _set_meta(conn, DISPUTES_SOURCE_KEY, source)
        _set_meta(conn, DISPUTES_APPLIED_KEY, now_iso())
        problem = f"the list could not be fetched; using the cached copy from {dl.fetched_at}" if dl.stale else ""
        _set_meta(conn, DISPUTES_PROBLEM_KEY, problem)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def note_dispute_problem(conn, problem: str) -> None:
    """Record that the dispute list could not be refreshed. The list
    applied before (if any) stays in force; ``stats`` shows the problem."""
    _set_meta(conn, DISPUTES_PROBLEM_KEY, problem[:500])
    conn.commit()


def dispute_list_state(conn) -> dict:
    return {
        "dispute_list_source": _meta(conn, DISPUTES_SOURCE_KEY),
        "dispute_list_updated": _meta(conn, DISPUTES_UPDATED_KEY),
        "dispute_list_fetched_at": _meta(conn, DISPUTES_FETCHED_KEY),
        "dispute_list_applied_at": _meta(conn, DISPUTES_APPLIED_KEY),
        "dispute_list_entries": conn.execute("SELECT COUNT(*) FROM disputed").fetchone()[0],
        "dispute_list_problem": _meta(conn, DISPUTES_PROBLEM_KEY) or None,
    }


async def refresh_disputes(conn, load: Callable[[], object], on_event=None) -> bool:
    """Load the dispute list (``load``, run in a worker thread: it reads the
    network) and apply it. On failure the index keeps serving with the list
    it has (none, if it never had one), logs the problem and records it for
    ``stats``. True if a list was applied."""
    try:
        dl = await asyncio.to_thread(load)
        apply_dispute_list(conn, dl)
    except Exception as e:  # noqa: BLE001 — never stop the index for this (an older list is refused too)
        if conn.in_transaction:
            conn.rollback()
        problem = f"dispute list unavailable: {type(e).__name__}: {e}"[:500]
        _log.warning("%s", problem)
        note_dispute_problem(conn, problem)
        if on_event:
            on_event("disputes", problem)
        return False
    if on_event:
        stale = " (cached copy: the list could not be fetched)" if getattr(dl, "stale", False) else ""
        on_event("disputes", f"dispute list applied: {len(dl)} entries, updated {dl.updated}{stale}")
    return True


async def _disputes_loop(conn, load, interval: float, on_event) -> None:
    """Refresh the dispute list now and then every ``interval`` seconds
    (the index's hourly timer, as for prune_withdrawals). A quiet firehose
    must not keep an old list in force, so this runs on its own timer, not
    on events."""
    while True:
        try:
            await refresh_disputes(conn, load, on_event)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 — e.g. a busy database: try again next time
            if conn.in_transaction:
                conn.rollback()
            _log.warning("dispute list refresh failed: %s: %s", type(e).__name__, e)
        await asyncio.sleep(interval)


# ----------------------------------------------------------------- reads -----


def query_consents(
    conn,
    *,
    purposes=(),
    model_classes=(),
    modalities=(),
    provenance=(),
    did: str | None = None,
    include_revoked=False,
    include_expired=False,
    include_labeled=False,
    include_disputed=False,
    disputes=None,
    limit: int | None = 50,
) -> list[sqlite3.Row]:
    """Consents granting ALL requested purposes/model classes/modalities, joined
    with their (indexed) video. By default only usable consents: not revoked,
    not expired, account active, and bound to the current video version.
    Only sidecar consents are ever stored as valid (validate_in_repo checks
    the record key), so there is at most one per video. Consents on the
    stored dispute list (by content hash, consent or video URI, or DID) are
    left out, even with ``include_revoked``, unless ``include_disputed``;
    so are consents of the same bytes as a video the list names by URI or
    by its account, or whose consent it names by URI (R3V-01).
    ``disputes``: a disputes.DisputeList to apply to this query only,
    instead of the stored one (nothing is stored)."""
    where, args = [], []
    for col, wanted in (("purposes", purposes), ("model_classes", model_classes), ("modalities", modalities)):
        if wanted:
            where.append(
                f"NOT EXISTS (SELECT 1 FROM json_each(?) w "
                f"WHERE w.value NOT IN (SELECT value FROM json_each(c.{col})))"
            )
            args.append(json.dumps(list(wanted)))
    if "attested" in provenance:
        raise ValueError(
            "'attested' cannot be verified by the AppView (nothing verifies capture provenance yet; "
            "it is a self-declared string)"
        )
    if provenance:
        where.append(f"c.capture_provenance IN ({','.join('?' * len(provenance))})")
        args.extend(provenance)
    if did:
        where.append("c.did = ?")
        args.append(did)
    where.append("c.valid = 1")  # an invalid record grants nothing, ever
    if not include_revoked:
        where += [
            "c.revoked_at IS NULL",
            # Inactive accounts, and repos whose commit chain broke (#sync)
            # and haven't been re-read yet.
            "c.did NOT IN (SELECT did FROM accounts WHERE active = 0 OR desync_since IS NOT NULL)",
            "c.video_cid = v.cid",
            # Account signals: bots never; training-denying accounts not
            # for consents that grant training (consentvid.signals).
            "c.did NOT IN (SELECT did FROM accounts WHERE bot = 1)",
            "NOT (c.did IN (SELECT did FROM accounts WHERE training_denied = 1) "
            "AND EXISTS (SELECT 1 FROM json_each(c.purposes) p WHERE p.value = 'training'))",
        ]
        if REQUIRE_SIGNAL_CHECK:
            where.append("c.did IN (SELECT did FROM accounts WHERE signals_at IS NOT NULL)")
        if REQUIRE_VERIFIED_READ:
            # Rows from live events wait for the re-read (REQUIRE_VERIFIED_READ).
            where.append("c.unverified_since IS NULL AND v.unverified_since IS NULL")
        where += [
            # Revocation is per record, consent is about the bytes (V-01):
            # bytes withdrawn by any record, or registered by two accounts,
            # are never offered.
            "NOT EXISTS (SELECT 1 FROM withdrawn_bytes w WHERE w.content_hash = v.content_hash)",
            "NOT EXISTS (SELECT 1 FROM videos o WHERE o.content_hash = v.content_hash AND o.did != v.did)",
        ]
    if not include_labeled:
        where.append(
            f"NOT EXISTS (SELECT 1 FROM json_each(COALESCE(v.self_labels, '[]')) l "
            f"WHERE l.value IN ({','.join('?' * len(SENSITIVE_SELF_LABELS))}))"
        )
        args.extend(SENSITIVE_SELF_LABELS)
    if not include_disputed:
        table = _one_off_disputes(conn, disputes) if disputes is not None else "main.disputed"
        # v.content_hash is 'sha256-<hex>' (both record versions' views).
        where.append(
            f"NOT EXISTS (SELECT 1 FROM {table} d WHERE d.key IN "
            "('uri:' || c.uri, 'uri:' || c.video_uri, 'did:' || c.did, "
            "'hash:' || substr(v.content_hash, 8)))"
        )
        # The same bytes under any other record (R3V-01): the content hash
        # of every video the list names by URI or account, or whose consent
        # it names by URI. (A listed video that was deleted withdrew its
        # bytes already: withdrawn_bytes.)
        where.append(
            "(v.content_hash IS NULL OR v.content_hash NOT IN ("
            f"SELECT o.content_hash FROM {table} d JOIN videos o ON o.uri = substr(d.key, 5) "
            "WHERE substr(d.key, 1, 4) = 'uri:' AND o.content_hash IS NOT NULL "
            f"UNION SELECT o.content_hash FROM {table} d JOIN videos o ON o.did = substr(d.key, 5) "
            "WHERE substr(d.key, 1, 4) = 'did:' AND o.content_hash IS NOT NULL "
            f"UNION SELECT o.content_hash FROM {table} d JOIN consents k ON k.uri = substr(d.key, 5) "
            "JOIN videos o ON o.uri = k.video_uri WHERE substr(d.key, 1, 4) = 'uri:' AND o.content_hash IS NOT NULL))"
        )
    if not include_expired:
        where.append("(c.expires_at IS NULL OR c.expires_at > ?)")
        args.append(now_iso())
    sql = (
        "SELECT c.*, v.title, v.duration_ms, v.cid AS current_video_cid, v.record AS video_record "
        f"FROM consents c {'LEFT JOIN' if include_revoked else 'JOIN'} videos v ON v.uri = c.video_uri "
        + ("WHERE " + " AND ".join(where) if where else "")
        + " ORDER BY c.sort_at DESC, c.uri"
        + (" LIMIT ?" if limit else "")
    )
    if limit:
        args.append(limit)
    return conn.execute(sql, args).fetchall()


def _one_off_disputes(conn, dl) -> str:
    """Put ``dl`` in a per-connection temporary table for one query (the
    stored list is not touched); returns the table's name."""
    started = conn.in_transaction
    conn.execute("CREATE TEMP TABLE IF NOT EXISTS disputed_once (key TEXT PRIMARY KEY, reason TEXT NOT NULL)")
    conn.execute("DELETE FROM temp.disputed_once")
    conn.executemany("INSERT INTO temp.disputed_once (key, reason) VALUES (?, ?)", _dispute_keys(dl))
    if not started:
        conn.commit()
    return "temp.disputed_once"


def revocations(conn, since: str | None = None) -> list[sqlite3.Row]:
    """Withdrawn consents, plus consents that exist but are invalid (they
    grant nothing; e.g. rewritten into an invalid record)."""
    when = "COALESCE(revoked_at, invalid_at)"
    sql = (
        f"SELECT uri, did, video_uri, {when} AS revoked_at, "
        "COALESCE(revoke_reason, 'invalid record: grants nothing') AS revoke_reason "
        "FROM consents WHERE (revoked_at IS NOT NULL OR valid = 0)"
    )
    args = []
    if since:
        sql += f" AND {when} > ?"
        args.append(normalize_dt(since) or since)
    return conn.execute(sql + f" ORDER BY {when} DESC", args).fetchall()


def stats(conn) -> dict:
    one = lambda q: conn.execute(q).fetchone()[0]  # noqa: E731
    cursor = get_cursor(conn)
    return {
        "videos": one("SELECT COUNT(*) FROM videos"),
        "consents": one("SELECT COUNT(*) FROM consents"),
        "revoked": one("SELECT COUNT(*) FROM consents WHERE revoked_at IS NOT NULL"),
        "invalid": one("SELECT COUNT(*) FROM consents WHERE valid = 0 AND revoked_at IS NULL"),
        "contributors": one("SELECT COUNT(DISTINCT did) FROM consents WHERE revoked_at IS NULL AND valid = 1"),
        "inactive_accounts": one("SELECT COUNT(*) FROM accounts WHERE active = 0"),
        "desynced_repos": one("SELECT COUNT(*) FROM accounts WHERE desync_since IS NOT NULL"),
        "pending_backfill": one("SELECT COUNT(*) FROM pending_backfill"),
        "pending_retrying": one("SELECT COUNT(*) FROM pending_backfill WHERE attempts > 0"),
        "cursor": _fmt_cursor(cursor),
        "seq": get_seq(conn),
        "gap_since": _fmt_cursor(_int_or_none(get_gap(conn))) if get_gap(conn) else None,
        **dispute_list_state(conn),
    }


def _int_or_none(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return v


def _fmt_cursor(cursor):
    if not cursor:
        return None
    try:
        return format_dt(_us_to_dt(cursor))
    except (ValueError, OverflowError, OSError, TypeError):
        return str(cursor)


def _us_to_dt(us: int):
    from datetime import datetime

    return datetime.fromtimestamp(us / 1e6, tz=UTC)
