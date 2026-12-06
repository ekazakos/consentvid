"""TOMBSTONE_RETENTION: after it, a withdrawal leaves only a content hash and
a date (the suppression list that keeps copies hidden); tombstones, revoked
consent rows and the URIs that name the account are deleted."""

from datetime import UTC, datetime, timedelta

import pytest

from consentvid import appview as av
from test_security_verify import RKEY, VICTIM, _event, _reread, _visible

TWIN = "3mabcdefghik2"


@pytest.fixture
def index(tmp_path, monkeypatch):
    monkeypatch.setattr(av, "REQUIRE_VERIFIED_READ", True)
    return av.connect(tmp_path / "a.db")


def _withdraw_with_a_twin(index):
    _reread(index)
    _reread(index, rkey=TWIN)
    _event(index, "commit", seq=5, operation="delete", collection="org.consentvid.consentV2", rkey=RKEY)
    assert _visible(index) == []


def _rows(index, table):
    return [dict(r) for r in index.execute(f"SELECT * FROM {table}").fetchall()]


def _later(days):
    return datetime.now(UTC) + timedelta(days=days)


def test_nothing_is_pruned_inside_the_retention_window(index):
    _withdraw_with_a_twin(index)
    before = {t: _rows(index, t) for t in ("consent_tombstones", "withdrawn_bytes", "consents")}
    assert av.prune_withdrawals(index, _later(30)) == 0
    assert {t: _rows(index, t) for t in before} == before


def test_after_the_window_only_the_hash_and_date_stay_and_copies_stay_hidden(index):
    _withdraw_with_a_twin(index)
    withdrawn = _rows(index, "withdrawn_bytes")
    assert withdrawn and all(VICTIM in r["uri"] for r in withdrawn)
    assert av.prune_withdrawals(index, _later(91)) > 0
    assert _rows(index, "consent_tombstones") == []
    assert index.execute("SELECT COUNT(*) FROM consents WHERE revoked_at IS NOT NULL").fetchone()[0] == 0
    left = _rows(index, "withdrawn_bytes")
    assert len(left) == 1
    (row,) = left
    assert row["uri"] == "hash:" + row["content_hash"] and VICTIM not in row["uri"]
    assert row["withdrawn_at"] == min(r["withdrawn_at"] for r in withdrawn)
    # The suppression still works: the twin with the same bytes stays hidden,
    # and a later re-read cannot lift it (its URI is gone on purpose).
    assert _visible(index) == []
    _reread(index, rkey=TWIN)
    _reread(index)  # even the withdrawn consent's own URI, re-created
    assert _visible(index) == []


def test_pruning_twice_changes_nothing_more(index):
    _withdraw_with_a_twin(index)
    av.prune_withdrawals(index, _later(91))
    snapshot = _rows(index, "withdrawn_bytes")
    assert av.prune_withdrawals(index, _later(200)) == 0
    assert _rows(index, "withdrawn_bytes") == snapshot


def test_retention_none_keeps_everything(index, monkeypatch):
    _withdraw_with_a_twin(index)
    monkeypatch.setattr(av, "TOMBSTONE_RETENTION", None)
    assert av.prune_withdrawals(index, _later(1000)) == 0
    assert _rows(index, "consent_tombstones")


def test_connect_prunes(tmp_path, monkeypatch):
    monkeypatch.setattr(av, "REQUIRE_VERIFIED_READ", True)
    conn = av.connect(tmp_path / "a.db")
    _withdraw_with_a_twin(conn)
    conn.close()
    monkeypatch.setattr(av, "TOMBSTONE_RETENTION", timedelta(seconds=-1))  # everything is "old"
    conn = av.connect(tmp_path / "a.db")
    assert _rows(conn, "consent_tombstones") == []
    assert all(r["uri"].startswith("hash:") for r in _rows(conn, "withdrawn_bytes"))


def test_a_non_waiting_prune_skips_while_another_connection_writes(tmp_path, monkeypatch):
    import time

    monkeypatch.setattr(av, "REQUIRE_VERIFIED_READ", True)
    conn = av.connect(tmp_path / "a.db")
    _withdraw_with_a_twin(conn)
    other = av.connect(tmp_path / "a.db")
    conn.execute("BEGIN IMMEDIATE")  # another connection is writing
    t = time.monotonic()
    assert av.prune_withdrawals(other, _later(91), wait=False) == 0
    assert time.monotonic() - t < 5
    assert _rows(other, "consent_tombstones")  # skipped, not half-done
    conn.rollback()
    assert av.prune_withdrawals(other, _later(91), wait=False) > 0
