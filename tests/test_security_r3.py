"""Round-3 audit regressions (R3V-*, R3C-02/03/05/06): the dispute list must
take every record of a listed clip's bytes with it, its freshness is bounded
and reported, the AppView's stored list keeps its source, retention removes
what names a deleted account, verify honours the rollback check and the
list, revoke never promises a deletion it can't do, and resync's outputs
can't overwrite each other. Offline: PDS, relay and dispute list are
stubbed (the real list URL is never fetched)."""

import json
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from conftest import ALICE, HASH, K1, K2, VIDEO_CID, consent_record, video_record
from consentvid import _core, cli, disputes
from consentvid import appview as av
from consentvid import resync as rs
from consentvid.disputes import DisputeListError, parse_dispute_list
from consentvid.records import format_dt
from signed_repos import World, contribute, manifest
from test_security_verify import RKEY, VICTIM, _event, _reread, _visible

ROOT = Path(__file__).resolve().parents[1]
URL = "https://lists.example.org/disputed.json"
TWIN = "3mabcdefghik2"
T0, T1, T2 = "2026-11-01T00:00:00.000Z", "2026-11-20T00:00:00.000Z", "2026-12-05T00:00:00.000Z"


def _doc(*entries, updated=T2):
    return json.dumps(
        {
            "version": 1,
            "updated": updated,
            "entries": [{**e, "reason": "disputed-bystander", "listedAt": T0} for e in entries],
        }
    )


def _dl(*entries, updated=T2, source=None):
    return parse_dispute_list(_doc(*entries, updated=updated), source=source)


def _serve(monkeypatch, body=None, error=None):
    calls = []

    def fetch(url):
        calls.append(url)
        if error:
            raise error
        return body.encode() if isinstance(body, str) else body

    monkeypatch.setattr(disputes, "_fetch", fetch)
    disputes.clear_cache()
    return calls


def run(*args):
    return CliRunner().invoke(cli.main, [str(a) for a in args])


# ------------------------------------------- R3V-01: the same bytes ---------


@pytest.mark.parametrize("collection", ["org.consentvid.videoV2", "org.consentvid.consentV2"])
def test_appview_hides_every_record_of_the_bytes_of_a_clip_listed_by_uri(tmp_path, collection):
    conn = av.connect(tmp_path / "a.db")
    _reread(conn)
    _reread(conn, rkey=TWIN)  # the same file registered again
    assert len(_visible(conn)) == 2
    av.apply_dispute_list(conn, _dl({"uri": f"at://{VICTIM}/{collection}/{RKEY}"}))
    assert _visible(conn) == []
    assert av.query_consents(conn, include_revoked=True) == []
    assert len(av.query_consents(conn, include_disputed=True)) == 2


def test_appview_hides_the_bytes_of_a_listed_account_under_another_account(tmp_path):
    conn = av.connect(tmp_path / "a.db")
    other = "did:plc:otherotherotherotherothe"
    _reread(conn)
    av.apply_dispute_list(conn, _dl({"did": other}))
    assert len(_visible(conn)) == 1
    _reread(conn, did=other, rkey=TWIN)  # the listed account registers the same bytes
    av.set_account_signals(conn, other, False, False)
    conn.commit()
    assert all(other not in u for u in _visible(conn)) and _visible(conn) == []


def test_one_off_list_applies_to_one_query_and_is_not_stored(tmp_path):
    conn = av.connect(tmp_path / "a.db")
    _reread(conn)
    _reread(conn, rkey=TWIN)
    one_off = _dl({"uri": f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"})
    assert av.query_consents(conn, disputes=one_off) == []
    assert len(_visible(conn)) == 2  # the stored (empty) list is untouched
    assert av.dispute_list_state(conn)["dispute_list_entries"] == 0


@pytest.fixture
def signed_world(monkeypatch):
    world = World(monkeypatch).install()
    world.new_repo(VICTIM)
    return world


@pytest.mark.parametrize("collection", ["org.consentvid.videoV2", "org.consentvid.consentV2"])
def test_resync_drops_another_record_of_the_bytes_of_a_clip_listed_by_uri(signed_world, collection):
    """The manifest `export` writes once the listed record is left out."""
    sha = "44" * 32
    a = contribute(signed_world, VICTIM, RKEY, sha)
    b = contribute(signed_world, VICTIM, TWIN, sha)
    listed = _dl({"uri": f"at://{VICTIM}/{collection}/{RKEY}"})
    both = rs.check_all(rs.items_from_manifest(manifest([a, b])), workers=1, disputes=listed)
    assert [r.status for r in both] == [rs.DISPUTED, rs.DISPUTED_BYTES]
    (only_b,) = rs.check_all(rs.items_from_manifest(manifest([b])), workers=1, disputes=listed)
    assert only_b.status == rs.DISPUTED_BYTES and f"{RKEY}" in only_b.reason
    assert "on the ConsentVid dispute list" in only_b.reason
    (alone,) = rs.check_all(rs.items_from_manifest(manifest([b])), workers=1, disputes=_dl())
    assert alone.status == rs.VALID


def test_resync_keeps_other_bytes_and_skips_records_it_need_not_read(signed_world, monkeypatch):
    a = contribute(signed_world, VICTIM, RKEY, "44" * 32)
    b = contribute(signed_world, VICTIM, TWIN, "55" * 32)
    listed = _dl({"uri": f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"},
                 {"uri": "at://did:plc:someoneelsesomeoneelseso/org.consentvid.videoV2/3maaaaaaaaaa2"})
    del a
    (res,) = rs.check_all(rs.items_from_manifest(manifest([b])), workers=1, disputes=listed)
    assert res.status == rs.VALID  # different bytes; the other repo is never read


def test_resync_fails_closed_when_a_listed_record_of_the_same_account_cannot_be_read(signed_world, monkeypatch):
    b = contribute(signed_world, VICTIM, TWIN, "44" * 32)
    listed = _dl({"uri": f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"})
    real = rs.fetch_verified

    def flaky(at):
        if at.rkey == RKEY:
            raise ConnectionError("PDS timed out")
        return real(at)

    monkeypatch.setattr(rs, "fetch_verified", flaky)
    (res,) = rs.check_all(rs.items_from_manifest(manifest([b])), workers=1, disputes=listed)
    assert res.status == rs.UNKNOWN and "could not read" in res.reason


def test_a_deleted_listed_record_names_no_bytes(signed_world):
    contribute(signed_world, VICTIM, RKEY, "44" * 32)
    b = contribute(signed_world, VICTIM, TWIN, "44" * 32)
    signed_world.repos[VICTIM].delete(f"org.consentvid.consentV2/{RKEY}")
    signed_world.repos[VICTIM].delete(f"org.consentvid.videoV2/{RKEY}")
    signed_world.commit(VICTIM)
    listed = _dl({"uri": f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"})
    (res,) = rs.check_all(rs.items_from_manifest(manifest([b])), workers=1, disputes=listed)
    assert res.status == rs.VALID  # nothing to compare: hence "list the content hash too"


def test_api_check_reports_disputed_bytes(signed_world):
    from consentvid import api

    contribute(signed_world, VICTIM, RKEY, "44" * 32)
    contribute(signed_world, VICTIM, TWIN, "44" * 32)
    listed = _dl({"uri": f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"})
    r = api.check(f"at://{VICTIM}/org.consentvid.videoV2/{TWIN}", dispute_list=listed)
    assert r.status == "disputed-bytes" and not r.ok


def test_export_leaves_out_every_record_of_listed_bytes(monkeypatch, tmp_path, fake_client):
    monkeypatch.setattr(cli, "_own_did", lambda: ALICE)
    monkeypatch.setattr("consentvid.identity.public_client", lambda did: fake_client)
    for rkey in (K1, K2):
        fake_client.repo.records[("org.consentvid.video", rkey)] = ("bafyvideo", video_record())
        fake_client.repo.records[("org.consentvid.consent", rkey)] = (
            "bafyconsent" + rkey, consent_record(videoUri=f"at://{ALICE}/org.consentvid.video/{rkey}", videoCid="bafyvideo"),
        )
    monkeypatch.setattr("consentvid.validate.validate_in_repo", lambda *a, **k: [])
    monkeypatch.setattr(cli, "validate_in_repo", lambda *a, **k: [])
    out = tmp_path / "ds.json"
    empty = tmp_path / "empty.json"
    empty.write_text(_doc())
    assert run("export", out, "--dispute-list", empty).exit_code == 0
    assert len(json.loads(out.read_text())["distribution"]) == 2
    for subject in ({"uri": f"at://{ALICE}/org.consentvid.video/{K1}"}, {"uri": f"at://{ALICE}/org.consentvid.consent/{K1}"}):
        lst = tmp_path / "l.json"
        lst.write_text(_doc(subject))
        r = run("export", out, "--force", "--dispute-list", lst)
        assert r.exit_code == 0, r.output
        assert json.loads(out.read_text())["distribution"] == []
        assert "the same video bytes as" in r.output
    assert "Dispute list applied: 1 entry" in r.output


def test_appview_export_then_resync_keeps_no_record_of_listed_bytes(signed_world, tmp_path):
    """The PoC chain: list A by URI; `appview export` must not write B."""
    contribute(signed_world, VICTIM, RKEY, "44" * 32)
    contribute(signed_world, VICTIM, TWIN, "44" * 32)
    conn = av.connect()
    _reread(conn)
    _reread(conn, rkey=TWIN)
    conn.close()
    lst = tmp_path / "l.json"
    lst.write_text(_doc({"uri": f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"}))
    out = tmp_path / "ds.json"
    r = run("appview", "export", out, "--dispute-list", lst)
    assert r.exit_code == 0, r.output
    assert json.loads(out.read_text())["distribution"] == []


# ---------------------------------------- R3V-02: back off after a failure --


def test_a_failed_fetch_is_remembered_and_the_cache_used(monkeypatch):
    _serve(monkeypatch, _doc({"did": ALICE}))
    disputes.load_dispute_list(URL)  # an earlier run cached it
    disputes.clear_cache()
    calls = _serve(monkeypatch, error=OSError("unreachable"))
    warnings = []
    for _ in range(5):
        dl = disputes.load_dispute_list(URL, on_warning=warnings.append)
    assert dl.stale and dl.match(dids=[ALICE])
    assert len(calls) == 1 and len(warnings) == 1  # one wait for the failure, one warning
    monkeypatch.setattr(disputes, "FAILURE_BACKOFF_S", 0.0)
    time.sleep(0.01)
    disputes.load_dispute_list(URL, on_warning=warnings.append)
    assert len(calls) == 2  # tried again after the back-off
    disputes.load_dispute_list(URL, on_warning=warnings.append, fresh=True)
    assert len(calls) == 3


# -------------------------------------------- R3V-03: freshness bounds ------


def _cache_copy(body: str, fetched: datetime, url: str = URL):
    disputes._write_cache(url, body.encode(), format_dt(fetched))


def test_a_cached_copy_older_than_30_days_fails_closed(monkeypatch):
    _cache_copy(_doc({"did": ALICE}), datetime.now(UTC) - timedelta(days=31))
    _serve(monkeypatch, error=OSError("unreachable"))
    with pytest.raises(DisputeListError, match=r"more than 30 days.*--allow-stale-dispute-list"):
        disputes.load_dispute_list(URL, on_warning=lambda m: None)
    with pytest.raises(DisputeListError):  # also from the remembered failure
        disputes.load_dispute_list(URL, on_warning=lambda m: None)
    dl = disputes.load_dispute_list(URL, on_warning=lambda m: None, allow_stale=True)
    assert dl.stale and dl.age_seconds() > 30 * 86400
    _cache_copy(_doc({"did": ALICE}), datetime.now(UTC) - timedelta(days=29))
    disputes.clear_cache()
    assert disputes.load_dispute_list(URL, on_warning=lambda m: None).stale


def test_a_fetched_list_older_than_the_cached_copy_is_refused(monkeypatch):
    _serve(monkeypatch, _doc({"did": ALICE}, updated=T2))
    disputes.load_dispute_list(URL)
    _serve(monkeypatch, _doc(updated=T1))  # an older list without ALICE: a rollback
    warnings = []
    dl = disputes.load_dispute_list(URL, on_warning=warnings.append)
    assert dl.stale and dl.updated == T2 and dl.match(dids=[ALICE])
    assert "older than the cached copy" in warnings[0]
    disputes.clear_cache()
    assert disputes._read_cache(URL).updated == T2  # the cache was not overwritten
    _serve(monkeypatch, _doc(updated=T2))  # same date: a removal is fine
    dl = disputes.load_dispute_list(URL, on_warning=warnings.append)
    assert not dl.stale and len(dl) == 0


def test_a_list_dated_in_the_future_is_refused(monkeypatch):
    _serve(monkeypatch, _doc({"did": ALICE}, updated=T2))
    disputes.load_dispute_list(URL)
    future = format_dt(datetime.now(UTC) + timedelta(days=3))
    _serve(monkeypatch, _doc(updated=future))
    warnings = []
    dl = disputes.load_dispute_list(URL, on_warning=warnings.append)
    assert dl.stale and dl.updated == T2 and "in the future" in warnings[0]


def test_check_result_and_resync_json_say_a_cached_copy_was_used(monkeypatch, tmp_path):
    from consentvid import api
    from test_resync import fetcher
    from test_resync import manifest as one_clip

    _cache_copy(_doc(), datetime.now(UTC) - timedelta(days=2), disputes.DEFAULT_URL)
    _serve(monkeypatch, error=OSError("unreachable"))
    monkeypatch.setattr(rs, "fetch_verified", fetcher())
    r = api.check(f"at://{ALICE}/org.consentvid.consent/{K1}")
    assert r.status == "valid" and r.dispute_list_stale and 2 * 86400 <= r.dispute_list_age_s < 3 * 86400
    fresh = api.check(f"at://{ALICE}/org.consentvid.consent/{K1}", dispute_list=_dl())
    assert not fresh.dispute_list_stale and fresh.dispute_list_age_s is None

    real_check = rs.check
    monkeypatch.setattr(rs, "check", lambda it, **kw: real_check(it, **{**kw, "fetch": fetcher()}))
    m = tmp_path / "m.json"
    m.write_text(json.dumps(one_clip()))
    j = run("resync", m, "--json")
    assert j.exit_code == 0, j.output
    (res,) = json.loads(j.output[j.output.index("["):])
    assert res["disputeList"]["stale"] is True and res["disputeList"]["ageSeconds"] >= 2 * 86400
    text = run("resync", m).output
    assert "CACHED COPY fetched" in text and "2 days ago" in text
    off = json.loads(run("resync", m, "--json", "--no-dispute-list").output.split("\n", 1)[1])
    assert off[0]["disputeList"] == {"applied": False}


def test_resync_refuses_an_old_copy_unless_allowed(monkeypatch, tmp_path):
    from test_resync import fetcher
    from test_resync import manifest as one_clip

    _cache_copy(_doc(), datetime.now(UTC) - timedelta(days=45), disputes.DEFAULT_URL)
    _serve(monkeypatch, error=OSError("unreachable"))
    real_check = rs.check
    monkeypatch.setattr(rs, "check", lambda it, **kw: real_check(it, **{**kw, "fetch": fetcher()}))
    m = tmp_path / "m.json"
    m.write_text(json.dumps(one_clip()))
    r = run("resync", m, "--check")
    assert r.exit_code == 1 and "more than 30 days" in r.output
    r = run("resync", m, "--check", "--allow-stale-dispute-list")
    assert r.exit_code == 0, r.output
    assert "45 days ago" in r.output


# ------------------------------------------ R3V-04: the stored list ---------


def test_stats_show_where_the_stored_list_came_from_and_older_lists_are_refused(tmp_path):
    conn = av.connect(tmp_path / "a.db")
    _reread(conn)
    av.apply_dispute_list(conn, _dl({"did": VICTIM}, updated=T2, source=URL))
    s = av.stats(conn)
    assert s["dispute_list_source"] == URL and s["dispute_list_updated"] == T2 and s["dispute_list_applied_at"]
    with pytest.raises(DisputeListError, match="older than the one this index already applied"):
        av.apply_dispute_list(conn, _dl(updated=T1, source=URL))
    assert _visible(conn) == []  # the newer list stays in force
    av.apply_dispute_list(conn, _dl(updated=T1, source="file /tmp/test.json"))  # another source: allowed
    assert av.stats(conn)["dispute_list_source"] == "file /tmp/test.json"
    av.apply_dispute_list(conn, _dl(updated=T0, source="file /tmp/test.json"), allow_older=True)


def test_index_refresh_notes_a_refused_older_list(tmp_path):
    import asyncio

    conn = av.connect(tmp_path / "a.db")
    av.apply_dispute_list(conn, _dl({"did": VICTIM}, updated=T2, source=URL))
    assert not asyncio.run(av.refresh_disputes(conn, lambda: _dl(updated=T1, source=URL)))
    s = av.stats(conn)
    assert "older than" in s["dispute_list_problem"] and s["dispute_list_updated"] == T2


def test_appview_stats_warns_about_an_old_stored_copy(tmp_path):
    conn = av.connect()
    old = _dl(source=URL)
    old = disputes.DisputeList(old.version, old.updated, old.entries, URL,
                               format_dt(datetime.now(UTC) - timedelta(days=40)), False, old._index)
    av.apply_dispute_list(conn, old)
    conn.close()
    out = run("appview", "stats").output
    assert re.search(r"dispute_list_source: +https://lists\.example\.org/disputed\.json", out)
    assert "was fetched 40 days ago" in out


# ------------------------------------- R3V-05 / R3V-C01: retention ----------


def _rows_naming(conn, did):
    out = {}
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM {table}").fetchall()]
        hit = [r for r in rows if any(isinstance(v, str) and did in v for v in r.values())]
        if hit:
            out[table] = hit
    return out


@pytest.fixture
def strict_index(tmp_path, monkeypatch):
    monkeypatch.setattr(av, "REQUIRE_VERIFIED_READ", True)
    return av.connect(tmp_path / "a.db")


def test_nothing_names_a_deleted_account_after_the_retention_window(strict_index):
    _reread(strict_index)
    _event(strict_index, "account", seq=5, account={"active": False, "status": "deleted"})
    strict_index.execute("DELETE FROM pending_backfill")  # the test helper's re-read queue (drained in real use)
    strict_index.commit()
    assert av.prune_withdrawals(strict_index, datetime.now(UTC) + timedelta(days=30)) == 0
    assert "accounts" in _rows_naming(strict_index, VICTIM)
    assert av.prune_withdrawals(strict_index, datetime.now(UTC) + timedelta(days=91)) > 0
    assert _rows_naming(strict_index, VICTIM) == {}
    left = [dict(r) for r in strict_index.execute("SELECT * FROM withdrawn_bytes")]
    assert left and all(r["uri"].startswith("hash:") for r in left)


def test_nothing_names_an_account_that_withdrew_everything(strict_index):
    _reread(strict_index)
    _event(strict_index, "commit", seq=5, operation="delete", collection="org.consentvid.consentV2", rkey=RKEY)
    _event(strict_index, "commit", seq=6, operation="delete", collection="org.consentvid.videoV2", rkey=RKEY)
    strict_index.execute("DELETE FROM pending_backfill")
    strict_index.commit()
    av.prune_withdrawals(strict_index, datetime.now(UTC) + timedelta(days=91))
    assert _rows_naming(strict_index, VICTIM) == {}


def test_a_taken_down_account_row_is_kept(strict_index):
    av.set_account_status(strict_index, VICTIM, False, "takendown")
    strict_index.commit()
    av.prune_withdrawals(strict_index, datetime.now(UTC) + timedelta(days=200))
    assert "accounts" in _rows_naming(strict_index, VICTIM)


def test_an_account_with_records_keeps_its_row(strict_index):
    _reread(strict_index)
    av.prune_withdrawals(strict_index, datetime.now(UTC) + timedelta(days=200))
    assert strict_index.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 1
    assert len(_visible(strict_index)) == 1


def test_old_invalid_consent_rows_are_pruned(strict_index):
    _reread(strict_index)
    strict_index.execute("UPDATE consents SET valid = 0, invalid_at = ?", (format_dt(datetime.now(UTC)),))
    strict_index.commit()
    assert len(av.revocations(strict_index)) == 1
    av.prune_withdrawals(strict_index, datetime.now(UTC) + timedelta(days=30))
    assert len(av.revocations(strict_index)) == 1
    av.prune_withdrawals(strict_index, datetime.now(UTC) + timedelta(days=91))
    assert av.revocations(strict_index) == []
    assert strict_index.execute("SELECT COUNT(*) FROM consents").fetchone()[0] == 0


# ---------------------------------------------- R3C-03 / R3V-C04: verify ----


def _verify_world(monkeypatch, record=None, witness="3maaaaaaaaaa2"):
    from consentvid import verify as vf
    from consentvid.verify import VerifiedRecord

    monkeypatch.setattr(
        vf, "fetch_verified", lambda at: VerifiedRecord(str(at), True, "bafyc", record or consent_record(), "3maaaaaaaaaa2", True)
    )
    monkeypatch.setattr(rs, "witness_rev_of", lambda did: witness)
    monkeypatch.setattr(rs, "_relay_lookup", lambda did: (True, None))
    rs.clear_relay_cache()


@pytest.mark.parametrize(
    "subject",
    [
        {"uri": f"at://{ALICE}/org.consentvid.consent/{K1}"},
        {"did": ALICE},
        {"uri": f"at://{ALICE}/org.consentvid.video/{K1}"},  # the consent's video
    ],
)
def test_verify_honours_the_dispute_list(monkeypatch, tmp_path, subject):
    _verify_world(monkeypatch)
    uri = f"at://{ALICE}/org.consentvid.consent/{K1}"
    lst = tmp_path / "l.json"
    lst.write_text(_doc(subject))
    r = run("verify", uri, "--dispute-list", lst)
    assert r.exit_code == 1 and "DISPUTED: disputed-bystander" in r.output
    j = run("verify", uri, "--json", "--dispute-list", lst)
    assert j.exit_code == 1 and json.loads(j.output)["status"] == "disputed"
    off = run("verify", uri, "--no-dispute-list")
    assert off.exit_code == 0 and "the dispute list is off" in off.output
    assert run("verify", uri).exit_code == 0  # the (stubbed, empty) default list


def test_verify_matches_a_video_by_its_content_hash(monkeypatch, tmp_path):
    _verify_world(monkeypatch, record=video_record())
    lst = tmp_path / "l.json"
    lst.write_text(_doc({"contentHash": HASH}))
    r = run("verify", f"at://{ALICE}/org.consentvid.video/{K1}", "--dispute-list", lst)
    assert r.exit_code == 1 and "by content hash" in r.output


def test_verify_fails_closed_without_a_dispute_list(monkeypatch):
    _verify_world(monkeypatch)
    _serve(monkeypatch, error=OSError("unreachable"))
    r = run("verify", f"at://{ALICE}/org.consentvid.consent/{K1}")
    assert r.exit_code == 1 and "no cached copy" in r.output


# ------------------------------------------------- R3C-02: revoke bytes -----


def _add_video(fc, storage_ref):
    fc.repo.records[("org.consentvid.video", K1)] = (
        VIDEO_CID, video_record(contentHash="sha256-" + "ab" * 32, storageRef=storage_ref),
    )
    return f"at://{ALICE}/org.consentvid.video/{K1}"


def test_storage_says_what_removes_bytes_it_cannot_delete():
    from consentvid import storage

    bsky = {"kind": "bsky", "value": "bafkrei...", "post": {"uri": f"at://{ALICE}/app.bsky.feed.post/3maaaaaaaaaa2"}}
    assert "delete the post" in storage.manual_removal(bsky) and storage.bytes_stay_public(bsky)
    assert storage.delete_bytes(bsky, "") == (False, storage.manual_removal(bsky))
    for kind in ("r2", "ipfs", "peertube"):
        assert storage.manual_removal({"kind": kind}) is None and not storage.bytes_stay_public({"kind": kind})
    assert not storage.bytes_stay_public({"kind": "pds"}) and not storage.bytes_stay_public({"kind": "local"})
    assert storage.bytes_stay_public({"kind": "something-new"})


@pytest.mark.parametrize(
    "ref, says",
    [
        ({"kind": "url", "value": "https://host.example/clip.mp4"}, "self-hosted: this tool can't delete them"),
    ],
)
def test_revoke_delete_bytes_says_when_it_cannot_and_exits_3(fake_client, monkeypatch, ref, says):
    vuri = _add_video(fake_client, ref)
    monkeypatch.setattr(_core, "get_client", lambda: fake_client)
    monkeypatch.setattr("consentvid.validate.validate_in_repo", lambda *a, **k: [])
    r = run("revoke", vuri, "--delete-bytes", "-y")
    assert r.exit_code == 3, r.output
    assert "will be deleted too" not in r.output
    assert "--delete-bytes can't delete these bytes" in r.output
    assert re.search(rf"warning: .*{re.escape(says)}", r.output)
    assert "Deleted video record" in r.output


def test_revoke_local_kind_promises_nothing(fake_client, monkeypatch):
    vuri = _add_video(fake_client, {"kind": "local", "value": "video.mp4"})
    monkeypatch.setattr(_core, "get_client", lambda: fake_client)
    monkeypatch.setattr("consentvid.validate.validate_in_repo", lambda *a, **k: [])
    r = run("revoke", vuri, "--delete-bytes", "-y")
    assert r.exit_code == 0, r.output
    assert "will be deleted too" not in r.output and "never uploaded" in r.output


def test_revoke_without_delete_bytes_suggests_it_only_where_it_helps(fake_client, monkeypatch):
    vuri = _add_video(fake_client, {"kind": "url", "value": "https://host.example/clip.mp4"})
    monkeypatch.setattr(_core, "get_client", lambda: fake_client)
    monkeypatch.setattr("consentvid.validate.validate_in_repo", lambda *a, **k: [])
    r = run("revoke", vuri, "-y")
    assert r.exit_code == 0, r.output
    assert "pass --delete-bytes" not in r.output and "delete them yourself" in r.output


def test_revoke_plan_for_deletable_kinds_is_unchanged(capsys):
    from consentvid._core import RevokePlan

    for kind in ("r2", "ipfs", "peertube"):
        video = {"storageRef": {"kind": kind, "value": "v"}}
        cli._show_revoke_plan(RevokePlan("at://x/org.consentvid.video/k", "video", video, [], True))
        assert "The stored bytes will be deleted too." in capsys.readouterr().out


# ------------------------------------------------ R3C-05 / R3C-06 -----------


def test_env_example_sets_no_handle():
    text = (ROOT / ".env.example").read_text()
    assert not re.search(r"^\s*CONSENTVID_HANDLE\s*=", text, re.MULTILINE)
    assert re.search(r"^# CONSENTVID_HANDLE=", text, re.MULTILINE)


def test_deleted_list_cannot_overwrite_the_cleaned_manifest_or_the_input(tmp_path):
    m = tmp_path / "m.json"
    m.write_text("{}")
    out = tmp_path / "clean.json"
    for args, what in (
        (["--write", out, "--deleted-list", out], "--write"),
        (["--write", out, "--deleted-list", tmp_path / "." / "clean.json"], "--write"),
        (["--deleted-list", m], "INPUT_PATH"),
        (["--lenient", "--write", out, "--quarantine", tmp_path / "q.json", "--deleted-list", tmp_path / "q.json"],
         "--quarantine"),
    ):
        r = run("resync", m, "--force", *args)
        assert r.exit_code == 2 and f"--deleted-list must not be the {what} file" in r.output, r.output


def test_manifest_names_the_version_2_record_types():
    from consentvid.croissant import build_manifest

    m, _ = build_manifest([], name="x")
    assert "org.consentvid.videoV2" in m["rai:dataCollection"]
    assert "org.consentvid.consentV2" in m["rai:dataCollection"]
