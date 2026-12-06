"""The project-run dispute list (consentvid.disputes): its strict format, the
stdlib-only CI check that must agree with it, loading (URL, cache, file),
and its effect on resync, export, api.check and the AppView."""

import asyncio
import importlib.util
import json
import os
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from conftest import ALICE, BOB, HASH, K1, V2_HASH, consent_record, video_record
from consentvid import appview as av
from consentvid import cli, disputes
from consentvid import resync as rs
from consentvid.disputes import DisputeListError, parse_dispute_list

ROOT = Path(__file__).resolve().parents[1]
CURI = f"at://{ALICE}/org.consentvid.consent/{K1}"
VURI = f"at://{ALICE}/org.consentvid.video/{K1}"
URL = "https://lists.example.org/disputed.json"
T0, T1 = "2026-11-01T00:00:00.000Z", "2026-12-01T00:00:00.000Z"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_disputed", ROOT / ".github" / "check_disputed.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


checker = _load_checker()


def doc(*entries, updated=T1, **top):
    return {"version": 1, "updated": updated, "entries": list(entries), **top}


def entry(reason="disputed-bystander", listed_at=T0, **subject):
    return {**subject, "reason": reason, "listedAt": listed_at}


def text(d) -> str:
    return json.dumps(d)


# ------------------------------------------------------------------ format --

GOOD = [
    doc(),
    doc(entry(contentHash=HASH)),
    doc(entry(contentHash=V2_HASH, reason="disputed-rights")),
    doc(entry(uri=CURI, reason="disputed-minor")),
    doc(entry(uri=VURI), entry(uri=f"at://{ALICE}/org.consentvid.videoV2/{K1}")),
    doc(entry(did=ALICE, reason="disputed-other"), entry(did=BOB, listed_at=T1)),
    doc(entry(contentHash=HASH), entry(uri=VURI), entry(did=ALICE)),  # one clip, three ways
    doc(updated="2026-12-01T00:00:00Z"),
]

BAD = [
    ("not an object", "[]"),
    ("not JSON", "{"),
    ("NaN", '{"version": 1, "updated": "2026-12-01T00:00:00Z", "entries": [], "x": NaN}'),
    ("duplicate JSON key", '{"version": 1, "version": 1, "updated": "2026-12-01T00:00:00Z", "entries": []}'),
    ("free text at the top", text(doc(note="removed at her request"))),
    ("missing entries", text({"version": 1, "updated": T1})),
    ("version 2", text({**doc(), "version": 2})),
    ("version true", text({**doc(), "version": True})),
    ("version 1.0", '{"version": 1.0, "updated": "2026-12-01T00:00:00Z", "entries": []}'),
    ("updated not a datetime", text(doc(updated="yesterday"))),
    ("updated without zone", text(doc(updated="2026-12-01T00:00:00"))),
    ("entries not a list", text({**doc(), "entries": {}})),
    ("entry not an object", text(doc("did:plc:x"))),
    ("free-text reason", text(doc(entry(did=ALICE, reason="she asked us to")))),
    ("free-text key", text(doc({**entry(did=ALICE), "comment": "her ex uploaded it"}))),
    ("name of a person", text(doc({**entry(did=ALICE), "name": "Jane Doe"}))),
    ("no subject", text(doc({"reason": "disputed-other", "listedAt": T0}))),
    ("two subjects", text(doc(entry(did=ALICE, uri=CURI)))),
    ("no reason", text(doc({"did": ALICE, "listedAt": T0}))),
    ("no listedAt", text(doc({"did": ALICE, "reason": "disputed-other"}))),
    ("bad listedAt", text(doc(entry(did=ALICE, listed_at="2026-13-01T00:00:00Z")))),
    ("listedAt after updated", text(doc(entry(did=ALICE, listed_at="2026-12-02T00:00:00Z")))),
    ("bad DID", text(doc(entry(did="alice.bsky.social")))),
    ("DID with a space", text(doc(entry(did=ALICE + " ")))),
    ("handle URI", text(doc(entry(uri=f"at://alice.test/org.consentvid.consent/{K1}")))),
    ("someone else's collection", text(doc(entry(uri=f"at://{ALICE}/app.bsky.feed.post/{K1}")))),
    ("URI without rkey", text(doc(entry(uri=f"at://{ALICE}/org.consentvid.consent")))),
    ("https URL as URI", text(doc(entry(uri="https://example.org/x")))),
    ("bare hex hash", text(doc(entry(contentHash="ab" * 32)))),
    ("uppercase hash", text(doc(entry(contentHash="sha256-" + "AB" * 32)))),
    ("short hash", text(doc(entry(contentHash="sha256-abcd")))),
    ("dag-cbor CID, not raw", text(doc(entry(contentHash="bafyreiby7jsup2fx55t3tcziehn6bulvg5zfep7vsqroqriazw362ngfyi")))),
    ("hash not a string", text(doc(entry(contentHash=1)))),
    ("duplicate DID", text(doc(entry(did=ALICE), entry(did=ALICE, reason="disputed-rights")))),
    ("duplicate URI", text(doc(entry(uri=CURI), entry(uri=CURI)))),
    ("same bytes, two spellings", text(doc(entry(contentHash=HASH), entry(contentHash=V2_HASH)))),
    ("not UTF-8", b'{"version": 1, "updated": "\xff", "entries": []}'),
]


@pytest.mark.parametrize("d", GOOD)
def test_parser_accepts_valid_lists(d):
    dl = parse_dispute_list(text(d))
    assert len(dl) == len(d["entries"]) and dl.updated == d["updated"]
    assert checker.problems(text(d)) == []


@pytest.mark.parametrize("why, raw", BAD, ids=[b[0] for b in BAD])
def test_parser_rejects_free_text_unknown_keys_bad_formats_and_duplicates(why, raw):
    with pytest.raises(DisputeListError):
        parse_dispute_list(raw)
    assert checker.problems(raw) != [], why  # the stdlib CI check agrees


def test_oversize_lists_are_refused(monkeypatch):
    big = text(doc()) + " " * disputes.MAX_BYTES
    with pytest.raises(DisputeListError, match="larger than"):
        parse_dispute_list(big)
    assert checker.problems(big) != []
    # More entries than allowed (the cap lowered for the test, in both).
    three = text(doc(entry(did=ALICE), entry(did=BOB), entry(did="did:plc:carolcarolcarolcarolcaro")))
    monkeypatch.setattr(disputes, "MAX_ENTRIES", 2)
    monkeypatch.setattr(checker, "MAX_ENTRIES", 2)
    with pytest.raises(DisputeListError, match="more than 2 entries"):
        parse_dispute_list(three)
    assert checker.problems(three) != []


def test_the_published_list_is_valid():
    raw = (ROOT / "web" / "disputed.json").read_bytes()
    parse_dispute_list(raw)
    assert checker.problems(raw) == []
    assert checker.main(["check_disputed.py", str(ROOT / "web" / "disputed.json")]) == 0


def test_check_script_runs_without_the_package(tmp_path):
    """deploy-pages.yml runs it with a bare python3: standard library only."""
    import subprocess
    import sys

    bad = tmp_path / "bad.json"
    bad.write_text(text(doc(entry(did=ALICE, reason="because"))))
    script = ROOT / ".github" / "check_disputed.py"
    env = {"PATH": os.environ.get("PATH", "")}
    ok = subprocess.run([sys.executable, "-I", "-S", str(script), str(ROOT / "web" / "disputed.json")],
                        check=False, capture_output=True, text=True, env=env, cwd=tmp_path)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    no = subprocess.run([sys.executable, "-I", "-S", str(script), str(bad)],
                        check=False, capture_output=True, text=True, env=env, cwd=tmp_path)
    assert no.returncode == 1 and "reason" in no.stdout
    source = script.read_text()
    assert "consentvid" not in "".join(ln for ln in source.splitlines() if ln.startswith(("import", "from")))


def test_check_script_refuses_a_list_dated_in_the_future():
    """The tools refuse a fetched list dated more than a day ahead
    (disputes.MAX_FUTURE_SKEW), so CI must not publish one."""
    from datetime import UTC, datetime

    now = datetime(2026, 12, 1, tzinfo=UTC)
    assert checker.problems(text(doc(updated="2026-12-01T23:00:00.000Z")), now=now) == []
    assert checker.problems(text(doc(updated="2026-12-02T00:00:00.000Z")), now=now) == []  # exactly a day
    late = checker.problems(text(doc(updated="2026-12-02T00:00:01.000Z")), now=now)
    assert late and "future" in late[0]
    assert checker.problems(text(doc(updated="2026-12-03T00:00:00+05:00")), now=now)  # 2026-12-02T19:00Z
    assert checker.MAX_FUTURE_SKEW == disputes.MAX_FUTURE_SKEW
    # The clock by default.
    assert checker.problems(text(doc(updated="2999-01-01T00:00:00.000Z")))


def test_check_script_requires_a_changed_list_to_be_newer(tmp_path):
    old = text(doc(entry(did=ALICE), updated=T1))
    later = "2026-12-02T00:00:00.000Z"
    now = datetime_utc(2026, 12, 3)
    assert checker.problems(old, previous=old, now=now) == []  # unchanged: nothing to compare
    added = text(doc(entry(did=ALICE), entry(did=BOB, listed_at=later), updated=later))
    assert checker.problems(added, previous=old, now=now) == []
    assert checker.problems(text(doc(updated=later)), previous=old, now=now) == []  # a removal, bumped
    same_time = checker.problems(text(doc(updated=T1)), previous=old, now=now)  # a removal, not bumped
    assert same_time and "not later" in same_time[0]
    assert checker.problems(text(doc(entry(did=ALICE), updated=T0)), previous=old, now=now)  # back in time
    # A reformatted file with the same content but the same time is a change too.
    assert checker.problems(json.dumps(json.loads(old), indent=2), previous=old, now=now)
    # A previous version with no readable time is not compared.
    assert checker.problems(old, previous="{", now=now) == []

    # The command line, as deploy-pages.yml runs it.
    new_file, old_file = tmp_path / "new.json", tmp_path / "old.json"
    old_file.write_text(old)
    new_file.write_text(text(doc(updated=T1)))
    assert checker.main(["check_disputed.py", str(new_file), "--previous", str(old_file)]) == 1
    new_file.write_text(text(doc(updated=later)))
    assert checker.main(["check_disputed.py", str(new_file), "--previous", str(old_file)]) == 0
    assert checker.main(["check_disputed.py", str(new_file), "--previous"]) == 2


def datetime_utc(*args):
    from datetime import UTC, datetime

    return datetime(*args, tzinfo=UTC)


def test_match_covers_every_subject_and_hash_spelling():
    dl = parse_dispute_list(text(doc(entry(contentHash=V2_HASH), entry(uri=CURI, reason="disputed-rights"),
                                     entry(did=BOB, reason="disputed-minor"))))
    assert dl.match(content_hash=HASH) == ("disputed-bystander", "content hash")
    assert dl.match(content_hash="ab" * 32) == ("disputed-bystander", "content hash")
    assert dl.match(content_hash="AB" * 32) == ("disputed-bystander", "content hash")
    assert dl.match(uris=[None, CURI]) == ("disputed-rights", "consent URI")
    assert dl.match(dids=[BOB]) == ("disputed-minor", "account")
    assert dl.match(content_hash="cd" * 32, uris=[VURI], dids=[ALICE]) is None


# ----------------------------------------------------------------- loading --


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


def test_a_fetched_list_is_cached_privately(monkeypatch):
    calls = _serve(monkeypatch, text(doc(entry(did=ALICE))))
    dl = disputes.load_dispute_list(URL)
    assert len(dl) == 1 and not dl.stale and dl.source == URL and calls == [URL]
    cached = list((Path(os.environ["CONSENTVID_HOME"]) / "dispute-lists").iterdir())
    assert len(cached) == 1 and cached[0].stat().st_mode & 0o777 == 0o600
    assert cached[0].parent.stat().st_mode & 0o777 == 0o700
    disputes.load_dispute_list(URL)
    assert calls == [URL]  # reused within MEMO_TTL_S
    disputes.load_dispute_list(URL, fresh=True)
    assert calls == [URL, URL]


def test_fetch_failure_uses_the_cached_copy_with_a_warning(monkeypatch):
    _serve(monkeypatch, text(doc(entry(did=ALICE))))
    disputes.load_dispute_list(URL)
    _serve(monkeypatch, error=OSError("network is down"))
    warnings = []
    dl = disputes.load_dispute_list(URL, on_warning=warnings.append)
    assert dl.stale and dl.match(dids=[ALICE])
    assert len(warnings) == 1 and "cached copy from 0 minutes ago" in warnings[0] and "network is down" in warnings[0]


def test_a_malformed_served_list_falls_back_to_the_cache(monkeypatch):
    _serve(monkeypatch, text(doc(entry(did=ALICE))))
    disputes.load_dispute_list(URL)
    _serve(monkeypatch, text(doc(entry(did=BOB, reason="a long story"))))
    warnings = []
    dl = disputes.load_dispute_list(URL, on_warning=warnings.append)
    assert dl.stale and dl.match(dids=[ALICE]) and not dl.match(dids=[BOB]) and warnings


def test_no_list_and_no_cache_fails_closed(monkeypatch):
    _serve(monkeypatch, error=OSError("network is down"))
    with pytest.raises(DisputeListError, match=r"no cached copy.*--no-dispute-list"):
        disputes.load_dispute_list(URL)


def test_only_https_urls_or_files(monkeypatch, tmp_path):
    _serve(monkeypatch, error=AssertionError("must not fetch"))
    for bad in ("http://consentvid.org/disputed.json", "file:///etc/passwd", "ftp://x/y"):
        with pytest.raises(DisputeListError, match="https"):
            disputes.load_dispute_list(bad)
    with pytest.raises(DisputeListError, match="cannot read"):
        disputes.load_dispute_list(str(tmp_path / "missing.json"))


def test_real_fetch_refuses_private_hosts_before_connecting(monkeypatch):
    """The real fetcher applies the untrusted-host rules (no network here)."""
    monkeypatch.setattr(disputes, "_fetch", disputes._fetch_impl)
    disputes.clear_cache()
    for url in ("https://127.0.0.1/disputed.json", "https://localhost/d.json", "https://example.org:8443/d.json"):
        with pytest.raises(DisputeListError, match="no cached copy"):
            disputes.load_dispute_list(url)


def test_env_var_names_the_list(monkeypatch, tmp_path):
    f = tmp_path / "list.json"
    f.write_text(text(doc(entry(did=ALICE))))
    monkeypatch.setenv("CONSENTVID_DISPUTE_LIST", str(f))
    _serve(monkeypatch, error=AssertionError("must not fetch the default"))
    assert disputes.load_dispute_list().match(dids=[ALICE])


# ------------------------------------------------------------------ resync --


def _resync_world(monkeypatch, tmp_path):
    """A one-clip manifest whose records verify (test_resync's fetcher)."""
    from test_resync import fetcher, manifest

    real_check = rs.check
    monkeypatch.setattr(rs, "check", lambda it, **kw: real_check(it, **{**kw, "fetch": fetcher()}))
    p = tmp_path / "m.json"
    p.write_text(json.dumps(manifest()))
    return p


def _list_file(tmp_path, *entries):
    f = tmp_path / "disputed.json"
    f.write_text(text(doc(*entries)))
    return f


@pytest.mark.parametrize(
    "subject, what",
    [
        ({"contentHash": HASH}, "content hash"),
        ({"contentHash": V2_HASH}, "content hash"),
        ({"uri": VURI}, "video URI"),
        ({"uri": CURI}, "consent URI"),
        ({"did": ALICE}, "account"),
    ],
)
def test_resync_drops_a_listed_clip(monkeypatch, tmp_path, subject, what):
    m = _resync_world(monkeypatch, tmp_path)
    lst = _list_file(tmp_path, entry(reason="disputed-bystander", **subject))
    out = tmp_path / "clean.json"
    r = CliRunner().invoke(cli.main, ["resync", str(m), "--dispute-list", str(lst), "--check", "--write", str(out)])
    assert r.exit_code == 1, r.output
    assert "LISTED" in r.output and f"disputed-bystander: on the ConsentVid dispute list (by {what})" in r.output
    assert "disputed: 1" in r.output and "1 of 1 clip(s) must be dropped" in r.output
    assert "Dispute list applied: 1 entry" in r.output
    clean = json.loads(out.read_text())
    assert clean["distribution"] == []
    assert "Dispute list applied: clips listed on a local dispute list file" in clean["rai:dataReleaseMaintenancePlan"]
    j = CliRunner().invoke(cli.main, ["resync", str(m), "--dispute-list", str(lst), "--json"])
    (res,) = json.loads(j.output)
    assert res["status"] == "disputed" and res["reason"].startswith("disputed-bystander")


def test_a_clip_listed_by_what_the_manifest_says_is_not_read(monkeypatch, tmp_path):
    from test_resync import manifest

    checked = []
    monkeypatch.setattr(rs, "check", lambda it, **kw: checked.append(it))
    p = tmp_path / "m.json"
    p.write_text(json.dumps(manifest()))
    lst = _list_file(tmp_path, entry(did=ALICE))
    r = CliRunner().invoke(cli.main, ["resync", str(p), "--dispute-list", str(lst), "--check"])
    assert r.exit_code == 1 and checked == []


def test_resync_keeps_an_unlisted_clip_and_records_the_list(monkeypatch, tmp_path):
    m = _resync_world(monkeypatch, tmp_path)
    _serve(monkeypatch, text(doc(entry(did=BOB))))
    out = tmp_path / "clean.json"
    r = CliRunner().invoke(cli.main, ["resync", str(m), "--check", "--write", str(out)])
    assert r.exit_code == 0, r.output
    plan = json.loads(out.read_text())["rai:dataReleaseMaintenancePlan"]
    assert f"clips listed on {disputes.DEFAULT_URL} (updated {T1}, 1 entries)" in plan


def test_no_dispute_list_keeps_the_clip_and_says_so(monkeypatch, tmp_path):
    m = _resync_world(monkeypatch, tmp_path)
    _serve(monkeypatch, error=AssertionError("--no-dispute-list must not fetch"))
    out = tmp_path / "clean.json"
    r = CliRunner().invoke(cli.main, ["resync", str(m), "--no-dispute-list", "--check", "--write", str(out)])
    assert r.exit_code == 0, r.output
    assert "the dispute list is off (--no-dispute-list)" in r.output
    assert "Dispute list: off (--no-dispute-list)." in r.output
    clean = json.loads(out.read_text())
    assert len(clean["distribution"]) == 1
    assert "No dispute list was applied (--no-dispute-list)" in clean["rai:dataReleaseMaintenancePlan"]
    both = CliRunner().invoke(cli.main, ["resync", str(m), "--no-dispute-list", "--dispute-list", URL])
    assert both.exit_code == 2 and "exclude each other" in both.output


def test_resync_fails_closed_without_any_list(monkeypatch, tmp_path):
    m = _resync_world(monkeypatch, tmp_path)
    _serve(monkeypatch, error=OSError("network is down"))
    r = CliRunner().invoke(cli.main, ["resync", str(m), "--check"])
    assert r.exit_code == 1 and "no cached copy" in r.output and "--no-dispute-list" in r.output


def test_resync_uses_the_cache_when_the_list_cannot_be_fetched(monkeypatch, tmp_path):
    m = _resync_world(monkeypatch, tmp_path)
    _serve(monkeypatch, text(doc(entry(contentHash=HASH))))
    disputes.load_dispute_list()  # an earlier run cached it
    _serve(monkeypatch, error=OSError("network is down"))
    r = CliRunner().invoke(cli.main, ["resync", str(m), "--check"])
    assert r.exit_code == 1, r.output
    assert "using the cached copy from" in r.output and "LISTED" in r.output
    assert "(CACHED COPY fetched" in r.output


def test_a_listed_entry_withdraws_its_bytes_everywhere():
    """Another entry of the same sha256 (a second registration of the same
    file, not listed itself) becomes disputed-bytes."""
    a = rs.Item("a", "a", CURI, sha256="ab" * 32)
    b = rs.Item("b", "b", f"at://{ALICE}/org.consentvid.consent/3maaaaaaaaac2", sha256="ab" * 32)
    results = [rs.Result("a", "a", a.consent_uri, rs.VALID), rs.Result("b", "b", b.consent_uri, rs.VALID)]
    rs.apply_dispute_list([a, b], results, parse_dispute_list(text(doc(entry(uri=CURI)))))
    assert [r.status for r in results] == [rs.DISPUTED, rs.VALID]
    rs.dispute_shared_bytes([a, b], results)
    assert [r.status for r in results] == [rs.DISPUTED, rs.DISPUTED_BYTES]
    assert "disputed in entry a" in results[1].reason


def test_every_status_has_a_mark():
    assert set(rs.STATUSES) <= set(cli._MARK)


# ------------------------------------------------------------- api.check ----


def test_api_check_returns_disputed(monkeypatch):
    from consentvid import api
    from test_resync import fetcher

    monkeypatch.setattr(rs, "fetch_verified", fetcher())
    assert api.check(CURI).status == "valid"
    dl = parse_dispute_list(text(doc(entry(contentHash=HASH, reason="disputed-rights"))))
    r = api.check(CURI, dispute_list=dl)
    assert r.status == "disputed" and r.reason.startswith("disputed-rights") and not r.ok
    monkeypatch.setattr(rs, "fetch_verified", lambda at: (_ for _ in ()).throw(AssertionError("no reads")))
    by_uri = parse_dispute_list(text(doc(entry(uri=VURI))))
    assert api.check(VURI, dispute_list=by_uri).status == "disputed"  # offline: nothing read
    assert api.check(CURI, dispute_list=parse_dispute_list(text(doc(entry(did=ALICE))))).status == "disputed"


def test_api_check_without_the_list(monkeypatch):
    from consentvid import api
    from test_resync import fetcher

    monkeypatch.setattr(rs, "fetch_verified", fetcher())
    _serve(monkeypatch, text(doc(entry(did=ALICE))))
    assert api.check(CURI).status == "disputed"  # the default list
    assert api.check(CURI, dispute_list=False).status == "valid"
    with pytest.raises(Exception, match="dispute_list"):
        api.check(CURI, dispute_list=3)


# ------------------------------------------------------------------ export --


def test_export_leaves_out_listed_clips(monkeypatch, tmp_path, fake_client):
    monkeypatch.setattr(cli, "_own_did", lambda: ALICE)
    monkeypatch.setattr("consentvid.identity.public_client", lambda did: fake_client)
    fake_client.repo.records[("org.consentvid.video", K1)] = ("bafyvideo", video_record())
    fake_client.repo.records[("org.consentvid.consent", K1)] = (
        "bafyconsent", consent_record(videoCid="bafyvideo"),
    )
    monkeypatch.setattr("consentvid.validate.validate_in_repo", lambda *a, **k: [])
    monkeypatch.setattr(cli, "validate_in_repo", lambda *a, **k: [])
    out = tmp_path / "ds.json"
    r = CliRunner().invoke(cli.main, ["export", str(out), "--dispute-list", str(_list_file(tmp_path))])
    assert r.exit_code == 0, r.output
    assert len(json.loads(out.read_text())["distribution"]) == 1
    lst = _list_file(tmp_path, entry(contentHash=HASH))
    r = CliRunner().invoke(cli.main, ["export", str(out), "--force", "--dispute-list", str(lst)])
    assert r.exit_code == 0, r.output
    m = json.loads(out.read_text())
    assert m["distribution"] == [] and "disputed-bystander" in r.output
    assert "Dispute list applied" in m["rai:dataReleaseMaintenancePlan"]
    r = CliRunner().invoke(cli.main, ["export", str(out), "--force", "--no-dispute-list"])
    m = json.loads(out.read_text())
    assert len(m["distribution"]) == 1 and "No dispute list was applied" in m["rai:dataReleaseMaintenancePlan"]


# ----------------------------------------------------------------- AppView --


def _index(path):
    def commit(did, coll, rkey, op, record=None, cid="bafyreie7sjgnuat5jzpmmnv6wr6hiyvpa4upftobv2rllnci5pleenf2xq"):
        return {"did": did, "time_us": 1, "kind": "commit",
                "commit": {"collection": coll, "rkey": rkey, "operation": op, "cid": cid, "record": record}}

    conn = av.connect(path)
    av.handle_event(conn, commit(ALICE, "org.consentvid.video", K1, "create", video_record()))
    av.handle_event(conn, commit(ALICE, "org.consentvid.consent", K1, "create", consent_record(),
                                 cid="bafyreiby7jsup2fx55t3tcziehn6bulvg5zfep7vsqroqriazw362ngfyi"))
    conn.commit()
    return conn


@pytest.mark.parametrize(
    "subject", [{"contentHash": HASH}, {"contentHash": V2_HASH}, {"uri": VURI}, {"uri": CURI}, {"did": ALICE}]
)
def test_appview_hides_listed_entries(tmp_path, subject):
    conn = _index(tmp_path / "a.db")
    assert len(av.query_consents(conn)) == 1
    av.apply_dispute_list(conn, parse_dispute_list(text(doc(entry(**subject)))))
    assert av.query_consents(conn) == []
    assert av.query_consents(conn, include_revoked=True) == []
    assert len(av.query_consents(conn, include_disputed=True)) == 1
    av.apply_dispute_list(conn, parse_dispute_list(text(doc(entry(did=BOB)))))  # replaced, not merged
    assert len(av.query_consents(conn)) == 1
    s = av.stats(conn)
    assert s["dispute_list_updated"] == T1 and s["dispute_list_entries"] == 1 and s["dispute_list_problem"] is None


def test_appview_refresh_failure_keeps_serving_and_shows_in_stats(tmp_path):
    conn = _index(tmp_path / "a.db")
    good = parse_dispute_list(text(doc(entry(did=ALICE))))
    events = []
    assert asyncio.run(av.refresh_disputes(conn, lambda: good, lambda op, x: events.append((op, x))))
    assert av.query_consents(conn) == []

    def broken():
        raise DisputeListError("could not get the dispute list ... and there is no cached copy")

    assert not asyncio.run(av.refresh_disputes(conn, broken, lambda op, x: events.append((op, x))))
    s = av.stats(conn)
    assert "dispute list unavailable" in s["dispute_list_problem"]
    assert s["dispute_list_updated"] == T1 and av.query_consents(conn) == []  # the last list stays in force
    assert [op for op, _ in events] == ["disputes", "disputes"]
    assert asyncio.run(av.refresh_disputes(conn, lambda: good))
    assert av.stats(conn)["dispute_list_problem"] is None


def test_index_loop_applies_the_list_on_its_own_timer(tmp_path, monkeypatch):
    """The list is applied at start and every DISPUTES_EVERY_S, even when no
    event arrives (a quiet firehose)."""

    class QuietWS:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        def __aiter__(self):
            async def gen():
                await asyncio.sleep(0.3)
                yield json.dumps({"kind": "commit", "did": ALICE, "time_us": 5})

            return gen()

    monkeypatch.setattr(av.websockets, "connect", lambda url, **kw: QuietWS())
    monkeypatch.setattr(av, "handle_event", lambda conn, event: ("video", "x"))
    monkeypatch.setattr(av, "DISPUTES_EVERY_S", 0.05)
    conn = _index(tmp_path / "a.db")
    loads = []

    def load():
        loads.append(1)
        return parse_dispute_list(text(doc(entry(did=ALICE))))

    asyncio.run(av.index_loop(conn, stop_after=1, disputes=load))
    assert len(loads) >= 2 and av.query_consents(conn) == []


def test_appview_export_applies_the_list(tmp_path, monkeypatch):
    conn = _index(av.db_path())
    conn.close()
    out = tmp_path / "ds.json"
    r = CliRunner().invoke(cli.main, ["appview", "export", str(out), "--dispute-list", str(_list_file(tmp_path))])
    assert r.exit_code == 0, r.output
    assert len(json.loads(out.read_text())["distribution"]) == 1
    lst = _list_file(tmp_path, entry(uri=CURI))
    r = CliRunner().invoke(cli.main, ["appview", "export", str(out), "--force", "--dispute-list", str(lst)])
    assert r.exit_code == 0, r.output
    m = json.loads(out.read_text())
    assert m["distribution"] == [] and "Dispute list applied" in m["rai:dataReleaseMaintenancePlan"]
    assert "Applied to this export only" in r.output
    q = CliRunner().invoke(cli.main, ["appview", "query"])
    assert "1 result(s)" in q.output  # R3V-04: a list named with --dispute-list is not stored
    r = CliRunner().invoke(
        cli.main, ["appview", "export", str(out), "--force", "--dispute-list", str(lst), "--store-dispute-list"]
    )
    assert r.exit_code == 0, r.output
    q = CliRunner().invoke(cli.main, ["appview", "query"])
    assert "0 result(s)" in q.output  # stored on request
    stats = CliRunner().invoke(cli.main, ["appview", "stats"]).output
    assert re.search(rf"dispute_list_source: +file {re.escape(str(lst.resolve()))}\n", stats)
    r = CliRunner().invoke(cli.main, ["appview", "export", str(out), "--force", "--no-dispute-list"])
    assert len(json.loads(out.read_text())["distribution"]) == 1
    r = CliRunner().invoke(cli.main, ["appview", "export", str(out), "--force", "--store-dispute-list"])
    assert r.exit_code == 2 and "needs --dispute-list" in r.output


def test_appview_query_warns_without_a_list(tmp_path):
    _index(av.db_path()).close()
    q = CliRunner().invoke(cli.main, ["appview", "query"])
    assert "no dispute list yet" in q.output and "1 result(s)" in q.output
