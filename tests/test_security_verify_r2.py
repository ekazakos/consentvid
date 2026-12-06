"""Regression tests for the round-2 security audit of the verification core
(R2V-01 to R2V-07, 2026-12-05). Each proof of concept is replayed against
real signed repos (signed_repos.py), the real AppView database or the real
CLI. Offline."""

from __future__ import annotations

import collections
import dataclasses
import json
import math
import socket
import threading
import time
from types import SimpleNamespace

import httpx
import libipld
import pytest

import consentvid.appview as av
import consentvid.identity as identity
import consentvid.records as records
import consentvid.resync as rs
import consentvid.signals as signals
import consentvid.verify as vf
from consentvid.errors import ConsentVidError
from consentvid.records import raw_cid_from_sha256
from signed_repos import World, _varint, car, consent_v2, contribute, manifest, tid

VICTIM = "did:plc:victimvictimvictimvictim"
ATTACKER = "did:plc:attackerattackerattacke"
HONEST = "did:plc:honesthonesthonesthonest"
RKEY = "3mabcdefghij2"
PREF_COLL_SCOPE = {"$type": "#collectionScope", "collection": "org.consentvid.consentV2"}


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch).install()


def _override(allow=True):
    return {"$type": signals.AI_PREF_NSID, "scope": PREF_COLL_SCOPE, "preferences": {"training": {"allow": allow}}}


def _pref_rkey(n: int) -> str:
    return f"3m{n:011d}".translate(str.maketrans("0189", "2345"))


class _Pds(World):
    """A World whose PDS also answers listRecords (from ``self.listing``,
    optionally slowly), getLatestCommit and getBlocks, and counts calls."""

    def __init__(self, monkeypatch):
        super().__init__(monkeypatch)
        self.calls = collections.Counter()
        self.listing: dict[str, callable] = {}  # did -> fn(cursor) -> (records, cursor)
        self.page_delay: dict[str, float] = {}
        self.get_record_500 = False

    def _client(self):
        world = self
        base = super()._client().com.atproto.sync

        class Err500(Exception):
            def __init__(self):
                super().__init__("500")
                self.response = SimpleNamespace(status_code=500, content=None, headers={})

        class Sync:
            def get_record(self, p):
                world.calls["sync.getRecord"] += 1
                if world.get_record_500:
                    raise Err500()
                return base.get_record(p)

            def get_latest_commit(self, p):
                world.calls["sync.getLatestCommit"] += 1
                root, blocks = world.head[p["did"]]
                return SimpleNamespace(cid=libipld.encode_cid(root), rev=libipld.decode_dag_cbor(blocks[root])["rev"])

            def get_blocks(self, p):
                world.calls["sync.getBlocks"] += 1
                _, blocks = world.head[p["did"]]
                c = b"\x01\x71\x12\x20" + libipld.decode_cid(p["cids"][0])["hash"]["digest"]
                h = libipld.encode_dag_cbor({"version": 1, "roots": []})
                return _varint(len(h)) + h + _varint(len(c) + len(blocks[c])) + c + blocks[c]

        class Repo:
            def list_records(self, p):
                world.calls["repo.listRecords"] += 1
                time.sleep(world.page_delay.get(p["repo"], 0.0))
                fn = world.listing.get(p["repo"])
                recs, cursor = fn(p.get("cursor")) if fn else ([], None)
                return SimpleNamespace(records=recs, cursor=cursor)

        return SimpleNamespace(com=SimpleNamespace(atproto=SimpleNamespace(sync=Sync(), repo=Repo())))

    def install(self):
        super().install()
        self.monkeypatch.setattr(signals, "_lookup", signals._lookup_impl)  # the real account-signal lookup
        self.monkeypatch.setattr(identity, "public_client", lambda did: self._client())
        return self


@pytest.fixture
def pds(monkeypatch):
    return _Pds(monkeypatch).install()


def _with_overrides(pds, did, n, *, pages=1):
    """``n`` ConsentVid overrides that really exist in ``did``'s repo,
    listed over ``pages`` pages."""
    for i in range(n):
        pds.repos[did].put(f"{signals.AI_PREF_NSID}/{_pref_rkey(i)}", _override())
    pds.commit(did)
    per_page = max(1, math.ceil(n / pages))

    def listing(cursor):
        start = int(cursor or 0)
        recs = [
            SimpleNamespace(uri=f"at://{did}/{signals.AI_PREF_NSID}/{_pref_rkey(i)}", value=_override())
            for i in range(start, min(n, start + per_page))
        ]
        nxt = start + per_page
        return recs, (str(nxt) if nxt < n else None)

    pds.listing[did] = listing


# ------------------------------------------- R2V-01: bounded work per clip


def test_r2v01_override_limit_is_checked_before_any_override_is_read(pds):
    pds.new_repo(VICTIM)
    _with_overrides(pds, VICTIM, signals.MAX_OVERRIDES + 1)
    pds.calls.clear()
    got = signals._lookup_impl(VICTIM)
    assert got.training_denied and "more than" in got.detail
    assert pds.calls["sync.getRecord"] == 2  # profile/self and preference/self only


def test_r2v01_signals_listing_is_capped_at_a_few_pages(pds):
    pds.new_repo(VICTIM)
    pds.listing[VICTIM] = lambda cursor: (
        [SimpleNamespace(uri=f"at://{VICTIM}/{signals.AI_PREF_NSID}/self", value={})], str(int(cursor or 0) + 1)
    )
    with pytest.raises(ConsentVidError, match=f"more than {signals.MAX_PAGES} pages"):
        signals._lookup_impl(VICTIM)
    assert pds.calls["repo.listRecords"] == signals.MAX_PAGES


def test_r2v01_honest_overrides_still_count(pds):
    pds.new_repo(VICTIM)
    m = manifest([contribute(pds, VICTIM, RKEY, "44" * 32)])
    _with_overrides(pds, VICTIM, 3, pages=2)
    pds.repos[VICTIM].put(f"{signals.AI_PREF_NSID}/{_pref_rkey(1)}", _override(allow=False))
    pds.commit(VICTIM)
    (res,) = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert res.status == rs.CONFLICTING_PREFERENCE


@pytest.mark.parametrize("fallback", [False, True])
def test_r2v01_one_contributor_bounds_the_reads_of_its_clip(pds, fallback):
    """poc_dos_reads: 50 real overrides over 99 listing pages used to cost
    153 reads (460 with the getBlocks fallback) for ONE clip."""
    pds.new_repo(ATTACKER)
    m = manifest([contribute(pds, ATTACKER, RKEY, "44" * 32)])
    _with_overrides(pds, ATTACKER, 50, pages=99)
    pds.get_record_500 = fallback
    pds.calls.clear()
    (res,) = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert res.status != rs.VALID
    assert pds.calls["repo.listRecords"] <= signals.MAX_PAGES
    reads = 4  # consent, video, profile/self, preference/self
    assert pds.calls["sync.getRecord"] <= reads
    assert pds.calls["sync.getBlocks"] <= reads * vf.MAX_BLOCK_FETCHES
    assert sum(pds.calls.values()) <= 4 * reads + signals.MAX_PAGES + reads * vf.MAX_BLOCK_FETCHES


def test_r2v01_a_slow_account_does_not_stall_honest_clips(pds, monkeypatch):
    """poc_dos_stall: 8 attacker clips listed first, 8 honest ones, 8
    workers; every attacker listing page is slow. Honest clips finish
    promptly; the attacker's are UNKNOWN once their budget is spent."""
    monkeypatch.setattr(identity, "CLIP_BUDGET_S", 1.0)
    pds.new_repo(ATTACKER)
    pds.new_repo(HONEST)
    clips = [contribute(pds, ATTACKER, f"3maaaaaaaaa{c}2", f"{i + 10:02x}" * 32) for i, c in enumerate("abcdefgh")]
    clips += [contribute(pds, HONEST, f"3mbbbbbbbbb{c}2", f"{i + 40:02x}" * 32) for i, c in enumerate("abcdefgh")]
    pds.listing[ATTACKER] = lambda cursor: (  # pages forever...
        [SimpleNamespace(uri=f"at://{ATTACKER}/{signals.AI_PREF_NSID}/self", value={})], str(int(cursor or 0) + 1)
    )
    pds.page_delay[ATTACKER] = 0.3  # ...each slow
    done_at: dict[str, float] = {}
    orig = rs.check

    def timed(item, **kw):
        r = orig(item, **kw)
        done_at[item.consent_uri] = time.monotonic() - t0
        return r

    monkeypatch.setattr(rs, "check", timed)
    t0 = time.monotonic()
    results = rs.check_all(rs.items_from_manifest(manifest(clips)), workers=8)
    total = time.monotonic() - t0
    honest = [r for r in results if HONEST in r.consentUri]
    attacker = [r for r in results if ATTACKER in r.consentUri]
    assert [r.status for r in honest] == [rs.VALID] * 8
    assert [r.status for r in attacker] == [rs.UNKNOWN] * 8
    assert all("time budget" in r.reason for r in attacker)
    assert max(v for k, v in done_at.items() if HONEST in k) < identity.CLIP_BUDGET_S
    assert total < 3 * identity.CLIP_BUDGET_S
    # results stay in manifest order
    assert [r.consentUri for r in results] == [c.consent_uri for c in clips]


def test_r2v01_an_account_over_its_allowance_fails_fast_after_offline_checks(pds):
    pds.new_repo(ATTACKER)
    m = manifest([contribute(pds, ATTACKER, RKEY, "45" * 32)])
    (item,) = rs.items_from_manifest(m)
    rs.reset_caches()
    with identity.time_budget(1.0, ATTACKER):
        identity._charge(ATTACKER, 1e6, cut=False)  # earlier clips spent it all
    assert identity.over_budget(ATTACKER)
    pds.calls.clear()
    res = rs.check(item)
    assert res.status == rs.UNKNOWN and "time budget" in res.reason
    assert sum(pds.calls.values()) == 0
    bad = dataclasses.replace(item, problem="malformed entry")
    assert rs.check(bad).status == rs.INVALID  # the offline checks still run first


def test_r2v01_a_read_cut_off_by_the_budget_is_deadline_exceeded_and_trips_the_account(monkeypatch):
    monkeypatch.setattr(identity, "SLOW_READ_S", 0.2)

    class Drip(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(100):
                time.sleep(0.05)
                yield b" "

    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=Drip())))
    identity.reset_budgets()
    t0 = time.monotonic()
    with identity.time_budget(0.4, ATTACKER), pytest.raises(identity.DeadlineExceeded):
        identity.capped_send(client, client.build_request("GET", "https://pds.attacker.example/x"))
    assert time.monotonic() - t0 < 1.5
    assert identity.over_budget(ATTACKER) and not identity.over_budget(HONEST)
    # Without a budget the same answer is only bounded by DEADLINE.
    monkeypatch.setattr(identity, "DEADLINE", 0.3)
    with pytest.raises(identity.ResponseTooLarge):
        identity.capped_send(client, client.build_request("GET", "https://pds.attacker.example/x"))


def test_r2v01_a_budget_cut_passes_through_the_atproto_client_unwrapped():
    from atproto import Client

    class Drip(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(100):
                time.sleep(0.05)
                yield b" "

    transport = httpx.MockTransport(lambda r: httpx.Response(200, headers={"content-type": "application/json"},
                                                              stream=Drip()))
    client = Client(base_url="https://pds.example.com", request=identity._NoRedirectRequest(transport=transport))
    identity.reset_budgets()
    with identity.time_budget(0.3, ATTACKER), pytest.raises(identity.DeadlineExceeded):
        identity.list_all(client, ATTACKER, signals.AI_PREF_NSID)


def test_r2v01_deadline_exceeded_is_unknown_and_never_retried(monkeypatch):
    calls = []

    def fn():
        calls.append(1)
        raise identity.DeadlineExceeded("spent")

    with pytest.raises(identity.DeadlineExceeded):
        identity.with_retry(fn)
    assert calls == [1]
    assert rs.read_failure("consent", identity.DeadlineExceeded("spent"))[0] == rs.UNKNOWN


def test_r2v01_retry_sleeps_stay_within_the_clip_budget():
    from atproto_client.exceptions import RequestException
    from atproto_client.request import Response

    def fn():
        raise RequestException(Response(success=False, status_code=429, content=None, headers={"retry-after": "30"}))

    with identity.time_budget(5.0), pytest.raises(identity.DeadlineExceeded):
        identity.with_retry(fn)


def test_r2v01_dns_lookups_are_bounded(monkeypatch):
    gate = threading.Event()

    def hang(*a, **k):
        gate.wait(5)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", hang)
    monkeypatch.setattr(records, "DNS_TIMEOUT", 0.2)
    records.clear_address_pins()
    t0 = time.monotonic()
    try:
        with pytest.raises(OSError, match="took longer"):
            records.public_addresses("pds.slow-dns.example")
    finally:
        gate.set()
    assert time.monotonic() - t0 < 1.0


def test_r2v01_fair_map_keeps_results_in_order_and_uses_every_worker_for_one_account():
    items = [SimpleNamespace(consent_uri=f"at://{d}/org.consentvid.consentV2/{RKEY}") for d in (
        ATTACKER, ATTACKER, ATTACKER, HONEST, VICTIM, HONEST, "not a uri")]
    assert rs._fair_map(lambda it: it.consent_uri, items, 3) == [it.consent_uri for it in items]
    gate, peak, live = threading.Barrier(4, timeout=5), [], []
    lock = threading.Lock()

    def fn(it):
        with lock:
            live.append(1)
            peak.append(len(live))
        gate.wait()
        with lock:
            live.pop()

    rs._fair_map(fn, items[:1] * 4, 4)  # one account: all four run at once
    assert max(peak) == 4


# ------------------------------------- R2V-02: AppView forged far-future rev


@pytest.fixture
def index(tmp_path, monkeypatch):
    monkeypatch.setattr(av, "REQUIRE_VERIFIED_READ", True)
    return av.connect(tmp_path / "a.db")


CURI = f"at://{VICTIM}/org.consentvid.consentV2/{RKEY}"


def _video():
    return {"$type": "org.consentvid.videoV2", "title": "t", "contentHash": raw_cid_from_sha256("55" * 32),
            "storage": {"$type": "org.consentvid.videoV2#urlRef", "url": "https://cdn.example.org/v.mp4"},
            "mimeType": "video/mp4", "createdAt": "2026-11-01T00:00:00.000Z"}


def _event(conn, kind, **payload):
    frame = {"$type": "message", "payload": {"$type": f"network.bsky.jetstream.subscribeEvents#{kind}",
             "did": VICTIM, "witnessedAt": "2026-12-04T10:00:00.000Z", **payload}}
    r = av.handle_event(conn, av.parse_frame(frame))
    conn.commit()
    return r


def _reread(conn):
    v = _video()
    c = consent_v2(f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}", records.compute_cid(v))
    for coll, rec in (("org.consentvid.videoV2", v), ("org.consentvid.consentV2", c)):
        assert av.ingest(conn, coll, f"at://{VICTIM}/{coll}/{RKEY}", VICTIM, RKEY, records.compute_cid(rec), rec) == []
    av.set_account_signals(conn, VICTIM, False, False)
    av.clear_pending(conn, VICTIM)
    conn.commit()


def _visible(conn):
    return [r["uri"] for r in av.query_consents(conn)]


def _last_rev(conn, col="last_rev"):
    return conn.execute(f"SELECT {col} FROM accounts WHERE did = ?", (VICTIM,)).fetchone()[0]


def _profile_update(conn, rev):
    return _event(conn, "commit", seq=10, rev=rev, operation="update", collection="app.bsky.actor.profile",
                  rkey="self", record={"$type": "app.bsky.actor.profile"})


def _delete(conn, rev):
    return _event(conn, "commit", seq=11, rev=rev, operation="delete", collection="org.consentvid.consentV2", rkey=RKEY)


def test_r2v02_a_far_future_rev_is_not_stored_and_a_later_delete_revokes(index):
    """poc_appview_future_rev."""
    _reread(index)
    assert _visible(index) == [CURI]
    assert _profile_update(index, "jzzzzzzzzzzzz")[0] == "signal"
    assert _last_rev(index) is None
    _reread(index)
    assert _delete(index, records.new_tid()) == ("delete", CURI)
    assert _visible(index) == [] and [r["uri"] for r in av.revocations(index)] == [CURI]


def test_r2v02_a_stored_far_future_rev_from_before_is_ignored_and_replaced(index):
    _reread(index)
    index.execute("UPDATE accounts SET last_rev = 'jzzzzzzzzzzzz', sync_rev = 'jzzzzzzzzzzzz' WHERE did = ?", (VICTIM,))
    now = records.new_tid()
    assert _delete(index, now) == ("delete", CURI)
    assert _last_rev(index) == now
    # a genuine #sync is not taken for a replay either
    assert _event(index, "sync", seq=12, rev=records.new_tid())[0] == "sync"
    assert _last_rev(index, "sync_rev") != "jzzzzzzzzzzzz"


def test_r2v02_a_forged_rev_within_the_skew_cannot_silence_a_genuine_delete(index):
    _reread(index)
    ahead = tid(time.time_ns() // 1000 + 60_000_000)  # one minute ahead: plausible, so stored
    _profile_update(index, ahead)
    assert _last_rev(index) == ahead
    assert _delete(index, records.new_tid()) is None  # older than last_rev: not applied...
    assert _visible(index) == []  # ...but the consent is hidden at once (no revocation claimed)
    assert av.revocations(index) == [] and av.pending_dids(index) == [VICTIM]  # and the repo re-read


def test_r2v02_a_far_future_sync_hides_but_is_not_stored(index):
    _reread(index)
    assert _event(index, "sync", seq=12, rev="jzzzzzzzzzzzz")[0] == "sync"
    assert _last_rev(index, "sync_rev") is None
    av.clear_desync(index, VICTIM, "9999-01-01T00:00:00.000Z")
    index.commit()
    assert _event(index, "sync", seq=13, rev=records.new_tid())[0] == "sync"  # a genuine one still applies


def _backfill_world(pds, video=None):
    from consentvid import _core, cli

    pds.new_repo(VICTIM)
    video = video or _video()
    vuri = f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"
    vcid = pds.repos[VICTIM].put(f"org.consentvid.videoV2/{RKEY}", video)
    ccid = pds.repos[VICTIM].put(f"org.consentvid.consentV2/{RKEY}", consent_v2(vuri, vcid))
    pds.commit(VICTIM)

    def listing(client, did, coll):  # what listRecords names (the PDS's unproven claim)
        rk = {"org.consentvid.videoV2": [(RKEY, vcid)], "org.consentvid.consentV2": [(RKEY, ccid)]}.get(coll, [])
        return [SimpleNamespace(uri=f"at://{did}/{coll}/{k}", cid=c, value={}) for k, c in rk]

    pds.monkeypatch.setattr(_core, "_list_all", listing)
    pds.monkeypatch.setattr(cli, "_repo_statuses", lambda did, relay: [(True, None), (True, None)])
    pds.monkeypatch.setattr(signals, "_lookup", lambda did: signals.AccountSignals())
    return lambda conn: cli._backfill_repo(conn, VICTIM, relay="https://relay.example.com")


def test_r2v02_a_verified_backfill_resets_last_rev_and_sync_rev(pds, index):
    backfill = _backfill_world(pds)
    backfill(index)
    ahead = tid(time.time_ns() // 1000 + 60_000_000)  # plausible enough to be stored
    _profile_update(index, ahead)
    assert _last_rev(index) == ahead
    backfill(index)
    verified = libipld.decode_dag_cbor(pds.head[VICTIM][1][pds.head[VICTIM][0]])["rev"]
    assert _last_rev(index) == verified and _last_rev(index, "sync_rev") == verified
    assert _visible(index) == [CURI]
    assert _delete(index, records.new_tid()) == ("delete", CURI)
    assert _visible(index) == []


# ------------------------------------------------- R2V-03: retry budget


def _via(host, status, headers=None):
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(status, headers=headers or {})))

    def fn():
        identity.capped_send(client, client.build_request("GET", f"https://{host}/x")).raise_for_status()
        return "ok"

    return fn


def test_r2v03_one_hostile_host_cannot_spend_the_retry_budget_of_others(monkeypatch):
    """poc_retry_budget."""
    slept = []
    monkeypatch.setattr(identity, "_sleep", slept.append)
    for _ in range(2):
        with pytest.raises(httpx.HTTPStatusError):
            identity.with_retry(_via("pds.hostile.example", 429, {"retry-after": "60"}))
    assert identity.retry_budget_used("pds.hostile.example") == pytest.approx(identity.RETRY_BUDGET_S, abs=0.01)
    n = {"c": 0}
    blip = _via("pds.honest.example", 503)

    def honest():
        n["c"] += 1
        return blip() if n["c"] == 1 else "ok"

    assert identity.with_retry(honest) == "ok"  # retried: its own budget is untouched
    rs.reset_caches()  # every run (and every api.check) starts with full budgets
    assert identity.retry_budget_used("pds.hostile.example") == 0


@pytest.mark.parametrize("header", ["retry-after", "ratelimit-reset"])
@pytest.mark.parametrize("value", ["nan", "NaN", "inf", "-inf", "-5", "1e999"])
def test_r2v03_non_finite_or_negative_waits_are_ignored(monkeypatch, header, value):
    slept = []
    monkeypatch.setattr(identity, "_sleep", slept.append)
    with pytest.raises(httpx.HTTPStatusError):
        identity.with_retry(_via("pds.nan.example", 429, {header: value}))
    assert slept and all(math.isfinite(s) and 0 <= s <= identity.MAX_RATE_LIMIT_WAIT_S for s in slept)
    assert math.isfinite(identity.retry_budget_used("pds.nan.example"))
    assert not identity._take_budget(float("nan"), "x") and not identity._take_budget(float("inf"), "x")
    assert not identity._take_budget(-1.0, "x") and identity._take_budget(1.0, "x")


def test_r2v03_the_budget_refills_after_its_window(monkeypatch):
    assert identity._take_budget(identity.RETRY_BUDGET_S, "h")
    assert not identity._take_budget(1.0, "h")
    monkeypatch.setattr(identity, "RETRY_BUDGET_WINDOW_S", 0.0)
    time.sleep(0.01)
    assert identity._take_budget(1.0, "h")


# --------------------------------------------- R2V-04: manifest wording


def test_r2v04_the_manifest_gives_the_command_that_drops_clips(world, tmp_path):
    """poc_exit_codes: the instruction the manifest carries must drop
    withdrawn clips when followed literally."""
    from click.testing import CliRunner

    from consentvid import cli

    world.new_repo(VICTIM)
    m = manifest([contribute(world, VICTIM, RKEY, "11" * 32)])
    plan = m["rai:dataReleaseMaintenancePlan"]
    assert "`consentvid resync <manifest> --write <clean manifest>`" in plan
    assert "Without --write, resync only reports and drops nothing" in plan
    world.repos[VICTIM].delete(f"org.consentvid.consentV2/{RKEY}")
    world.commit(VICTIM)
    src, clean = tmp_path / "m.json", tmp_path / "clean.json"
    src.write_text(json.dumps(m))
    r = CliRunner().invoke(cli.main, ["resync", str(src), "--write", str(clean)])
    assert r.exit_code == 0, r.output
    assert json.loads(clean.read_text())["distribution"] == []


def test_r2v04_rollback_note():
    assert rs.rollback_note(False, None) == "rollback not checked: relay checks are off"
    assert "named no revision" in rs.rollback_note(True, None)
    assert rs.rollback_note(True, "3mabcdefghij2") is None


# ---------------------------------------- R2V-05: verified backfill values


def test_r2v05_bytes_become_links_or_base64():
    link = bytes.fromhex("01551220" + "66" * 32)
    assert records.to_dict({"a": link, "b": b"hi"}) == {"a": {"$link": libipld.encode_cid(link)}, "b": {"$bytes": "aGk"}}
    assert records.cbor_to_json([link]) == [{"$link": libipld.encode_cid(link)}]
    for bad in ({1: "x"}, {"x": float("nan")}, {"x": {1, 2}}):
        with pytest.raises(TypeError):
            records.cbor_to_json(bad)


def test_r2v05_backfill_stores_a_pds_blob_video(pds, index):
    """poc_backfill_pdsblob: a #pdsBlobRef video (a CID link in DAG-CBOR)
    used to be 'invalidated' and its consent reported revoked."""
    sha = "66" * 32
    video = {"$type": "org.consentvid.videoV2", "title": "clip", "contentHash": raw_cid_from_sha256(sha),
             "storage": {"$type": "org.consentvid.videoV2#pdsBlobRef",
                         "blob": {"$type": "blob", "ref": bytes.fromhex("01551220" + sha),
                                  "mimeType": "video/mp4", "size": 10}},
             "mimeType": "video/mp4", "size": 10, "createdAt": "2026-11-01T00:00:00.000Z"}
    _backfill_world(pds, video)(index)
    assert _visible(index) == [CURI]
    assert av.revocations(index) == []
    row = index.execute("SELECT record FROM videos").fetchone()
    assert json.loads(row["record"])["storage"]["blob"]["ref"] == {"$link": raw_cid_from_sha256(sha)}


def test_r2v05_a_conversion_error_fails_the_backfill_without_revoking(pds, index, monkeypatch):
    backfill = _backfill_world(pds)
    backfill(index)
    assert _visible(index) == [CURI]
    real = vf.fetch_verified

    def odd(at):
        rec = real(at)
        return dataclasses.replace(rec, value={**rec.value, "odd": {1, 2}}) if rec.present else rec

    monkeypatch.setattr(vf, "fetch_verified", odd)
    logged = []
    monkeypatch.setattr(av, "_log", SimpleNamespace(warning=logged.append))
    with pytest.raises(ConsentVidError, match="not updated"):
        backfill(index)
    index.rollback()
    assert len(logged) == 1 and "could not be converted" in logged[0]
    assert _visible(index) == [CURI] and av.revocations(index) == []


# --------------------------------------------- R2V-06: IPv6 address ranges


@pytest.mark.parametrize("addr", ["fec0::1", "feff::1", "::ffff:0:a00:1", "::ffff:0:7f00:1", "::ffff:0:808:808",
                                  "4000::1", "100::1"])
def test_r2v06_non_public_ipv6_ranges_are_refused(addr):
    assert not records.is_public_address(addr)


def test_r2v06_public_ipv6_is_still_accepted():
    assert records.is_public_address("2606:4700::1") and records.is_public_address("2a00:1450:4001::1")


# ------------------------- R2V-07a: post and signal reads vs the witness


def test_r2v07a_signal_reads_older_than_the_witness_are_stale(pds):
    pds.new_repo(VICTIM)
    m = manifest([contribute(pds, VICTIM, RKEY, "47" * 32)])
    old = pds.head[VICTIM]
    pds.repos[VICTIM].put("app.bsky.actor.profile/self", {"$type": "app.bsky.actor.profile", "labels": {
        "$type": "com.atproto.label.defs#selfLabels", "values": [{"val": "bot"}]}})
    pds.commit(VICTIM)
    base = pds._client

    def client():  # only the profile read is served from the old commit
        c = base()
        get = c.com.atproto.sync.get_record

        def get_record(p):
            if p["collection"] == "app.bsky.actor.profile":
                return car(*old)
            return get(p)

        c.com.atproto.sync.get_record = get_record
        return c

    pds.monkeypatch.setattr(vf, "client_for", lambda url: client())
    (res,) = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert res.status == rs.STALE and "profile" in res.reason


def test_r2v07a_a_post_read_older_than_the_witness_is_stale(monkeypatch):
    from consentvid import bsky
    from test_bsky import PDS, POST_URI, _item_and_fetch

    monkeypatch.setattr(bsky, "pds_of", lambda did: PDS)
    item, fetch = _item_and_fetch()
    old, mid, new = tid(1_700_000_000_000_000), tid(1_700_000_001_000_000), tid(1_700_000_002_000_000)
    monkeypatch.setattr(rs, "_witness_lookup", lambda did: mid)

    def f(at):
        return dataclasses.replace(fetch(at), rev=old if str(at) == POST_URI else new)

    res = rs.check(item, fetch=f)
    assert res.status == rs.STALE and "post" in res.reason
    res = rs.check(item, fetch=lambda at: dataclasses.replace(fetch(at), rev=new))
    assert res.status == rs.VALID
