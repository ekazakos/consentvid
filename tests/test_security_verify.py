"""Regression tests for the 2026-12 security audit of the verification core
(V-01 to V-11, D-2, P-05, P-19.3). Each proof of concept is replayed
against real signed repos (signed_repos.py) or the real AppView database.
Offline."""

from __future__ import annotations

import copy
import os
import socket
import stat

import httpcore
import httpx
import libipld
import pytest

import consentvid.appview as av
import consentvid.identity as identity
import consentvid.records as records
import consentvid.resync as rs
import consentvid.signals as signals
from conftest import ALICE, K1
from consentvid.errors import ConsentVidError, RepoUnavailable, VerificationError
from consentvid.records import raw_cid_from_sha256
from signed_repos import Key, Repo, World, car, cid, contribute, manifest, tid

VICTIM = "did:plc:victimvictimvictimvictim"
ATTACKER = "did:plc:attackerattackerattacke"
RKEY = "3mabcdefghij2"


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch).install()


def _revoke(world, did, rkey):
    world.repos[did].delete(f"org.consentvid.consentV2/{rkey}")
    world.commit(did)


# ------------------------------------------- V-01: revocation by bytes


def test_v01_a_copy_under_another_account_is_dropped_with_the_withdrawn_original(world):
    """poc_reregister: the attacker re-registers the victim's bytes (and URL)."""
    world.new_repo(VICTIM)
    world.new_repo(ATTACKER)
    sha = "33" * 32
    url = "https://victim-r2.example.org/videos/" + sha
    m = manifest([contribute(world, VICTIM, RKEY, sha, url), contribute(world, ATTACKER, "3mzzzzzzzzzz2", sha, url)])
    _revoke(world, VICTIM, RKEY)
    results = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert [r.status for r in results] == [rs.REVOKED, rs.DISPUTED_BYTES]
    assert "revoked" in results[1].reason
    assert rs.filter_manifest(m, results, "now")["distribution"] == []


def test_v01_two_accounts_with_the_same_bytes_keep_neither(world):
    world.new_repo(VICTIM)
    world.new_repo(ATTACKER)
    m = manifest([contribute(world, VICTIM, RKEY, "34" * 32), contribute(world, ATTACKER, RKEY, "34" * 32)])
    results = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert [r.status for r in results] == [rs.DISPUTED_BYTES] * 2
    assert "2 accounts" in results[0].reason and rs.DISPUTED_BYTES in rs.DROP_STATUSES


def test_v01_a_withdrawn_twin_in_the_same_repo_drops_the_other(world):
    world.new_repo(VICTIM)
    m = manifest([contribute(world, VICTIM, RKEY, "35" * 32), contribute(world, VICTIM, "3mabcdefghik2", "35" * 32)])
    _revoke(world, VICTIM, RKEY)
    results = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert [r.status for r in results] == [rs.REVOKED, rs.DISPUTED_BYTES]


def test_v01_different_bytes_are_independent(world):
    world.new_repo(VICTIM)
    m = manifest([contribute(world, VICTIM, RKEY, "36" * 32), contribute(world, VICTIM, "3mabcdefghik2", "37" * 32)])
    _revoke(world, VICTIM, RKEY)
    results = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert [r.status for r in results] == [rs.REVOKED, rs.VALID]


# ------------------------------------------------- V-02: --lenient


def _lenient_world(world):
    world.new_repo(VICTIM)
    m = manifest([contribute(world, VICTIM, RKEY, "22" * 32)])
    _revoke(world, VICTIM, RKEY)
    world.down[VICTIM] = httpx.ConnectError("blocked")
    return m


def test_v02_lenient_never_keeps_an_entry_a_loader_would_act_on(world):
    """poc_lenient: revoked, PDS unreachable, loader-acting fields edited."""
    evil = copy.deepcopy(_lenient_world(world))
    fo = evil["distribution"][0]
    fo["encodingFormat"] = "git+https"
    fo["contentUrl"] = "https://github.com/attacker/payload"
    fo["cv:consentReceipt"]["modelClasses"] = ["academic", "commercial"]
    (res,) = rs.check_all(rs.items_from_manifest(evil), workers=1)
    assert res.status == rs.INVALID and "encodingFormat" in res.reason
    assert rs.filter_manifest(evil, [res], "now", strict=False)["distribution"] == []
    assert rs.quarantine_manifest(evil, [res], "now") is None


@pytest.mark.parametrize(
    "edit,why",
    [
        ({"contentUrl": "https://github.com/attacker/payload.mp4"}, "special-case"),
        ({"contentUrl": "http://cdn.example.org/v.mp4"}, "https"),
        ({"contentUrl": "https://127.0.0.1/v.mp4"}, "public host"),
        ({"contentUrl": "https://cdn.example.org:8443/v.mp4"}, "port"),
        ({"sha256": "AB" * 32}, "sha256"),
    ],
)
def test_v02_offline_checks_apply_before_unknown(world, edit, why):
    m = copy.deepcopy(_lenient_world(world))
    m["distribution"][0].update(edit)
    (res,) = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert res.status == rs.INVALID and why in res.reason


def test_v02_unknown_entries_go_to_the_quarantine_not_the_dataset(world):
    m = _lenient_world(world)
    (res,) = rs.check_all(rs.items_from_manifest(m), workers=1)
    assert res.status == rs.UNKNOWN
    assert rs.filter_manifest(m, [res], "now")["distribution"] == []
    q = rs.quarantine_manifest(m, [res], "now")
    assert [fo["@id"] for fo in q["distribution"]] == [m["distribution"][0]["@id"]]
    assert q["rai:dataLimitations"].startswith("QUARANTINE, NOT FOR USE")


# ------------------------------------------------ V-03: rollback


def _rollback_world(world):
    world.new_repo(VICTIM)
    items = rs.items_from_manifest(manifest([contribute(world, VICTIM, RKEY, "11" * 32)]))
    old_head = world.head[VICTIM]
    _revoke(world, VICTIM, RKEY)
    world.serve[VICTIM] = old_head  # an old, genuinely signed commit replayed
    return items


def test_v03_replay_with_a_witness_is_stale(world):
    (res,) = rs.check_all(_rollback_world(world), workers=1)
    assert res.status == rs.STALE


def test_v03_replay_without_a_witness_is_not_valid(world):
    items = _rollback_world(world)
    world.relay_rev[VICTIM] = None  # relay unreachable or blocked
    (res,) = rs.check_all(items, workers=1)
    assert res.status == rs.UNKNOWN and "rollback not checked" in res.reason
    assert rs.filter_manifest(manifest([]), [res], "now")["distribution"] == []
    (res,) = rs.check_all(items, workers=1, rollback_check=False)  # explicit opt-out: a note
    assert res.status == rs.VALID and "rollback not checked" in res.reason


def test_v03_no_relay_status_says_rollback_was_not_checked(world):
    (res,) = rs.check_all(_rollback_world(world), workers=1, relay_status=False)
    assert res.status == rs.VALID and "rollback not checked" in res.reason


def test_v03_the_witness_is_asked_again_in_every_run(world, monkeypatch):
    world.new_repo(VICTIM)
    items = rs.items_from_manifest(manifest([contribute(world, VICTIM, RKEY, "12" * 32)]))
    asked = []
    monkeypatch.setattr(rs, "_witness_lookup", lambda did: asked.append(did) or world.relay_rev[did])
    rs.check_all(items, workers=1)
    rs.check_all(items, workers=1)
    assert asked == [VICTIM, VICTIM]


# ------------------------------------------- V-04: AppView hints only


@pytest.fixture
def index(tmp_path, monkeypatch):
    monkeypatch.setattr(av, "REQUIRE_VERIFIED_READ", True)
    return av.connect(tmp_path / "a.db")


VURI = f"at://{VICTIM}/org.consentvid.videoV2/{RKEY}"
CURI = f"at://{VICTIM}/org.consentvid.consentV2/{RKEY}"


def _video(sha="55" * 32):
    return {
        "$type": "org.consentvid.videoV2", "title": "t", "contentHash": raw_cid_from_sha256(sha),
        "storage": {"$type": "org.consentvid.videoV2#urlRef", "url": "https://cdn.example.org/v.mp4"},
        "mimeType": "video/mp4", "createdAt": "2026-11-01T00:00:00.000Z",
    }


def _consent(video, did=VICTIM, rkey=RKEY, **kw):
    return {
        "$type": "org.consentvid.consentV2",
        "subject": {"uri": f"at://{did}/org.consentvid.videoV2/{rkey}", "cid": records.compute_cid(video)},
        "modalities": ["video"], "purposes": ["training"], "modelClasses": ["academic"], "compensation": "none",
        "peoplePresent": "only-me", "authorshipAttested": True, "adultAttested": True,
        "createdAt": "2026-11-01T00:00:00.000Z", **kw,
    }


def _event(conn, kind, did=VICTIM, **payload):
    frame = {"$type": "message", "payload": {
        "$type": f"network.bsky.jetstream.subscribeEvents#{kind}", "did": did,
        "witnessedAt": "2026-12-04T10:00:00.000Z", **payload}}
    result = av.handle_event(conn, av.parse_frame(frame))
    conn.commit()
    return result


def _create(conn, coll, record, did=VICTIM, rkey=RKEY, rev=None, cid=None):
    payload = {"operation": "create", "collection": coll, "rkey": rkey, "record": record,
               "cid": cid or records.compute_cid(record)}
    if rev:
        payload["rev"] = rev
    return _event(conn, "commit", did=did, seq=1, **payload)


def _reread(conn, did=VICTIM, rkey=RKEY, video=None, consent=None):
    """What the drain's verified re-read stores (ingest without hint)."""
    video = video or _video()
    consent = consent or _consent(video, did, rkey)
    for coll, rec in (("org.consentvid.videoV2", video), ("org.consentvid.consentV2", consent)):
        uri = f"at://{did}/{coll}/{rkey}"
        assert av.ingest(conn, coll, uri, did, rkey, records.compute_cid(rec), rec) == []
    av.set_account_signals(conn, did, False, False)
    conn.commit()


def _visible(conn):
    return [r["uri"] for r in av.query_consents(conn)]


def test_v04_live_creates_are_hidden_until_a_verified_reread(index):
    video = _video()
    _create(index, "org.consentvid.videoV2", video)
    _create(index, "org.consentvid.consentV2", _consent(video))
    av.set_account_signals(index, VICTIM, False, False)
    index.commit()
    assert _visible(index) == [] and av.pending_dids(index) == [VICTIM]
    _reread(index)
    assert _visible(index) == [CURI]


def test_v04_forged_reactivation_after_a_takedown_stays_hidden(index):
    _reread(index)
    _event(index, "account", seq=3, account={"active": False, "status": "takendown"})
    assert _visible(index) == []
    _event(index, "account", seq=4, account={"active": True})  # forged
    assert _visible(index) == [] and av.pending_dids(index) == [VICTIM]
    av.clear_desync(index, VICTIM, "9999-01-01T00:00:00.000Z")  # a backfill that re-read the repo
    index.commit()
    assert _visible(index) == [CURI]


def test_v04_forged_create_after_a_delete_keeps_the_revocation(index):
    """poc_appview step 4: a withdrawn consent comes back with wider terms."""
    video = _video()
    _reread(index, video=video)
    _event(index, "commit", seq=5, operation="delete", collection="org.consentvid.consentV2", rkey=RKEY)
    assert _visible(index) == [] and [r["uri"] for r in av.revocations(index)] == [CURI]
    forged = _consent(video, modelClasses=["academic", "commercial"])
    op, why = _create(index, "org.consentvid.consentV2", forged)
    assert op == "create" and "after a withdrawal" in why
    assert _visible(index) == [] and [r["uri"] for r in av.revocations(index)] == [CURI]
    row = index.execute("SELECT model_classes, revoked_at FROM consents WHERE uri = ?", (CURI,)).fetchone()
    assert row["revoked_at"] is not None and row["model_classes"] == "[]"
    assert index.execute("SELECT 1 FROM consent_tombstones WHERE uri = ?", (CURI,)).fetchone()


def test_v04_a_cid_that_is_not_a_record_cid_is_refused(index):
    forged = "bafyreiforgedforgedforgedforgedforgedforgedforgedforgedfo"
    op, why = _create(index, "org.consentvid.videoV2", _video(), cid=forged)
    assert op == "invalid" and "not a record CID" in why
    assert index.execute("SELECT COUNT(*) FROM videos").fetchone()[0] == 0


def test_v04_commits_older_than_the_last_applied_rev_are_ignored(index):
    video = _video()
    assert _create(index, "org.consentvid.videoV2", video, rev="3mabcdefghik2")[0] == "create"
    # Same rev (one commit split into several events) still applies.
    assert _create(index, "org.consentvid.consentV2", _consent(video), rev="3mabcdefghik2")[0] == "create"
    replay = {"operation": "delete", "collection": "org.consentvid.consentV2", "rkey": RKEY, "rev": "3mabcdefghij2"}
    assert _event(index, "commit", seq=9, **replay) is None
    assert index.execute("SELECT revoked_at FROM consents WHERE uri = ?", (CURI,)).fetchone()[0] is None


def test_v04_read_verified_keeps_only_records_proven_present(world):
    from types import SimpleNamespace

    world.new_repo(VICTIM)
    contribute(world, VICTIM, RKEY, "56" * 32)
    coll = "org.consentvid.consentV2"
    listed = [
        SimpleNamespace(uri=CURI, cid="bafyforged", value={"forged": True}),
        SimpleNamespace(uri=f"at://{VICTIM}/{coll}/3mabcdefghik2", cid="x", value={}),  # not in the repo
        SimpleNamespace(uri=f"at://{ATTACKER}/{coll}/{RKEY}", cid="y", value={}),  # foreign: passed through
    ]
    out = av.read_verified(VICTIM, coll, listed)
    assert [str(r.uri) for r in out] == [CURI, f"at://{ATTACKER}/{coll}/{RKEY}"]
    assert out[0].cid != "bafyforged" and out[0].value["$type"] == coll


# --------------------------------- V-01 (AppView): hide shared bytes


def test_v01_appview_hides_bytes_registered_by_two_accounts(index):
    _reread(index)
    assert _visible(index) == [CURI]
    _reread(index, did=ATTACKER)  # same bytes, another account
    assert _visible(index) == []


def test_v01_appview_hides_a_twin_once_the_bytes_are_withdrawn(index):
    twin = "3mabcdefghik2"
    _reread(index)
    _reread(index, rkey=twin)
    assert len(_visible(index)) == 2
    _event(index, "commit", seq=5, operation="delete", collection="org.consentvid.consentV2", rkey=RKEY)
    assert _visible(index) == []
    # A re-read that finds the withdrawn consent again undoes its withdrawal.
    _reread(index)
    assert len(_visible(index)) == 2


# ------------------------------------------------ V-05: addresses


@pytest.mark.parametrize(
    "addr",
    ["64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b:1::a00:1", "::127.0.0.1", "::ffff:127.0.0.1",
     "2002:7f00:1::", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "ff0e::1", "224.0.0.1", "233.252.0.1",
     "127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fd00::1"],
)
def test_v05_non_public_addresses(addr):
    assert not records.is_public_address(addr)


def test_v05_public_addresses():
    assert records.is_public_address("93.184.215.14") and records.is_public_address("2606:4700::1")


@pytest.fixture
def answers(monkeypatch):
    """getaddrinfo answers one queued address per call."""
    queue: list[str] = []

    def getaddrinfo(host, port, *a, **k):
        if not queue:
            raise socket.gaierror(socket.EAI_NONAME, "no such host")
        ip = queue.pop(0)
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    records.clear_address_pins()
    yield queue
    records.clear_address_pins()


def test_v05_a_failed_lookup_fails_closed(answers):
    with pytest.raises(OSError):
        records.check_public_host("pds.example.com", resolve=True)


def test_v05_embedded_private_ipv6_is_refused(answers):
    answers.append("64:ff9b::7f00:1")
    with pytest.raises(ValueError, match="non-public"):
        records.check_public_host("pds.example.com", resolve=True)


def _connect_attempts(monkeypatch):
    seen = []

    def connect_tcp(self, host, port, *a, **k):
        seen.append(host)
        raise httpcore.ConnectError("test: not connecting")

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect_tcp)
    return seen


def test_v05_the_connection_goes_to_the_checked_address(answers, monkeypatch):
    """poc_hostcheck (rebinding): the check sees a public address, a second
    lookup would give a private one. The connection uses the first."""
    answers += ["93.184.215.14", "127.0.0.1"]
    seen = _connect_attempts(monkeypatch)
    records.check_public_host("did-web.attacker.example.org", resolve=True)
    client = identity._untrusted_client()
    with pytest.raises(httpx.ConnectError):
        client.get("https://did-web.attacker.example.org/.well-known/did.json")
    assert seen == ["93.184.215.14"] and answers == ["127.0.0.1"]


def test_v05_a_rebound_name_is_refused_at_connect(answers, monkeypatch):
    answers.append("127.0.0.1")  # no earlier check: the connect looks it up itself
    seen = _connect_attempts(monkeypatch)
    with pytest.raises(identity.UnsafeHost):
        identity._untrusted_client().get("https://pds.example.com/xrpc/x")
    assert seen == []
    assert not identity._is_transient_error(identity.UnsafeHost("x"))
    assert rs._fetch_failure("consent", identity.UnsafeHost("x"))[0] == rs.INVALID


def test_v05_untrusted_clients_ignore_proxy_settings(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.org:3128")
    assert identity._untrusted_client().trust_env is False
    assert identity._NoRedirectRequest()._client.trust_env is False
    assert isinstance(identity._untrusted_client()._transport._pool._network_backend, identity._PinnedBackend)


# ---------------------------------------------------- V-06: did:plc


@pytest.fixture
def plc(monkeypatch):
    state = {"body": b"", "status": 200, "urls": []}

    def handler(request):
        state["urls"].append(str(request.url))
        return httpx.Response(state["status"], content=state["body"])

    monkeypatch.setattr(identity, "_http", lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    identity.resolve_identity.cache_clear()
    return state


def test_v06_plc_documents_are_size_capped(plc, monkeypatch):
    """poc_plc: a huge body from plc.directory."""
    monkeypatch.setattr(identity, "MAX_BODY", 1024)
    plc["body"] = b" " * 4096 + b"{}"
    with pytest.raises(identity.ResponseTooLarge):
        identity._resolve_doc(ALICE)
    assert plc["urls"] == [f"https://plc.directory/{ALICE}"]


def test_v06_plc_404_is_a_deleted_did(plc):
    plc["status"] = 404
    with pytest.raises(RepoUnavailable) as e:
        identity._resolve_doc(ALICE)
    assert e.value.status == "deleted"


def test_v06_plc_documents_are_validated(plc):
    import json

    plc["body"] = json.dumps({"id": "did:plc:someoneelseentirely00", "service": []}).encode()
    with pytest.raises(Exception, match="Invalid DID document"):
        identity._resolve_doc(ALICE)


def test_v06_only_the_capped_plc_resolver_is_reachable():
    methods = identity._resolver().did._methods
    assert set(methods) == {"plc"} and isinstance(methods["plc"], identity._CappedPlcResolver)


# ---------------------------------------- V-07: commit malleability


def _signed_commit():
    k = Key()
    did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
    r = Repo(did, k)
    key = "org.consentvid.consentV2/3mabcdefghij2"
    r.put(key, {"$type": "x"})
    root, blocks = r.commit(tid(1_700_000_000_000_000))
    return k, did, key, root, blocks


def _verify_with_commit(commit_raw, k, did, key, root, blocks):
    from consentvid.verify import verify_car

    b = {c: v for c, v in blocks.items() if c != root}
    b[cid(commit_raw)] = commit_raw
    return verify_car(car(cid(commit_raw), b), did=did, signing_key=k.did_key, key=key)


def _malleated(raw):
    """poc_malleable: three byte strings that carry the same signed commit."""
    i = raw.index(b"gversion\x03")
    nonminimal = raw[: i + 8] + b"\x18\x03" + raw[i + 9 :]  # 'version': 3 as a 1-byte uint
    d = libipld.decode_dag_cbor(raw)
    sig = d["sig"]
    pad65 = libipld.encode_dag_cbor({**d, "sig": sig[:32] + b"\x00" + sig[32:]})
    pad104 = libipld.encode_dag_cbor({**d, "sig": sig[:32] + b"\x00" * 40 + sig[32:]})
    return {"non-minimal integer": nonminimal, "65-byte signature": pad65, "104-byte signature": pad104}


def test_v07_the_honest_commit_verifies():
    k, did, key, root, blocks = _signed_commit()
    present, *_ = _verify_with_commit(blocks[root], k, did, key, root, blocks)
    assert present


@pytest.mark.parametrize("variant", ["non-minimal integer", "65-byte signature", "104-byte signature"])
def test_v07_malleated_commits_are_rejected(variant):
    k, did, key, root, blocks = _signed_commit()
    raw = _malleated(blocks[root])[variant]
    with pytest.raises(VerificationError, match=r"canonical|not 64"):
        _verify_with_commit(raw, k, did, key, root, blocks)


def test_v07_non_canonical_mst_nodes_are_rejected():
    from consentvid.verify import _block

    node = libipld.encode_dag_cbor({"e": [], "l": None})
    # The same node with the empty entry list's length as a 1-byte uint:
    # decodes to the same value, but is another block (another CID).
    padded = node.replace(b"\x80", b"\x98\x00")
    assert libipld.decode_dag_cbor(padded) == {"e": [], "l": None}
    with pytest.raises(VerificationError, match="canonical"):
        _block(lambda c: padded, cid(padded), canonical=True)
    assert _block(lambda c: node, cid(node), canonical=True) == {"e": [], "l": None}


# ----------------------------------------------- V-08: per-run caches


def test_v08_check_all_starts_with_empty_identity_caches(monkeypatch):
    from consentvid import verify

    identity._identities.set(ALICE, "stale identity")
    identity._dids.set("alice.example.com", ALICE)
    verify._refreshed.add(ALICE)
    rs.check_all([], workers=1)
    assert identity._identities.get(ALICE) is identity._TTLCache._MISS
    assert identity._dids.get("alice.example.com") is identity._TTLCache._MISS
    assert ALICE not in verify._refreshed


def test_v08_resolve_did_expires_and_does_not_cache_failures(monkeypatch):
    calls = []
    answer = {"alice.example.com": ALICE}
    monkeypatch.setattr(identity, "_resolve_handle", lambda h: calls.append(h) or answer.get(h))
    identity.resolve_did.cache_clear()
    assert identity.resolve_did("alice.example.com") == ALICE
    assert identity.resolve_did("@Alice.example.com") == ALICE
    assert len(calls) == 1
    monkeypatch.setattr(identity, "IDENTITY_TTL", -1)
    identity.resolve_did("alice.example.com")
    assert len(calls) == 2
    with pytest.raises(ConsentVidError):
        identity.resolve_did("bob.example.com")
    answer["bob.example.com"] = ALICE
    assert identity.resolve_did("bob.example.com") == ALICE
    identity.resolve_did.cache_clear()


# --------------------------------------------- V-09: vocabulary


def test_v09_every_known_value_is_a_plain_vocabulary_word():
    from consentvid.lexicons import load_lexicon
    from consentvid.records import CONSENT_NSID, CONSENT_V2_NSID
    from consentvid.validate import _VOCAB_LIST_FIELDS, _VOCAB_STR_FIELDS, VOCAB_VALUE_RE

    for nsid in (CONSENT_NSID, CONSENT_V2_NSID):
        props = load_lexicon(nsid)["defs"]["main"]["record"]["properties"]
        for field in _VOCAB_LIST_FIELDS + _VOCAB_STR_FIELDS:
            spec = props[field].get("items", props[field])
            for value in spec.get("knownValues", []):
                assert VOCAB_VALUE_RE.fullmatch(value), (nsid, field, value)


def test_v09_a_look_alike_purpose_is_invalid(world, monkeypatch):
    """poc_vocab: 'trаining' (Cyrillic a) slipped past the training-denied gate."""
    from consentvid.validate import validate_record

    errors = validate_record("org.consentvid.consentV2", _consent(_video(), purposes=["trаining"]))
    assert any("ASCII word" in e for e in errors)


# ------------------------------------------- V-11: api.check statuses


@pytest.mark.parametrize(
    "error,status",
    [
        (RepoUnavailable(ALICE, "deleted"), rs.REVOKED),
        (RepoUnavailable(ALICE, "deactivated"), rs.UNAVAILABLE),
        (VerificationError("bad signature"), rs.INVALID),
        (ValueError("malformed"), rs.INVALID),
        (OSError("network down"), rs.UNKNOWN),
    ],
)
def test_v11_api_check_classifies_read_failures_like_resync(monkeypatch, error, status):
    from consentvid import api

    def fetch(at):
        raise error

    monkeypatch.setattr(rs, "fetch_verified", fetch)
    res = api.check(f"at://{ALICE}/org.consentvid.consentV2/{K1}")
    assert res.status == status and not res.ok


# ------------------------------- D-2: every read failure is classified


@pytest.mark.parametrize(
    "error,status",
    [
        (OSError("network down"), rs.UNKNOWN),
        (ConsentVidError("PDS repeated a listRecords cursor"), rs.INVALID),
        (identity.ResponseTooLarge("too big"), rs.INVALID),
        (VerificationError("bad proof"), rs.INVALID),
        (RepoUnavailable(VICTIM, "takendown"), rs.UNAVAILABLE),
    ],
)
def test_d2_account_signal_failures_are_classified(world, monkeypatch, error, status):
    world.new_repo(VICTIM)
    items = rs.items_from_manifest(manifest([contribute(world, VICTIM, RKEY, "57" * 32)]))

    def lookup(did):
        raise error

    monkeypatch.setattr(signals, "_lookup", lookup)
    (res,) = rs.check_all(items, workers=1)
    assert res.status == status


def test_d2_read_failure_mapping():
    assert rs.read_failure("x", RepoUnavailable(ALICE, "deleted"))[0] == rs.REVOKED
    assert rs.read_failure("x", httpx.ConnectError("down"))[0] == rs.UNKNOWN
    assert rs.read_failure("x", ConsentVidError("no"))[0] == rs.INVALID


# ------------------------------------------- P-05: AppView residue


def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


def test_p05_withdrawn_content_does_not_stay_in_the_files(tmp_path):
    db = tmp_path / "fx.db"
    conn = av.connect(db)
    assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 1  # FULL
    marker = "MRK_TITLE_my_daughter_at_12_Example_Street"
    video = {**_video(), "title": marker, "description": marker}
    _reread(conn, video=video, consent=_consent(video, rightsBasis="licensed"))
    av.delete_consent(conn, CURI)
    av.delete_video(conn, VURI)
    conn.commit()
    av.checkpoint(conn)
    for f in (db, tmp_path / "fx.db-wal"):
        if f.exists():
            assert marker.encode() not in f.read_bytes(), f
    row = conn.execute("SELECT sort_at, first_seen_at, indexed_at, record FROM consents").fetchone()
    assert tuple(row) == (None, None, "", None)


def test_p05_database_files_are_owner_only(tmp_path):
    old = os.umask(0)
    try:
        conn = av.connect(tmp_path / "a.db")
        _reread(conn)
    finally:
        os.umask(old)
    for name in ("a.db", "a.db-wal", "a.db-shm"):
        assert _mode(tmp_path / name) == 0o600, name


def test_p05_an_old_index_gets_auto_vacuum_and_rescrubbed_rows(tmp_path):
    import sqlite3

    p = tmp_path / "old.db"
    conn = av.connect(p)
    _reread(conn)
    av.delete_consent(conn, CURI)
    conn.execute("UPDATE consents SET sort_at = '2026-11-01T00:00:00.000Z', indexed_at = 'x'")  # an old scrub
    conn.commit()
    conn.execute("PRAGMA auto_vacuum = NONE")
    conn.execute("VACUUM")
    conn.close()
    assert sqlite3.connect(p).execute("PRAGMA auto_vacuum").fetchone()[0] == 0
    conn = av.connect(p)
    assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 1
    assert tuple(conn.execute("SELECT sort_at, indexed_at FROM consents").fetchone()) == (None, "")


# ---------------------------------------- P-19.3: resume log is private


def test_p19_resume_log_is_owner_only(tmp_path):
    from consentvid import api

    log = tmp_path / "resume.jsonl"
    old = os.umask(0)
    try:
        api._append_resume_log(log, api.BulkResult(key="/home/me/private/IMG_1234.MOV", status="failed"), None)
    finally:
        os.umask(old)
    assert _mode(log) == 0o600
    log.chmod(0o644)  # written by an older version
    api._append_resume_log(log, api.BulkResult(key="k", status="failed"), None)
    assert _mode(log) == 0o600 and len(log.read_text().splitlines()) == 2


def test_p03_resync_drops_a_handle_from_the_old_default_name():
    from consentvid import resync

    assert resync._HANDLE_NAME_RE.match("consentvid-alice-example-com-2026-11-01")
    out = resync._rebuilt({"name": "consentvid-alice-example-com-2026-11-01", "version": "1.0.0"}, [])
    assert out["name"] == "consentvid-2026-11-01"
    assert "alice" not in out["citeAs"]
    assert resync._rebuilt({"name": "my lab set", "version": "1.0.0"}, [])["name"] == "my lab set"
