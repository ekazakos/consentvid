"""Real signed atproto repos for tests (from the 2026-12 security audit's
proof-of-concept harness): a canonical MST (fanout 4), p256 low-S signed v3
commits and CAR v1 files, built independently of consentvid. ``World`` wires
a set of such repos into consentvid's real verification code, replacing only
the identity lookup, the PDS client and the relay answers."""

from __future__ import annotations

import hashlib
import time
from types import SimpleNamespace

import libipld
from atproto_crypto.consts import P256_JWT_ALG
from atproto_crypto.did import format_did_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PFX = b"\x01\x71\x12\x20"
_ALPHABET = "234567abcdefghijklmnopqrstuvwxyz"


def cid(raw: bytes) -> bytes:
    return PFX + hashlib.sha256(raw).digest()


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _layer(key: bytes) -> int:
    z = 0
    for byte in hashlib.sha256(key).digest():
        if byte:
            z += 8 - byte.bit_length()
            break
        z += 8
    return z // 2


def tid(us: int, clock: int = 0) -> str:
    v = (us << 10) | clock
    out = []
    for _ in range(13):
        out.append(_ALPHABET[v & 31])
        v >>= 5
    return "".join(reversed(out))


class Key:
    def __init__(self):
        self.priv = ec.generate_private_key(ec.SECP256R1())
        pub = self.priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
        self.did_key = format_did_key(P256_JWT_ALG, pub)

    def sign(self, data: bytes) -> bytes:
        r, s = decode_dss_signature(self.priv.sign(data, ec.ECDSA(SHA256())))
        if s > P256_N // 2:
            s = P256_N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class Repo:
    """Records (path -> raw DAG-CBOR bytes); builds signed commits."""

    def __init__(self, did: str, key: Key):
        self.did, self.key = did, key
        self.records: dict[bytes, bytes] = {}

    def put(self, path: str, value: dict) -> str:
        raw = libipld.encode_dag_cbor(value)
        self.records[path.encode()] = raw
        return libipld.encode_cid(cid(raw))

    def delete(self, path: str) -> None:
        self.records.pop(path.encode(), None)

    def _build(self, items, lyr, blocks):
        if not items:
            return None
        parts, buf = [], []
        for k, v in items:
            if _layer(k) == lyr:
                parts.append(buf)
                parts.append((k, v))
                buf = []
            else:
                buf.append((k, v))
        parts.append(buf)
        subs, ents = parts[0::2], parts[1::2]
        left = self._build(subs[0], lyr - 1, blocks) if subs[0] else None
        entries, prev = [], b""
        for (k, v), sub in zip(ents, subs[1:], strict=True):
            p = 0
            while p < min(len(prev), len(k)) and prev[p] == k[p]:
                p += 1
            entries.append({"p": p, "k": k[p:], "v": v, "t": self._build(sub, lyr - 1, blocks) if sub else None})
            prev = k
        raw = libipld.encode_dag_cbor({"l": left, "e": entries})
        c = cid(raw)
        blocks[c] = raw
        return c

    def commit(self, rev: str):
        """(commit CID, blocks): every MST node, record and the commit."""
        blocks: dict[bytes, bytes] = {}
        items = sorted((k, cid(raw)) for k, raw in self.records.items())
        for raw in self.records.values():
            blocks[cid(raw)] = raw
        if items:
            root = self._build(items, max(_layer(k) for k, _ in items), blocks)
        else:
            raw = libipld.encode_dag_cbor({"l": None, "e": []})
            root = cid(raw)
            blocks[root] = raw
        unsigned = {"did": self.did, "version": 3, "data": root, "rev": rev, "prev": None}
        raw = libipld.encode_dag_cbor({**unsigned, "sig": self.key.sign(libipld.encode_dag_cbor(unsigned))})
        cc = cid(raw)
        blocks[cc] = raw
        return cc, blocks


def car(root: bytes, blocks: dict[bytes, bytes]) -> bytes:
    h = libipld.encode_dag_cbor({"version": 1, "roots": [root]})
    out = _varint(len(h)) + h
    for c, raw in blocks.items():
        out += _varint(len(c) + len(raw)) + c + raw
    return out


class World:
    """Repos served by a fake PDS (the whole repo in every getRecord CAR),
    with a relay whose witness is each repo's newest commit."""

    def __init__(self, monkeypatch):
        self.monkeypatch = monkeypatch
        self.repos: dict[str, Repo] = {}
        self.head: dict[str, tuple] = {}
        self.serve: dict[str, tuple] = {}  # what the PDS serves instead of the head (a rollback)
        self.down: dict[str, Exception] = {}
        self.relay_rev: dict[str, str | None] = {}
        self.keys: dict[str, str] = {}
        self.clock = time.time_ns() // 1000 - 10_000_000

    def new_repo(self, did: str) -> Repo:
        k = Key()
        self.repos[did] = Repo(did, k)
        self.keys[did] = k.did_key
        self.commit(did)
        return self.repos[did]

    def commit(self, did: str):
        self.clock += 1000
        self.head[did] = self.repos[did].commit(tid(self.clock))
        self.relay_rev[did] = tid(self.clock)
        return self.head[did]

    def _client(self):
        world = self

        class Sync:
            def get_record(self, p):
                did = p["did"]
                if did in world.down:
                    raise world.down[did]
                root, blocks = world.serve.get(did) or world.head[did]
                return car(root, blocks)

        return SimpleNamespace(com=SimpleNamespace(atproto=SimpleNamespace(sync=Sync())))

    def install(self) -> World:
        import consentvid.resync as rs
        import consentvid.signals as signals
        import consentvid.verify as vf
        from consentvid.identity import Identity

        mp = self.monkeypatch
        mp.setattr(vf, "resolve_identity", lambda did: Identity(did, "https://pds.example.com", self.keys[did]))
        mp.setattr(vf, "client_for", lambda pds: self._client())
        mp.setattr(vf, "invalidate_identity", lambda did: None)
        mp.setattr(rs, "_witness_lookup", self.relay_rev.get)
        mp.setattr(rs, "_relay_lookup", lambda did: (True, None))
        mp.setattr(signals, "_lookup", lambda did: signals.AccountSignals())
        return self


def video_v2(sha_hex: str, url: str = "https://cdn.example.org/v.mp4") -> dict:
    from consentvid.records import raw_cid_from_sha256

    return {
        "$type": "org.consentvid.videoV2",
        "title": "clip",
        "contentHash": raw_cid_from_sha256(sha_hex),
        "storage": {"$type": "org.consentvid.videoV2#urlRef", "url": url},
        "mimeType": "video/mp4",
        "createdAt": "2026-11-01T00:00:00.000Z",
    }


def consent_v2(video_uri: str, video_cid: str, **kw) -> dict:
    return {
        "$type": "org.consentvid.consentV2",
        "subject": {"uri": video_uri, "cid": video_cid},
        "modalities": ["video"],
        "purposes": ["training"],
        "modelClasses": ["academic"],
        "compensation": "none",
        "peoplePresent": "only-me",
        "authorshipAttested": True,
        "adultAttested": True,
        "createdAt": "2026-11-01T00:00:00.000Z",
        **kw,
    }


def contribute(world: World, did: str, rkey: str, sha_hex: str, url: str = "https://cdn.example.org/v.mp4"):
    """A V2 video and its consent in one commit; returns the export Clip."""
    from consentvid.croissant import Clip
    from consentvid.versions import consent_view, video_view

    r = world.repos[did]
    vuri = f"at://{did}/org.consentvid.videoV2/{rkey}"
    vrec = video_v2(sha_hex, url)
    vcid = r.put(f"org.consentvid.videoV2/{rkey}", vrec)
    crec = consent_v2(vuri, vcid)
    ccid = r.put(f"org.consentvid.consentV2/{rkey}", crec)
    world.commit(did)
    return Clip(
        f"at://{did}/org.consentvid.consentV2/{rkey}", ccid, consent_view("org.consentvid.consentV2", crec),
        vuri, vcid, video_view("org.consentvid.videoV2", vrec, did), did,
    )


def manifest(clips) -> dict:
    from consentvid.croissant import build_manifest

    m, skipped = build_manifest(clips, name="test")
    assert not skipped
    return m
