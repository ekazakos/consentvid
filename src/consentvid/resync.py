"""Consumer-side re-sync: is every clip in a dataset still consented to?

For each clip we verify, against the contributor's own repository and with
signature + Merkle proofs (see :mod:`consentvid.verify`):

* the consent receipt still exists and is byte-identical to the version the
  manifest was built from (same CID), is valid, and hasn't expired;
* every field the manifest states about the consent (terms, attestations,
  people present, provenance, dates) equals the signed record;
* the video record it references still exists, is the version the consent was
  given for, and still commits to the bytes and URL listed in the manifest;
* optionally, that the authorship attestation meets a provenance bar.

The manifest is untrusted input. Its shape is pinned (no duplicate JSON keys,
exact JSON-LD context, ConsentVid's licence URL, exact top-level and
FileObject keys, canonical @ids, encodingFormat derived from the signed
record, every distribution entry accounted for), so a Croissant loader cannot
see a file that resync did not check, and ``--write`` builds a fresh manifest
from the verified records alone.

A video has at most one consent: the consent's record key must equal the
video's (the sidecar rule, enforced by validate_in_repo), so the PDS itself
refuses a second one. A manifest entry whose consent is not keyed to its video
is INVALID; rewriting the consent changes its CID, which is reported as
MODIFIED from the MST-proven record, so no unverified listing is consulted.

Layered moderation: a relay can take an account down while its own PDS keeps
serving signed records. So after the PDS verifies a consent, the relay's
com.atproto.sync.getRepoStatus is asked too (once per DID per process; relay
from $CONSENTVID_RELAY, default relay1.us-east.bsky.network). An inactive
account status (takendown, suspended, deactivated, deleted, or one we don't
know) makes the clip UNAVAILABLE; the relay's own processing statuses
(throttled, host-throttled, desynchronized: appview.RELAY_OPERATIONAL_STATUSES)
do not, and only add a note. RepoNotFound or a network error tells us nothing
and keeps the PDS verdict. When the PDS itself can't be read (5xx, network),
an inactive account status from the relay turns UNKNOWN into UNAVAILABLE
(never REVOKED). ``relay_status=False`` (CLI ``--no-relay-status``) skips
the relay for offline use.

Both record versions are read (org.consentvid.video/consent and
videoV2/consentV2); a consent only ever binds a video of its own version.

Account signals (consentvid.signals): a consent from an account that
labels itself a bot is BOT_ACCOUNT, and one granting 'training' while the
same account's community.lexicon.preference.ai denies training is
CONFLICTING_PREFERENCE. Both are dropped; a failed lookup is UNKNOWN.

Self-labels: a V2 video carrying a sensitive self-label (porn, sexual,
nudity, graphic-media) is LABELED and dropped, unless ``include_labeled``.

Rollback witness: before reading a repo, the relay's
com.atproto.sync.getLatestCommit names the newest revision it has seen. A
PDS whose signed commit is older than that served a rolled-back (or stale)
repo, which could resurrect a withdrawn consent: STALE, dropped. The relay
is asked first, so a commit made between the two reads can't cause a false
alarm. Rollback detection depends on that witness: a clip whose relay names
no revision is UNKNOWN (dropped under --strict) unless ``rollback_check``
is False, which only adds a note; with ``relay_status=False`` it is not
checked at all (a note says so). The witness is cached for one run only
(check_all and api.check start with reset_caches). Separately, verify
refuses commits whose rev is more than five minutes in the future. Every
proven read about the clip is compared with the witness: consent, video,
the Bluesky post behind a ``bsky`` video, and the account-signal reads.

Time budgets (R2V-01): a contributor's own PDS decides how many reads a clip
needs and how long each takes, so each clip is checked within
identity.CLIP_BUDGET_S of wall clock, and each account's reads within an
allowance for the run that grows with its number of clips. Past either the
clip is UNKNOWN (dropped under --strict); an account that spent its
allowance gets UNKNOWN for its later clips at once. check_all gives a free
worker a clip of the account with the fewest clips in flight, and a clip
waiting for another
clip's lookup of the same account waits no longer than its own budget, so a
slow account can't hold up the others.

Revocation by bytes: consent is about a video, and the same bytes can be
registered twice (by a copier under another account, or twice by one
contributor). check_all drops every entry of a sha256 that is listed under
more than one account or that is withdrawn (revoked, expired, modified,
invalid) in any entry: DISPUTED_BYTES. Only the entries of the manifest
being checked are compared.

UNKNOWN ("couldn't check": network trouble) is only ever given to an entry
that passes offline_problem (a 64-hex sha256, a video encodingFormat, a
plain public https contentUrl that no Croissant loader special-cases), so
whatever --lenient keeps is at least inert for a loader. Its consent may
still have been withdrawn: quarantine_manifest keeps such entries apart.

Dispute list (consentvid.disputes): check_all(disputes=...) makes a clip
whose content hash, video or consent URI, or contributor DID is listed
DISPUTED (dropped), whatever else it is. Entries the manifest itself names
as listed are not read at all; the verified video URI is matched too. The
match is offline. A DISPUTED entry withdraws its bytes (dispute_shared_bytes).
A clip listed by record address withdraws its bytes too when it is not in
the manifest (R3V-01): each listed video or consent URI in the repo of an
entry that is still valid is read with proofs, and an entry with the same
sha256 becomes DISPUTED_BYTES (dispute_listed_records). If such a read
fails, that account's valid entries become UNKNOWN. A listed record that
no longer exists names no bytes; the maintainer lists the content hash
too, so that copies stay out.

Expiry is judged against the local clock when resync runs: a clip that
expires later, during training, is not caught by this run.

No login is needed: everything read here is public.
"""

from __future__ import annotations

import collections
import contextlib
import os
import re
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, fields
from datetime import datetime
from urllib.parse import urlsplit

from consentvid.croissant import (
    CROISSANT_CONTEXT,
    LEGACY_CONTEXTS,
    LEGACY_ENCODING_FORMAT,
    LEGACY_LICENSE_URL,
    LICENSE_URL,
    Clip,
    _file_object,
    build_manifest,
)
from consentvid.errors import ConsentVidError, RepoUnavailable, VerificationError
from consentvid.records import (
    CONSENT_NSIDS,
    VIDEO_FOR_CONSENT,
    VIDEO_MIME_TYPES,
    check_public_host,
    https_url_error,
    is_expired,
    is_ipfs_cid,
    is_tid,
    normalize_dt,
    parse_at_uri,
    url_host_port_error,
)
from consentvid.storage import public_url
from consentvid.validate import validate_in_repo
from consentvid.verify import fetch_verified
from consentvid.versions import BSKY_KIND, PDS_KIND, consent_view, video_view
from consentvid.vocab import PROVENANCE_ORDER, SENSITIVE_SELF_LABELS

VALID = "valid"
REVOKED = "revoked"  # consent or video deleted / account deleted
EXPIRED = "expired"
MODIFIED = "modified"  # record rewritten since the manifest was built
INVALID = "invalid"  # fails validation or proof verification
UNATTESTED = "unattested"  # below the requested provenance bar
UNAVAILABLE = "unavailable"  # account deactivated / taken down / suspended
UNBOUND = "unbound"  # consent stands, but this file isn't bound to it (C2PA input)
UNKNOWN = "unknown"  # network error: couldn't check
BOT_ACCOUNT = "bot-account"  # the account labels itself a bot
CONFLICTING_PREFERENCE = "conflicting-preference"  # its AI-usage preference denies training
LABELED = "labeled"  # the video carries a sensitive self-label
STALE = "stale"  # the PDS served an older repo revision than the relay has seen
DISPUTED_BYTES = "disputed-bytes"  # the same bytes are withdrawn, or registered by another account
DISPUTED = "disputed"  # listed on the project's dispute list (consentvid.disputes)

STATUSES = (
    VALID, REVOKED, EXPIRED, MODIFIED, INVALID, UNATTESTED, UNAVAILABLE, UNBOUND,
    BOT_ACCOUNT, CONFLICTING_PREFERENCE, LABELED, STALE, DISPUTED, DISPUTED_BYTES, UNKNOWN,
)
DROP_STATUSES = (
    REVOKED, EXPIRED, MODIFIED, INVALID, UNATTESTED, UNAVAILABLE, UNBOUND,
    BOT_ACCOUNT, CONFLICTING_PREFERENCE, LABELED, STALE, DISPUTED, DISPUTED_BYTES,
)


# Receipt fields that grant permissions. Always compared with the verified
# record (absent == empty), so editing a manifest can never widen a clip.
_TERM_FIELDS = ("purposes", "modelClasses", "modalities")
# Every key a manifest receipt may carry. Any other key is a modification.
_RECEIPT_KEYS = (
    "atUri",
    "cid",
    "videoCid",
    "purposes",
    "modelClasses",
    "modalities",
    "compensation",
    "revocable",
    "authorshipAttested",
    "rightsBasis",
    "captureProvenance",
    "peoplePresent",
    "adultAttested",
    "expiresAt",
    "createdAt",
)
_DT_FIELDS = ("expiresAt", "createdAt")
# Every key a manifest FileObject may carry. Anything else (md5, sc:contentUrl,
# https://schema.org/contentUrl, sameAs, containedIn, ...) could make a
# Croissant loader fetch or check different bytes than resync verified.
_FO_KEYS = frozenset(
    {
        "@type",
        "@id",
        "name",
        "description",
        "contentUrl",
        "encodingFormat",
        "sha256",
        "cv:atUri",
        "cv:videoCid",
        "cv:storageKind",
        "cv:contributor",
        "cv:consentReceipt",
        "cr:atUri",
        "cr:consentReceipt",
        "cr:storageKind",  # legacy (pre-cv:) manifests
    }
)
_FO_STR_KEYS = (
    "@id",
    "name",
    "description",
    "contentUrl",
    "encodingFormat",
    "sha256",
    "cv:atUri",
    "cv:videoCid",
    "cv:storageKind",
    "cv:contributor",
    "cr:atUri",
    "cr:storageKind",
)
# Top-level keys the exporter writes (plus rai:*). Anything else, e.g.
# 'sc:distribution', 'https://schema.org/distribution', '@graph' or
# '@included', is a side channel for FileObjects resync would never see.
_TOP_KEYS = frozenset(
    {
        "@context",
        "@type",
        "name",
        "description",
        "conformsTo",
        "version",
        "datePublished",
        "isLiveDataset",
        "license",
        "url",
        "citeAs",
        "creator",
        "distribution",
        "recordSet",
    }
)
_TOP_STR_KEYS = ("name", "description", "conformsTo", "version", "datePublished", "license", "url", "citeAs")
_C2PA_ONLY_KEYS = frozenset({"consentUri", "consentCid", "videoUri", "videoCid", "contentHash", "contributor", "revocationNote"})


@dataclass
class Item:
    id: str | None
    name: str | None
    consent_uri: str | None
    consent_cid: str | None = None  # CID recorded at export time
    expires_at: str | None = None  # manifest copy (checked offline first)
    sha256: str | None = None  # manifest copy of the content hash
    receipt: dict | None = None  # the manifest's whole consent receipt
    video_uri: str | None = None  # manifest's claimed video
    video_cid: str | None = None  # manifest's claimed video version
    content_url: str | None = None  # where the manifest says the bytes are
    c2pa_state: str | None = None  # validation state when read from a C2PA file
    contributor: str | None = None  # manifest's cv:contributor
    storage_kind: str | None = None  # manifest's cv:storageKind
    encoding_format: str | None = None  # manifest's encodingFormat
    legacy: bool = False  # entry written by the pre-cv: exporter (cr:atUri)
    problem: str | None = None  # malformed entry: always INVALID


@dataclass
class Result:
    id: str | None
    name: str | None
    consentUri: str | None
    status: str
    reason: str = ""
    verified: bool = False  # outcome backed by a cryptographic proof
    videoUri: str | None = None
    captureProvenance: str | None = None
    # The verified records behind a VALID result, used to rebuild the
    # manifest entry on --write. Never serialised.
    _verified: Clip | None = field(default=None, repr=False, compare=False)

    def as_dict(self) -> dict:
        return {f.name: getattr(self, f.name) for f in fields(self) if not f.name.startswith("_")}


def _terms(d: dict) -> dict:
    """The permission fields of a consent record (or receipt)."""
    return {k: d.get(k) for k in (*_TERM_FIELDS, "expiresAt")}


def receipt_from_consent(c: dict, consent_uri: str | None = None, consent_cid: str | None = None) -> dict:
    """The receipt a fresh export writes for consent ``c``."""
    return {
        "atUri": consent_uri,
        "cid": consent_cid,
        "videoCid": c.get("videoCid"),
        "purposes": c.get("purposes", []),
        "modelClasses": c.get("modelClasses", []),
        "modalities": c.get("modalities", []),
        "compensation": c.get("compensation"),
        "revocable": c.get("revocable"),
        "authorshipAttested": c.get("authorshipAttested"),
        "rightsBasis": c.get("rightsBasis"),
        "captureProvenance": c.get("captureProvenance", "unverified"),
        "peoplePresent": c.get("peoplePresent"),
        "adultAttested": c.get("adultAttested"),
        "expiresAt": c.get("expiresAt"),
        "createdAt": c.get("createdAt"),
    }


# ------------------------------------------------------------- manifest ----


class _DuplicateKey(ValueError):
    pass


def _no_dup(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _DuplicateKey(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_constant(name):
    raise ValueError(f"non-standard JSON constant {name}")


def load_manifest_json(text):
    """Parse manifest JSON (str or bytes), refusing duplicate object keys at
    any depth: readers disagree on which copy wins (Python: last, streaming
    and first-wins readers: first), so a duplicate lets two programs see two
    different manifests. Raises ConsentVidError for duplicates and nesting
    too deep, ValueError for anything that is not JSON at all."""
    import json

    try:
        return json.loads(text, object_pairs_hook=_no_dup, parse_constant=_no_constant)
    except _DuplicateKey as e:
        raise ConsentVidError(f"manifest has a {e}: refusing to check it") from None
    except RecursionError:
        raise ConsentVidError("manifest is nested too deeply") from None


def validate_manifest_shape(manifest) -> None:
    """Reject manifests whose JSON-LD could carry FileObjects (or re-mapped
    keys) that resync does not see. Raises ConsentVidError."""
    if not isinstance(manifest, dict):
        raise ConsentVidError("manifest must be a JSON object")
    ctx = manifest.get("@context")
    if ctx != CROISSANT_CONTEXT and ctx not in LEGACY_CONTEXTS:
        raise ConsentVidError(
            "manifest @context is not the ConsentVid Croissant context: a modified context can "
            "re-map keys so loaders read different data than resync checks. Re-export it."
        )
    extra = sorted(k for k in manifest if k not in _TOP_KEYS and not k.startswith("rai:"))
    if extra:
        raise ConsentVidError(f"manifest has unexpected top-level key(s) {extra}; refusing to check it")
    if manifest.get("@type") != "sc:Dataset":
        raise ConsentVidError("manifest @type must be 'sc:Dataset'")
    for k in _TOP_STR_KEYS:
        if k in manifest and not isinstance(manifest[k], str):
            raise ConsentVidError(f"manifest {k} must be a string")
    licenses = (LICENSE_URL, LEGACY_LICENSE_URL) if ctx in LEGACY_CONTEXTS else (LICENSE_URL,)
    if manifest.get("license") not in licenses:
        raise ConsentVidError(
            f"manifest license must be {LICENSE_URL} (per-clip consent receipts govern use); "
            f"got {manifest.get('license')!r}. Refusing a manifest that claims a blanket licence."
        )
    if "isLiveDataset" in manifest and not isinstance(manifest["isLiveDataset"], bool):
        raise ConsentVidError("manifest isLiveDataset must be a boolean")
    for k, v in manifest.items():
        if k.startswith("rai:") and not (
            isinstance(v, str) or (isinstance(v, list) and all(isinstance(x, str) for x in v))
        ):
            raise ConsentVidError(f"manifest {k} must be a string or a list of strings")
    creators = manifest.get("creator", [])
    creators = [creators] if isinstance(creators, dict) else creators  # legacy: one object
    if not isinstance(creators, list) or not all(
        isinstance(p, dict)
        and set(p) <= {"@type", "name", "identifier", "sameAs"}
        and p.get("@type", "sc:Person") == "sc:Person"
        and all(isinstance(x, str) for x in p.values())
        for p in creators
    ):
        raise ConsentVidError("manifest creator must be a list of sc:Person {name, identifier, sameAs}")
    if manifest.get("recordSet", []) != []:
        raise ConsentVidError("manifest recordSet must be empty (ConsentVid manifests define none)")
    if not isinstance(manifest.get("distribution"), list):
        raise ConsentVidError("manifest distribution must be a list")
    # The @context decides which licence is acceptable, so it must also decide
    # the entry format: a current manifest relabelled with the legacy context
    # could otherwise claim the legacy dataset-wide CC-BY licence (R3-03).
    _LEGACY_KEYS, _CURRENT_KEYS = ("cr:atUri", "cr:consentReceipt"), ("cv:atUri", "cv:consentReceipt")
    for fo in manifest["distribution"]:
        if not isinstance(fo, dict):
            continue  # reported per entry (INVALID)
        is_legacy = all(k in fo for k in _LEGACY_KEYS) and not any(k in fo for k in _CURRENT_KEYS)
        if ctx in LEGACY_CONTEXTS and not is_legacy:
            raise ConsentVidError("legacy @context with current-format entries; re-export the manifest")
        if ctx == CROISSANT_CONTEXT and any(k in fo for k in _LEGACY_KEYS):
            raise ConsentVidError("current @context with legacy-format (cr:atUri) entries; re-export the manifest")


def _distribution_ids(distribution: list) -> tuple[set, set]:
    """(all string @ids, @ids that occur more than once)."""
    seen, dup = set(), set()
    for fo in distribution:
        i = fo.get("@id") if isinstance(fo, dict) else None
        if isinstance(i, str):
            (dup if i in seen else seen).add(i)
    return seen, dup


def _entry_problem(fo, duplicate_ids: set) -> str | None:
    if not isinstance(fo, dict):
        return f"distribution entry is a {type(fo).__name__}, not a FileObject"
    t = fo.get("@type")
    if t != "cr:FileObject":
        return f"unsupported distribution entry @type {t!r} (only 'cr:FileObject')"
    i = fo.get("@id")
    if not isinstance(i, str) or not i:
        return "distribution entry has no string @id"
    if i in duplicate_ids:
        return f"duplicate @id {i!r} in distribution"
    for key in fo:
        if key not in _FO_KEYS:
            return f"unexpected field {key!r}"
    if "cv:consentReceipt" in fo and "cr:consentReceipt" in fo:
        return "both cv:consentReceipt and cr:consentReceipt"
    if "cv:atUri" in fo and "cr:atUri" in fo:
        return "both cv:atUri and cr:atUri"
    for key in _FO_STR_KEYS:
        if key in fo and not isinstance(fo[key], str) and not (key == "cv:storageKind" and fo[key] is None):
            return f"{key} must be a string"
    receipt = fo.get("cv:consentReceipt", fo.get("cr:consentReceipt"))
    if not isinstance(receipt, dict):
        return "no consent receipt object"
    if i not in _canonical_ids(fo, receipt):
        # JSON-LD resolves relative @ids against the document base, so 'x' and
        # './x' would be one node to RDF tools and Croissant loaders but two
        # clips here. Only the exporter's own spelling is accepted.
        return f"non-canonical @id {i!r} (expected <contributor DID>/<video record key>)"
    return None


def _canonical_ids(fo: dict, receipt: dict) -> set[str]:
    """The @id spellings the exporter would have written for this entry."""
    try:
        consent_at = parse_consent_uri(receipt.get("atUri"))
        video_uri = fo.get("cv:atUri", fo.get("cr:atUri"))
        did, rkey = consent_at.did, parse_at_uri(video_uri, VIDEO_FOR_CONSENT[consent_at.collection]).rkey
    except (ValueError, TypeError):
        return set()
    ids = {f"{did}/{rkey}"}
    if "cr:atUri" in fo:  # pre-cv: exporter (3fc54ea..533c2a3)
        ids.add(f"video-{rkey}")
    return ids


def parse_consent_uri(uri):
    """Parse the AT-URI of a consent of either version. Raises ValueError."""
    at = parse_at_uri(uri if isinstance(uri, str) else "")
    if at.collection not in CONSENT_NSIDS:
        raise ValueError(f"expected a {' or '.join(CONSENT_NSIDS)} record, got {at.collection}: {uri}")
    return at


def items_from_manifest(manifest: dict) -> list[Item]:
    """One Item per distribution entry, malformed ones included (they come
    back INVALID). Raises ConsentVidError if the manifest's shape is off."""
    validate_manifest_shape(manifest)
    distribution = manifest["distribution"]
    _, dup = _distribution_ids(distribution)
    items = []
    for fo in distribution:
        problem = _entry_problem(fo, dup)
        d = fo if isinstance(fo, dict) else {}

        def s(k, d=d):
            return d.get(k) if isinstance(d.get(k), str) else None
        r = d.get("cv:consentReceipt", d.get("cr:consentReceipt"))
        r = r if isinstance(r, dict) else {}
        items.append(
            Item(
                id=s("@id"),
                name=s("name"),
                consent_uri=r.get("atUri") if isinstance(r.get("atUri"), str) else None,
                consent_cid=r.get("cid") if isinstance(r.get("cid"), str) else None,
                expires_at=r.get("expiresAt") if isinstance(r.get("expiresAt"), str) else None,
                sha256=s("sha256") or None,
                receipt=dict(r),
                video_uri=s("cv:atUri") or s("cr:atUri"),
                video_cid=s("cv:videoCid"),
                content_url=s("contentUrl"),
                contributor=s("cv:contributor"),
                storage_kind=s("cv:storageKind") or s("cr:storageKind"),
                encoding_format=s("encodingFormat"),
                legacy="cr:atUri" in d,
                problem=problem,
            )
        )
    return items


def item_from_c2pa(receipt: dict, name: str, state: str | None) -> Item:
    if not isinstance(receipt, dict):
        return Item(id=name, name=name, consent_uri=None, c2pa_state=state or "unknown",
                    problem="C2PA consent assertion is not an object")
    problem = None
    extra = sorted(k for k in receipt if k not in _C2PA_ONLY_KEYS and k not in _RECEIPT_KEYS)
    if extra:
        problem = f"unexpected C2PA receipt field {extra[0]!r}"

    def s(k):
        return receipt.get(k) if isinstance(receipt.get(k), str) else None

    for k in ("consentUri", "consentCid", "videoUri", "videoCid", "contentHash"):
        if k in receipt and receipt[k] is not None and not isinstance(receipt[k], str):
            problem = problem or f"C2PA receipt {k} must be a string"
    contributor = receipt.get("contributor")
    did = contributor.get("did") if isinstance(contributor, dict) else None
    # Map onto the manifest receipt shape so both inputs get the same checks.
    mapped = {k: v for k, v in receipt.items() if k in _RECEIPT_KEYS and k not in ("atUri", "cid", "videoCid")}
    mapped["atUri"], mapped["cid"] = s("consentUri"), s("consentCid")
    return Item(
        id=name,
        name=name,
        consent_uri=s("consentUri"),
        consent_cid=s("consentCid"),
        expires_at=s("expiresAt"),
        sha256=(s("contentHash") or "").removeprefix("sha256-") or None,
        receipt=mapped,
        video_uri=s("videoUri"),
        video_cid=s("videoCid"),
        contributor=did if isinstance(did, str) else None,
        c2pa_state=state or "unknown",
        problem=problem,
    )


# ------------------------------------------------------------ comparison ---


def _receipt_shape_error(receipt: dict) -> tuple[str, str] | None:
    """(status, reason) if the receipt can't even be compared, else None."""
    for k in receipt:
        if k not in _RECEIPT_KEYS:
            return MODIFIED, f"unexpected receipt field {k!r}"
    for k in _TERM_FIELDS:
        v = receipt.get(k)
        if v is not None and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
            return INVALID, f"receipt {k} must be a list of strings"
    for k in (*_DT_FIELDS, "atUri", "cid", "videoCid", "compensation", "rightsBasis",
              "captureProvenance", "peoplePresent"):
        v = receipt.get(k)
        if v is not None and not isinstance(v, str):
            return INVALID, f"receipt {k} must be a string"
    for k in ("revocable", "authorshipAttested", "adultAttested"):
        v = receipt.get(k)
        if v is not None and not isinstance(v, bool):
            return INVALID, f"receipt {k} must be a boolean"
    return None


def _receipt_mismatch(receipt: dict, c: dict) -> str | None:
    """Name of the first receipt field that disagrees with the verified
    consent record ``c``, else None. The permission fields are always
    compared (absent == empty); other fields only when the receipt states
    them (legacy receipts omit some)."""
    for k in _TERM_FIELDS:
        if set(receipt.get(k) or []) != set(c.get(k) or []):
            return k
    if normalize_dt(receipt.get("expiresAt")) != normalize_dt(c.get("expiresAt")):
        return "expiresAt"
    if receipt.get("expiresAt") is not None and normalize_dt(receipt["expiresAt"]) is None:
        return "expiresAt"
    for k, claimed in receipt.items():
        if k in ("atUri", "cid", "expiresAt", *_TERM_FIELDS):
            continue
        if k == "createdAt":
            if normalize_dt(claimed) != normalize_dt(c.get(k)) or (claimed is not None and normalize_dt(claimed) is None):
                return k
        elif k == "captureProvenance":
            if claimed != c.get(k, "unverified"):
                return k
        elif claimed != c.get(k):
            return k
    return None


_LOADER_SPECIAL_HOSTS = ("github.com", "gitlab.com", "huggingface.co")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
# encodingFormat values an entry that couldn't be checked may carry: what
# the exporter writes (a video type, or octet-stream when the record names
# none). Loaders act on others ('git+https' -> git clone, no hash check).
_OFFLINE_FORMATS = VIDEO_MIME_TYPES | {"application/octet-stream"}


def offline_problem(
    sha256: str | None, content_url: str | None, encoding_format: str | None, *, legacy: bool = False,
    c2pa: bool = False,
) -> str | None:
    """Why an entry fails the checks that need no network, or None. They
    guard entries kept without verification (--lenient): such an entry was
    never compared with a signed record, so it must at least be inert for
    a Croissant loader. ``c2pa``: a C2PA input (no URL or format)."""
    if not isinstance(sha256, str) or not _SHA256_HEX_RE.fullmatch(sha256):
        return "sha256 must be 64 lowercase hex characters"
    if c2pa:
        return None
    formats = _OFFLINE_FORMATS | ({LEGACY_ENCODING_FORMAT} if legacy else set())
    if encoding_format not in formats:
        return f"encodingFormat {str(encoding_format)[:40]!r} is not a video type"
    why = https_url_error(content_url) or url_host_port_error(content_url)
    if why:
        return f"contentUrl {why}"
    if urlsplit(content_url).netloc.lower().startswith(_LOADER_SPECIAL_HOSTS):
        return "contentUrl names a host Croissant loaders special-case"
    return None


def _item_offline_problem(item: Item) -> str | None:
    return offline_problem(
        item.sha256, item.content_url, item.encoding_format, legacy=item.legacy, c2pa=item.c2pa_state is not None
    )


def _url_matches(url: str, ref: dict) -> bool:
    """Does the manifest's contentUrl denote the signed storageRef?"""
    kind, value = ref.get("kind"), ref.get("value")
    if not isinstance(url, str) or not isinstance(value, str):
        return False
    if kind == "ipfs":
        cid = value.removeprefix("ipfs://")
        if not is_ipfs_cid(cid):
            return False
        try:
            u = urlsplit(url)
            userinfo = u.username is not None or u.password is not None
            port = u.port
            check_public_host(u.hostname)
        except ValueError:
            return False
        # Croissant loaders special-case some hosts (mlcroissant git-clones
        # anything starting with https://github.com); never let a gateway
        # URL look like one of them.
        if u.netloc.lower().startswith(_LOADER_SPECIAL_HOSTS):
            return False
        return (
            u.scheme == "https"
            and bool(u.netloc)
            and not userinfo
            and port in (None, 443)
            and not u.query
            and not u.fragment
            and u.path == "/ipfs/" + cid
        )
    if kind in ("url", "r2", "peertube"):
        return url == value
    if kind == BSKY_KIND:
        from consentvid import bsky

        return bsky.url_matches(url, ref)
    if kind == PDS_KIND:
        from consentvid import bsky

        return bsky.blob_url_matches(url, ref.get("did"), value)
    return False


def _is_transient(e: BaseException | None) -> bool:
    """Network/transport trouble (worth retrying) as opposed to an answer we
    don't accept. Only transient errors may yield UNKNOWN."""
    import ssl

    import httpx
    from atproto_client.exceptions import NetworkError, RequestException

    # A TLS verification failure is not "the network is down": it is what an
    # interception looks like, so it must never become UNKNOWN (--lenient keeps those).
    chain, seen, x = [], set(), e
    while x is not None and id(x) not in seen:
        seen.add(id(x))
        chain.append(x)
        x = x.__cause__ or x.__context__
    if any(isinstance(x, ssl.SSLError) for x in chain):
        return False
    from consentvid.identity import DeadlineExceeded, ResponseTooLarge

    seen = set()
    while e is not None and id(e) not in seen:
        seen.add(id(e))
        # A clip's or account's time budget ran out (R2V-01): "couldn't
        # check", like a network failure (UNKNOWN, dropped under --strict).
        if isinstance(e, DeadlineExceeded):
            return True
        # Over the size/time budget: the server's doing, never "transient"
        # (its __context__ may be the httpx timeout that the deadline caused).
        if isinstance(e, ResponseTooLarge):
            return False
        if isinstance(e, (NetworkError, httpx.TransportError, OSError, TimeoutError)):
            return True
        if isinstance(e, RequestException):
            code = getattr(getattr(e, "response", None), "status_code", None)
            return isinstance(code, int) and (code >= 500 or code == 429)
        if isinstance(e, httpx.HTTPStatusError):
            code = e.response.status_code
            return code >= 500 or code == 429
        e = e.__cause__ or e.__context__
    return False


def _fetch_failure(what: str, e: Exception) -> tuple[str, str]:
    from atproto_client.exceptions import BadRequestError

    if _is_transient(e):
        return UNKNOWN, f"could not check {what}: {type(e).__name__}: {e}"
    if isinstance(e, BadRequestError):
        return INVALID, f"PDS rejected the request for the {what}: {e}"
    return INVALID, f"could not verify {what}: {type(e).__name__}: {e}"


def read_failure(what: str, e: Exception) -> tuple[str, str]:
    """(status, reason) for any failed read about a clip: an unavailable
    account (REVOKED if deleted), a failed proof (INVALID), else
    _fetch_failure (UNKNOWN only for transient network trouble)."""
    if isinstance(e, RepoUnavailable):
        if e.status == "deleted":
            return REVOKED, f"{what}: account deleted"
        return UNAVAILABLE, f"{what}: account {e.status}"
    if isinstance(e, VerificationError):
        return INVALID, f"{what} proof failed: {e}"
    return _fetch_failure(what, e)


# ---------------------------------------------------------- relay status ---


def _relay_url() -> str:
    from consentvid.appview import DEFAULT_RELAY
    from consentvid.storage import require_https

    return require_https("CONSENTVID_RELAY", os.environ.get("CONSENTVID_RELAY") or DEFAULT_RELAY).rstrip("/")


def _relay_lookup_impl(did: str) -> tuple[bool, str | None] | None:
    """(active, status) per the relay, or None when it says nothing useful
    (RepoNotFound: a relay only knows repos it crawls; network errors)."""
    from consentvid.appview import relay_repo_status
    from consentvid.identity import DeadlineExceeded

    try:
        return relay_repo_status(_relay_url(), did)
    except DeadlineExceeded:
        raise  # this clip's budget, not the relay's answer: never cached
    except Exception:  # noqa: BLE001 — no information: keep the PDS verdict
        return None


_relay_lookup = _relay_lookup_impl  # tests replace this (offline by default)
_relay_cache: dict[str, tuple[float, tuple[bool, str | None] | None]] = {}
_relay_locks: dict[str, threading.Lock] = {}
_relay_guard = threading.Lock()


def relay_status_of(did: str) -> tuple[bool, str | None] | None:
    """The relay's view of ``did``, asked at most once per DID per
    IDENTITY_TTL, even from concurrent check_all workers."""
    import time

    from consentvid.identity import IDENTITY_TTL, acquire_within_budget

    with _relay_guard:
        lock = _relay_locks.setdefault(did, threading.Lock())
    acquire_within_budget(lock, "waiting for the relay's account status")
    try:
        hit = _relay_cache.get(did)
        if hit is not None and time.monotonic() - hit[0] <= IDENTITY_TTL:
            return hit[1]
        answer = _relay_lookup(did)
        _relay_cache[did] = (time.monotonic(), answer)
        return answer
    finally:
        lock.release()


def clear_relay_cache() -> None:
    with _relay_guard:
        _relay_cache.clear()


def _witness_lookup_impl(did: str) -> str | None:
    """The newest repo rev the relay has seen for ``did``
    (com.atproto.sync.getLatestCommit), or None if it can't say."""
    from consentvid.appview import relay_latest_rev
    from consentvid.identity import DeadlineExceeded

    try:
        return relay_latest_rev(_relay_url(), did)
    except DeadlineExceeded:
        raise  # this clip's budget, not the relay's answer: never cached
    except Exception:  # noqa: BLE001 — no witness: only a note
        return None


_witness_lookup = _witness_lookup_impl  # tests replace this (offline by default)
_witness_cache: dict[str, tuple[float, str | None]] = {}


def witness_rev_of(did: str) -> str | None:
    """The relay's witnessed rev for ``did``, cached per IDENTITY_TTL. An
    older witness is still a valid lower bound (revs only grow), so the
    cache never causes a false alarm."""
    import time

    from consentvid.identity import IDENTITY_TTL, acquire_within_budget

    with _relay_guard:
        lock = _relay_locks.setdefault(f"witness:{did}", threading.Lock())
    acquire_within_budget(lock, "waiting for the relay's rollback witness")
    try:
        hit = _witness_cache.get(did)
        if hit is not None and time.monotonic() - hit[0] <= IDENTITY_TTL:
            return hit[1]
        rev = _witness_lookup(did)
        rev = rev if is_tid(rev) else None
        _witness_cache[did] = (time.monotonic(), rev)
        return rev
    finally:
        lock.release()


def clear_witness_cache() -> None:
    with _relay_guard:
        _witness_cache.clear()


def stale_against(witnessed: str | None, record) -> bool:
    """Is a verified read older than the relay's witnessed revision?"""
    rev = getattr(record, "rev", None)
    return bool(getattr(record, "proven", False) and is_tid(rev) and is_tid(witnessed) and rev < witnessed)


def rollback_note(relay_status: bool, witnessed: str | None) -> str | None:
    """Why a verified read could not be checked for a rollback, or None:
    relay checks off, or the relay named no revision for the repo."""
    if not relay_status:
        return "rollback not checked: relay checks are off"
    if witnessed is None:
        return "rollback not checked: the relay named no revision for this repo"
    return None


# ----------------------------------------------------------------- check ---


def check(
    item: Item,
    *,
    now: datetime | None = None,
    min_provenance: str | None = None,
    fetch=fetch_verified,
    relay_status: bool = True,
    include_labeled: bool = False,
    rollback_check: bool = True,
) -> Result:
    """Classify one clip. ``relay_status``: also ask the relay whether the
    account is active and which revision it has seen (see the module
    docstring); without it rollback is not checked (a note says so).
    ``rollback_check`` (with ``relay_status``): a clip that passes every
    other check but whose repo the relay names no revision for is UNKNOWN,
    not VALID; False makes that a note. ``include_labeled``: keep videos
    with sensitive self-labels.

    The clip is checked within identity.CLIP_BUDGET_S of wall clock, its
    reads charged to the account's allowance for the run; past either (an
    account that spent its allowance earlier in the run: at once, after the
    offline checks), the clip is UNKNOWN."""
    from consentvid import identity

    with identity.time_budget(identity.CLIP_BUDGET_S, _item_did(item)):
        try:
            return _check(
                item,
                now=now,
                min_provenance=min_provenance,
                fetch=fetch,
                relay_status=relay_status,
                include_labeled=include_labeled,
                rollback_check=rollback_check,
            )
        except identity.DeadlineExceeded as e:
            return _out_of_time(item, str(e))


def _out_of_time(item: Item, why: str) -> Result:
    """UNKNOWN for a clip whose time budget ran out (INVALID instead if the
    entry fails offline_problem, as for every UNKNOWN)."""
    problem = _item_offline_problem(item)
    if problem:
        return Result(item.id, item.name, item.consent_uri, INVALID, problem)
    return Result(item.id, item.name, item.consent_uri, UNKNOWN, f"could not check in time: {why}")


def _check(
    item: Item,
    *,
    now: datetime | None,
    min_provenance: str | None,
    fetch,
    relay_status: bool,
    include_labeled: bool,
    rollback_check: bool,
) -> Result:
    res = Result(item.id, item.name, item.consent_uri, UNKNOWN)

    def done(status, reason="", verified=False):
        if status == UNKNOWN:
            # Only an entry that is inert for a loader may be "couldn't
            # check" (--lenient keeps those unverified).
            problem = _item_offline_problem(item)
            if problem:
                status, reason, verified = INVALID, problem, False
        res.status, res.reason, res.verified = status, reason, verified
        return res

    if item.problem:
        return done(INVALID, item.problem)
    if item.c2pa_state is not None and item.c2pa_state not in ("Valid", "Trusted"):
        return done(INVALID, f"C2PA manifest failed validation ({item.c2pa_state}): file was altered")
    receipt = item.receipt if item.receipt is not None else {}
    if not isinstance(receipt, dict):
        return done(INVALID, "consent receipt is not an object")
    shape = _receipt_shape_error(receipt)
    if shape:
        return done(*shape)
    try:
        consent_at = parse_consent_uri(item.consent_uri or "")
    except ValueError as e:
        return done(INVALID, f"bad consent URI: {e}")
    consent_nsid = consent_at.collection
    video_nsid = VIDEO_FOR_CONSENT[consent_nsid]
    if not item.sha256:
        return done(INVALID, "no sha256 for the clip: bytes can't be bound to the consent")
    if item.c2pa_state is None and not item.content_url:
        return done(INVALID, "no contentUrl: nothing binds the clip to where its bytes are served")
    if item.contributor is not None and item.contributor != consent_at.did:
        return done(MODIFIED, "manifest's contributor differs from the consent's repo")
    if is_expired({"expiresAt": item.expires_at}, now):
        return done(EXPIRED, f"expired at {item.expires_at}")
    notes: list[str] = []  # caveats carried into a VALID reason

    def pds_failure(what: str, e: Exception) -> Result:
        """A failed PDS read. If it is only "couldn't check" (UNKNOWN), a
        relay that knows the account is gone settles it as UNAVAILABLE (a
        PDS answering 500 for repos it no longer hosts would otherwise keep
        the clip UNKNOWN forever). Never REVOKED: a relay's word is not a
        signed proof of withdrawal."""
        status, reason = _fetch_failure(what, e)
        if status == UNKNOWN and relay_status:
            from consentvid.appview import is_operational

            answer = relay_status_of(consent_at.did)
            if answer is not None and answer[0] is False and not is_operational(answer):
                return done(UNAVAILABLE, f"PDS unreachable; relay reports account {answer[1] or 'inactive'}")
        return done(status, reason)

    # -- consent ------------------------------------------------------------
    # The offline checks are done: from here on everything is network I/O,
    # within the clip's time budget (an account that spent its allowance
    # earlier in the run stops here at once).
    from consentvid.identity import check_budget

    check_budget(f"check of {item.consent_uri}")
    # The relay's witness is read BEFORE the PDS: a commit made in between
    # can then only make the PDS newer, never look like a rollback.
    witnessed = witness_rev_of(consent_at.did) if relay_status else None
    no_witness = None
    if not relay_status:
        notes.append(rollback_note(relay_status, witnessed))
    elif witnessed is None:
        no_witness = rollback_note(relay_status, witnessed)
        if not rollback_check:
            notes.append(no_witness)
    try:
        consent = fetch(consent_at)
    except RepoUnavailable as e:
        if e.status == "deleted":
            return done(REVOKED, "contributor account deleted")
        return done(UNAVAILABLE, f"contributor account {e.status}")
    except VerificationError as e:
        return done(INVALID, f"consent proof failed: {e}")
    except Exception as e:  # noqa: BLE001 — network & SDK errors
        return pds_failure("consent", e)
    if not consent.present:
        return done(REVOKED, "consent withdrawn (record deleted)", consent.proven)
    if stale_against(witnessed, consent):
        return done(
            STALE,
            f"the PDS served repo revision {consent.rev}, older than the {witnessed} the relay has seen "
            "(rolled back or stale): a withdrawal may be hidden",
            True,
        )
    if relay_status:
        from consentvid.appview import is_operational

        answer = relay_status_of(consent_at.did)
        if answer is not None and not answer[0]:
            if is_operational(answer):
                # throttled / host-throttled / desynchronized describe the
                # relay's own processing, not the account: the PDS has just
                # proven the consent, so it stands.
                notes.append(f"relay reports {answer[1]}; live index may be stale")
            else:
                # 'deleted' too: the PDS still serves the repo, so no
                # revocation is claimed; the clip just can't be used.
                return done(UNAVAILABLE, f"relay reports account {answer[1] or 'inactive'}")
    errors = validate_in_repo(consent_nsid, consent.value, consent_at.did, rkey=consent_at.rkey)
    if errors:
        return done(INVALID, f"consent invalid: {errors[0]}", True)
    c = consent_view(consent_nsid, consent.value)
    res.captureProvenance = c.get("captureProvenance")
    res.videoUri = c["videoUri"]
    if item.consent_cid and consent.cid != item.consent_cid:
        return done(MODIFIED, "consent record changed since export; re-export", True)
    field_name = _receipt_mismatch(receipt, c)
    if field_name:
        return done(MODIFIED, f"manifest's {field_name} differs from the signed consent", True)
    if item.video_uri and item.video_uri != c["videoUri"]:
        return done(MODIFIED, "manifest's video differs from the one consented to", True)
    if is_expired(c, now):
        return done(EXPIRED, f"expired at {c.get('expiresAt')}", True)

    # -- video it binds to ----------------------------------------------------
    video_at = parse_at_uri(c["videoUri"], video_nsid)
    try:
        video = fetch(video_at)
    except RepoUnavailable as e:
        return done(UNAVAILABLE, f"video repo {e.status}")
    except VerificationError as e:
        return done(INVALID, f"video proof failed: {e}")
    except Exception as e:  # noqa: BLE001
        return pds_failure("video", e)
    if not video.present:
        return done(REVOKED, "video withdrawn (record deleted)", video.proven)
    if stale_against(witnessed, video):
        return done(STALE, f"the PDS served repo revision {video.rev}, older than the {witnessed} the relay has seen", True)
    errors = validate_in_repo(video_nsid, video.value, consent_at.did, rkey=video_at.rkey)
    if errors:
        return done(INVALID, f"video record invalid: {errors[0]}", True)
    v = video_view(video_nsid, video.value, consent_at.did)
    if video.cid != c["videoCid"]:  # validate_in_repo requires videoCid
        return done(MODIFIED, "video record changed after consent was given", True)
    if item.video_cid and video.cid != item.video_cid:
        return done(MODIFIED, "video record changed since export", True)
    if v["contentHash"].removeprefix("sha256-") != item.sha256:
        return done(MODIFIED, "sha256 differs from the signed video record", True)
    ref = v.get("storageRef") or {}
    if item.c2pa_state is None and not _url_matches(item.content_url, ref):
        return done(MODIFIED, "contentUrl differs from the signed video record", True)
    if item.storage_kind is not None and item.storage_kind != ref.get("kind"):
        return done(MODIFIED, "manifest's storage kind differs from the signed video record", True)
    if ref.get("kind") == BSKY_KIND:
        # The bytes are a Bluesky post's video: the post must still exist at
        # the pinned version (read with a proof) and embed that blob.
        from consentvid import bsky

        stale_post = []

        def witnessed_fetch(at):
            # The post is in the same repo: its read must not be older than
            # the relay's witness either (R2V-07a).
            rec = fetch(at)
            if stale_against(witnessed, rec):
                stale_post.append(rec.rev)
            return rec

        try:
            problem = bsky.check_post(ref, consent_at.did, witnessed_fetch)
        except RepoUnavailable as e:
            return done(UNAVAILABLE, f"post repo {e.status}")
        except VerificationError as e:
            return done(INVALID, f"post proof failed: {e}")
        except Exception as e:  # noqa: BLE001
            return pds_failure("post", e)
        if stale_post:
            return done(
                STALE, f"the PDS served the post at repo revision {stale_post[0]}, older than the {witnessed} the relay has seen", True
            )
        if problem:
            kind, why = problem
            return done({"gone": UNAVAILABLE, "modified": MODIFIED}.get(kind, INVALID), why, True)
        try:
            bsky.url_for_ref(ref)  # the PDS that serves the blob (cached for _file_object)
        except Exception as e:  # noqa: BLE001 — classified like every other read
            return done(*read_failure("the PDS serving the video", e))

    # -- self-labels and account signals ------------------------------------
    sensitive = sorted(set(v.get("labels") or []) & set(SENSITIVE_SELF_LABELS))
    if sensitive and not include_labeled:
        return done(LABELED, f"the contributor labeled the video {', '.join(sensitive)}", True)
    from consentvid import signals

    try:
        account = signals.account_signals(consent_at.did)
    except Exception as e:  # noqa: BLE001 — fail closed; UNKNOWN only for network trouble
        return done(*read_failure("the account's bot label / AI-usage preferences", e))
    if is_tid(witnessed) and is_tid(account.rev) and account.rev < witnessed:
        # A profile or AI-preference read older than the witness could hide
        # a new bot label or a training denial (R2V-07a).
        return done(
            STALE,
            f"the PDS served the account's profile / AI preferences at repo revision {account.rev}, "
            f"older than the {witnessed} the relay has seen",
            True,
        )
    if account.bot:
        return done(BOT_ACCOUNT, account.conflicts(c) or "bot account", True)
    conflict = account.conflicts(c)
    if conflict:
        return done(CONFLICTING_PREFERENCE, conflict, True)

    # -- provenance bar -------------------------------------------------------
    if min_provenance:
        prov = c.get("captureProvenance") or "unverified"
        tier = PROVENANCE_ORDER.get(prov, 0)
        if prov == "attested":
            # Nothing verifies capture-time provenance yet: a signed
            # 'attested' is the contributor's own claim, like selfAttested.
            tier = PROVENANCE_ORDER["selfAttested"]
        if min_provenance == "attested":
            return done(UNATTESTED, "no capture-provenance verifier yet: 'attested' is self-declared", True)
        if tier < PROVENANCE_ORDER[min_provenance]:
            return done(UNATTESTED, f"provenance {c.get('captureProvenance')} < {min_provenance}", True)

    if item.c2pa_state is not None:
        # A C2PA signature (self-signed or CA-trusted) is not the contributor's
        # DID key, and embedding changes the bytes, so nothing ties THIS file
        # to the consented bytes. The receipt is a pointer, not a proof.
        return done(
            UNBOUND,
            "consent stands, but this file's bytes are not bound to it by the contributor's key "
            f"(C2PA signer is not the DID); use the registered bytes sha256-{item.sha256} "
            f"from {public_url(ref) or 'the contributor'}",
            False,
        )
    clip = Clip(item.consent_uri, consent.cid, c, c["videoUri"], video.cid, v, consent_at.did)
    rebuilt = _file_object(clip)
    if rebuilt is None:
        return done(MODIFIED, "the signed video record has no public URL", True)
    # Loaders act on encodingFormat ('git+https' -> git clone, no hash check),
    # so it must be exactly what the exporter derives from the signed record.
    formats = {rebuilt["encodingFormat"]} | ({LEGACY_ENCODING_FORMAT} if item.legacy else set())
    if item.encoding_format not in formats:
        return done(MODIFIED, "manifest's encodingFormat differs from the signed video record", True)
    if no_witness and rollback_check:
        # Everything checks out, but nothing shows this signed commit is
        # the repo's newest: a replayed old one would look the same.
        return done(UNKNOWN, f"{no_witness} (a replayed older commit could hide a withdrawal)")
    if not item.consent_cid:
        notes.append("manifest does not pin the consent CID")
    res._verified = clip
    return done(VALID, "; ".join(notes), True)


def reset_caches() -> None:
    """Start a run from nothing cached: DID documents, handles, checked host
    addresses, the relay's account status and rollback witness, account
    signals, and verify's once-per-DID refresh allowance. A long-lived
    process (the API, the AppView) then never judges a clip with an
    identity or witness from an earlier run. Also gives every host its
    retry budget back and starts the per-account time budgets afresh."""
    from consentvid import identity, signals, verify

    identity.clear_caches()
    identity.reset_retry_budget()
    identity.reset_budgets()
    verify.reset_refreshes()
    clear_relay_cache()
    clear_witness_cache()
    signals.clear_cache()


def _withdraws_bytes(r: Result) -> bool:
    """Does ``r`` say its bytes must not be used, whoever else lists them
    (see dispute_shared_bytes)? Revoked, expired or on the dispute list;
    modified or invalid only when a signed record says so (not a malformed
    manifest entry)."""
    return r.status in (REVOKED, EXPIRED, DISPUTED) or (r.status in (MODIFIED, INVALID) and r.verified)


def listed_reason(item: Item, disputes, video_uri: str | None = None) -> str | None:
    """Why ``item`` is on the dispute list (``disputes``: a
    disputes.DisputeList), or None. Matches the content hash, the video and
    consent URIs and the contributor DID the entry names, and ``video_uri``
    (the one the verified consent names). Offline."""
    if disputes is None:
        return None
    hit = disputes.match(
        content_hash=item.sha256,
        uris=(item.consent_uri, item.video_uri, video_uri),
        dids=(_item_did(item), item.contributor),
    )
    return f"{hit[0]}: on the ConsentVid dispute list (by {hit[1]})" if hit else None


def apply_dispute_list(items: list[Item], results: list[Result], disputes) -> None:
    """In place: every result whose entry is listed (listed_reason) becomes
    DISPUTED, whatever its status was."""
    for item, res in zip(items, results, strict=True):
        why = listed_reason(item, disputes, res.videoUri)
        if why:
            res.status, res.reason, res.verified, res._verified = DISPUTED, why, False, None


def _listed_bytes(at, fetch) -> str | None:
    """The sha-256 hex digest of the bytes a listed video or consent record
    (``at``) names, read with proofs; for a consent, of the video it names.
    None when the record (or its video) is not there or is malformed.
    Raises on a failed read."""
    from consentvid.disputes import hash_hex

    rec = fetch(at)
    if not rec.present:
        return None
    if at.collection in CONSENT_NSIDS:
        try:
            video_uri = consent_view(at.collection, rec.value).get("videoUri")
            at = parse_at_uri(video_uri, VIDEO_FOR_CONSENT[at.collection])
        except (ValueError, TypeError, AttributeError, KeyError):
            return None
        rec = fetch(at)
        if not rec.present:
            return None
    try:
        return hash_hex(video_view(at.collection, rec.value, at.did).get("contentHash"))
    except (ValueError, TypeError, AttributeError, KeyError):
        return None


def dispute_listed_records(items: list[Item], results: list[Result], disputes, *, fetch=None) -> None:
    """In place (R3V-01): the dispute list can name a clip by its video or
    consent URI, which matches that one record only; another record of the
    same bytes (a second registration, or the other record version) must
    not stay usable. So every listed URI in the repo of an entry that is
    still VALID or UNKNOWN is read with proofs (``fetch``, default
    verify.fetch_verified), and those entries whose sha256 equals the bytes
    a listed record names become DISPUTED_BYTES. A failed read makes that
    account's VALID entries UNKNOWN (fail closed: the bytes could not be
    compared). Listed records in other repos are not read."""
    if disputes is None:
        return
    from consentvid import identity

    fetch = fetch or fetch_verified
    live = [(it, r) for it, r in zip(items, results, strict=True) if r.status in (VALID, UNKNOWN)]
    dids = {d for it, _ in live if (d := _item_did(it))}
    if not dids:
        return
    listed: dict[str, tuple[str, str]] = {}  # sha256 hex -> (listed URI, reason)
    failed: dict[str, str] = {}  # did -> why
    for e in disputes.entries:
        if e.kind != "uri":
            continue
        try:
            at = parse_at_uri(e.value)
        except ValueError:
            continue
        if at.did not in dids or at.did in failed:
            continue
        try:
            with identity.time_budget(identity.CLIP_BUDGET_S, at.did):
                identity.check_budget(f"read of disputed record {e.value}")
                digest = _listed_bytes(at, fetch)
        except Exception as ex:  # noqa: BLE001 — any failure: the bytes could not be compared
            failed[at.did] = (
                f"could not read {e.value}, which is on the ConsentVid dispute list, to compare its bytes "
                f"({type(ex).__name__}: {ex})"
            )[:500]
            continue
        if digest:
            listed.setdefault(digest, (e.value, e.reason))
    for item, res in live:
        sha = item.sha256.lower() if isinstance(item.sha256, str) else None
        if sha and sha in listed:
            uri, reason = listed[sha]
            why = f"{reason}: the same bytes (sha256 {sha[:12]}…) as {uri}, which is on the ConsentVid dispute list"
            res.status, res.reason, res.verified, res._verified = DISPUTED_BYTES, why, False, None
        elif res.status == VALID and (why := failed.get(_item_did(item))):
            res.status, res.reason, res.verified, res._verified = UNKNOWN, why, False, None


def dispute_shared_bytes(items: list[Item], results: list[Result]) -> None:
    """Revocation is per record, but consent is about the bytes. So, in
    place: when one sha256 is listed under more than one account, or any
    entry with it is withdrawn (revoked or expired, or modified or invalid
    per a signed record), every other entry with that sha256 becomes
    DISPUTED_BYTES (dropped). This is the conservative choice: a copy of
    someone's video registered by another account (even with the owner's
    own URL), or a second registration of the same file, can't keep it in
    a dataset after the owner withdraws. It also drops the copier's entry,
    and a genuine owner's entry while a copy exists. A malformed manifest
    entry (INVALID or MODIFIED without a signed record behind it) says
    nothing about the bytes and disputes nothing. Only entries of this
    manifest are compared."""
    groups: dict[str, list[tuple[Item, Result]]] = {}
    for item, res in zip(items, results, strict=True):
        if isinstance(item.sha256, str) and item.sha256:
            groups.setdefault(item.sha256.lower(), []).append((item, res))
    for sha, members in groups.items():
        dids = set()
        for item, _ in members:
            with contextlib.suppress(ValueError):  # a bad URI is INVALID on its own
                dids.add(parse_consent_uri(item.consent_uri).did)
        withdrawn = [r for _, r in members if _withdraws_bytes(r)]
        if len(dids) < 2 and not withdrawn:
            continue
        if withdrawn:
            why = f"the same bytes (sha256 {sha[:12]}…) are {withdrawn[0].status} in entry {withdrawn[0].id}"
        else:
            why = f"the same bytes (sha256 {sha[:12]}…) are registered by {len(dids)} accounts"
        for _, res in members:
            if res.status in (VALID, UNKNOWN):
                res.status, res.reason, res.verified, res._verified = DISPUTED_BYTES, why, False, None


def _item_did(item: Item) -> str | None:
    try:
        return parse_consent_uri(item.consent_uri or "").did
    except ValueError:
        return None


def _fair_map(fn, items: list[Item], workers: int) -> list:
    """``[fn(item) for item in items]`` on ``workers`` threads, handing each
    free worker a clip of the account with the fewest clips in flight (in
    turn among equals). One account's slow clips then never occupy every
    worker while other accounts' clips wait (R2V-01); a manifest with a
    single account still uses every worker."""
    groups: dict[object, collections.deque] = {}
    for i, it in enumerate(items):
        groups.setdefault(_item_did(it) or ("#", i), collections.deque()).append(i)
    in_flight: collections.Counter = collections.Counter()
    # levels[n]: accounts with clips left and n in flight, in turn order.
    levels: list[dict] = [dict.fromkeys(groups)] + [{} for _ in range(workers)]
    results: list = [None] * len(items)
    running: dict = {}

    def submit(pool) -> bool:
        for level in levels:
            if level:
                key = next(iter(level))
                del level[key]
                i = groups[key].popleft()
                in_flight[key] += 1
                if groups[key]:
                    levels[in_flight[key]][key] = None
                running[pool.submit(fn, items[i])] = (i, key)
                return True
        return False

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while len(running) < workers and submit(pool):
            pass
        while running:
            finished, _ = wait(running, return_when=FIRST_COMPLETED)
            for f in finished:
                i, key = running.pop(f)
                results[i] = f.result()
                if groups[key]:
                    levels[in_flight[key]].pop(key, None)
                    levels[in_flight[key] - 1][key] = None
                in_flight[key] -= 1
            while len(running) < workers and submit(pool):
                pass
    return results


def check_all(items: list[Item], *, workers: int = 8, disputes=None, **kw) -> list[Result]:
    """Check every item (see check; ``kw`` goes to it), with caches reset
    first (reset_caches), then mark entries on the dispute list
    (``disputes``, a disputes.DisputeList; None: no list) DISPUTED and drop
    entries whose bytes are disputed (dispute_listed_records: the same
    bytes as a record the list names by URI; dispute_shared_bytes: the
    same bytes as a dropped entry of this manifest). An entry the
    list names by what the manifest says is not read at all. A free worker
    takes a clip of the account with the fewest clips in flight
    (_fair_map), and each account's read-time allowance grows with its
    number of clips (identity.reset_budgets). Results are in manifest
    order."""
    from consentvid import identity

    reset_caches()
    listed = [listed_reason(it, disputes) for it in items]
    to_check = [it for it, why in zip(items, listed, strict=True) if not why]
    identity.reset_budgets(collections.Counter(d for d in map(_item_did, to_check) if d))

    def safe(it: Item) -> Result:
        try:
            return check(it, **kw)
        except Exception as e:  # noqa: BLE001 — one bad clip must not abort the run
            # Fail closed: an unexpected error is never "couldn't reach the
            # network", so --lenient must not keep it.
            return Result(
                it.id, it.name, it.consent_uri, INVALID, f"internal error while checking: {type(e).__name__}: {e}"
            )

    checked = iter(_fair_map(safe, to_check, max(1, workers)))
    results = [
        Result(it.id, it.name, it.consent_uri, DISPUTED, why, videoUri=it.video_uri) if why else next(checked)
        for it, why in zip(items, listed, strict=True)
    ]
    apply_dispute_list(items, results, disputes)
    dispute_listed_records(items, results, disputes, fetch=kw.get("fetch"))
    dispute_shared_bytes(items, results)
    return results


def _sorted_entries(manifest: dict, results: list[Result]) -> tuple[list, list[Clip], list[dict]]:
    """(distribution, verified clips of VALID entries, FileObjects of UNKNOWN
    entries that pass offline_problem), in manifest order. An @id that
    occurs twice, or that any result drops, is in neither list."""
    distribution = manifest.get("distribution")
    distribution = distribution if isinstance(distribution, list) else []
    _, dup = _distribution_ids(distribution)
    dropped_ids = {r.id for r in results if r.status not in (VALID, UNKNOWN)}
    by_id = {}
    for r in results:
        if isinstance(r.id, str) and r.status in (VALID, UNKNOWN):
            by_id.setdefault(r.id, r)
    keep_ids = set(by_id) - dup - dropped_ids
    verified, unverified = [], []
    for fo in distribution:
        if not (isinstance(fo, dict) and fo.get("@type") == "cr:FileObject"):
            continue
        i = fo.get("@id")
        if not isinstance(i, str) or i not in keep_ids:
            continue
        r = by_id[i]
        if r.status == VALID and r._verified is not None:
            verified.append(r._verified)
        elif r.status == UNKNOWN:
            # check() already refused UNKNOWN for entries failing these
            # checks; results may come from elsewhere, so check again.
            def s(k, fo=fo):
                return fo.get(k) if isinstance(fo.get(k), str) else None

            if offline_problem(s("sha256"), s("contentUrl"), s("encodingFormat"), legacy="cr:atUri" in fo) is None:
                unverified.append(fo)
    return distribution, verified, unverified


# The default dataset name before manifests named contributors by DID only:
# "consentvid-<handle with dots as dashes>-<date>". Re-synced manifests drop
# the handle (it would outlive a contributor's withdrawal).
_HANDLE_NAME_RE = re.compile(r"^consentvid-.+-(\d{4}-\d{2}-\d{2})$")


def _rebuilt(manifest: dict, clips: list[Clip]) -> dict:
    name = manifest.get("name") if isinstance(manifest.get("name"), str) else "ConsentVid dataset"
    if m := _HANDLE_NAME_RE.match(name):
        name = f"consentvid-{m.group(1)}"
    version = manifest.get("version") if isinstance(manifest.get("version"), str) else "1.0.0"
    out, _ = build_manifest(clips, name=name, version=version)
    return out


def filter_manifest(
    manifest: dict, results: list[Result], now_iso: str, *, strict: bool = True, dispute_note: str | None = None
) -> dict:
    """A new manifest holding only clips that passed (an allowlist).

    Built from scratch by the exporter from the verified records: every kept
    VALID entry and every dataset-level field (creator, licence, rai:*) comes
    from signed data, never from the input. Only the input's name and version
    are carried over. ``strict`` (default) also drops clips whose status is
    unknown: unverifiable consent is not consent. With ``strict=False``,
    unknown entries that pass offline_problem are appended as they were and
    the manifest says so; quarantine_manifest keeps them apart instead
    (preferred). ``dispute_note``: what the manifest says about the dispute
    list (disputes.DisputeList.note, or disputes.OFF_NOTE)."""
    distribution, verified, unverified = _sorted_entries(manifest, results)
    if strict:
        unverified = []
    out = _rebuilt(manifest, verified)
    out["distribution"] = out["distribution"] + unverified
    kept = len(out["distribution"])
    if unverified:
        out["rai:dataLimitations"] += (
            f" {len(unverified)} clip(s) kept unverified under --lenient: their consent could "
            "not be checked (a withdrawal made while the contributor's server could not be reached "
            "is not seen), and nothing in this manifest vouches for them."
        )
    note = f"Re-synced {now_iso}: {len(distribution) - kept} clip(s) dropped, {kept} remain."
    if dispute_note:
        note = f"{note} {dispute_note}"
    out["rai:dataReleaseMaintenancePlan"] = f"{out['rai:dataReleaseMaintenancePlan']} {note}"
    return out


def quarantine_manifest(manifest: dict, results: list[Result], now_iso: str) -> dict | None:
    """A separate manifest of the clips that could not be checked (UNKNOWN)
    and pass offline_problem, as they were in the input; None if there are
    none. Nothing in it is verified: its consent may have been withdrawn
    (an unreachable server hides that), and its receipt terms were never
    compared with a signed record. Re-run resync on it later rather than
    use it."""
    _, _, unverified = _sorted_entries(manifest, results)
    if not unverified:
        return None
    out = _rebuilt(manifest, [])
    out["name"] = f"{out['name']} (unverified quarantine)"
    out["distribution"] = unverified
    out["rai:dataLimitations"] = (
        f"QUARANTINE, NOT FOR USE: {len(unverified)} clip(s) whose consent could not be checked on "
        f"{now_iso}. A withdrawal made while the contributor's server could not be reached is not "
        "seen, and the receipts were not compared with signed records. Run `consentvid resync` on "
        "this file and use only what it keeps."
    )
    return out
