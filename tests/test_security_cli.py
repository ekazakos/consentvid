"""Regressions for the 2026-12 security and privacy audit of the CLI and its
modules (C-*, D-*, P-*, V-* findings): each test is one of the audit's
proofs of concept, turned around."""

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import struct
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from conftest import ALICE, HASH, K1, K2, consent_record, consent_v2_record, video_record, video_v2_record
from consentvid import _core, cli, media, storage
from consentvid.errors import ConfigError, ConsentVidError, UsageError
from consentvid.paths import write_output
from consentvid.records import compute_cid, raw_cid_from_sha256
from consentvid.verify import VerifiedRecord

ROOT = Path(__file__).resolve().parents[1]
HAVE_FFMPEG = bool(shutil.which("ffmpeg") and shutil.which("ffprobe"))
needs_ffmpeg = pytest.mark.skipif(not HAVE_FFMPEG, reason="needs ffmpeg")
V1, C1, V2, C2 = "org.consentvid.video", "org.consentvid.consent", "org.consentvid.videoV2", "org.consentvid.consentV2"


def run(*args, **kw):
    return CliRunner().invoke(cli.main, list(args), **kw)


def ffmpeg(*args):
    subprocess.run(["ffmpeg", "-v", "error", "-y", *map(str, args)], check=True)


# ------------------------------------- C-01: outputs never follow a symlink


def test_write_output_refuses_anything_already_there(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("precious")
    out = tmp_path / "out.json"
    out.symlink_to(victim)
    with pytest.raises(ConsentVidError, match="already exists"):
        write_output(out, "{}")
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "nowhere" / "x")
    with pytest.raises(ConsentVidError, match="already exists"):
        write_output(dangling, "{}")
    assert victim.read_text() == "precious" and not (tmp_path / "nowhere").exists()


def test_write_output_force_replaces_the_link_itself(tmp_path, monkeypatch):
    victim = tmp_path / "victim"
    victim.write_text("precious")
    out = tmp_path / "out.json"
    out.symlink_to(victim)
    old = os.umask(0o022)
    try:
        write_output(out, "{}\n", force=True)
    finally:
        os.umask(old)
    assert victim.read_text() == "precious"
    assert not out.is_symlink() and out.read_text() == "{}\n"
    assert stat.S_IMODE(out.stat().st_mode) == 0o644  # a shareable output, not a private file
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def _planted_dataset(tmp_path):
    """poc2/mkds.py: a shape-valid manifest whose name and version are shell
    payloads, next to a link named like the cleaned output."""
    from consentvid.croissant import CROISSANT_CONTEXT, LICENSE_URL

    ds = tmp_path / "ds.json"
    ds.write_text(json.dumps({
        "@context": CROISSANT_CONTEXT, "@type": "sc:Dataset", "name": '$(touch "$HOME/PWNED-by-dataset")',
        "version": '1.0.0`id>"$HOME/PWNED2"`', "license": LICENSE_URL,
        "distribution": [{"@type": "cr:FileObject", "@id": "x"}], "recordSet": [],
    }))
    return ds


def _resync_cmd(tmp_path, out):
    return ["resync", str(_planted_dataset(tmp_path)), "--write", str(out), "--no-relay-status"]


def _export_cmd(tmp_path, out):
    return ["export", str(out), "--repo", ALICE]


def _appview_export_cmd(tmp_path, out):
    return ["appview", "export", str(out)]


@pytest.mark.parametrize("command", [_resync_cmd, _export_cmd, _appview_export_cmd], ids=["resync", "export", "appview"])
def test_output_commands_never_write_through_a_planted_symlink(command, tmp_path, monkeypatch):
    from consentvid import identity

    monkeypatch.setattr(identity, "resolve_did", lambda r: ALICE)
    monkeypatch.setattr(identity, "public_client", lambda did: None)
    monkeypatch.setattr(_core, "_list_all", lambda client, did, coll: [])
    victim = tmp_path / ".bashrc"
    victim.write_text("# my shell setup\n")
    out = tmp_path / "ds.clean.json"
    out.symlink_to(victim)
    r = run(*command(tmp_path, out))
    assert r.exit_code != 0 and "already exists" in r.output, r.output
    assert victim.read_text() == "# my shell setup\n" and out.is_symlink()
    r = run(*command(tmp_path, out), "--force")
    assert r.exit_code == 0, r.output
    assert victim.read_text() == "# my shell setup\n"
    assert not out.is_symlink() and json.loads(out.read_text())["@type"] == "sc:Dataset"


# ------------------------- C-02: --from-post checks what ffprobe can't see


SEI_UUID = "086f3693-b7b3-4f2c-9653-21492feee5b8"


def _add_udta(mp4: bytes) -> bytes:
    """poc2/addudta.py: vendor udta boxes (camera serial, GPS) in moov."""
    def mk(kind, body):
        return struct.pack(">I4s", 8 + len(body), kind) + body

    out, pos = [], 0
    while pos < len(mp4):
        size, kind = struct.unpack(">I4s", mp4[pos : pos + 8])
        body = mp4[pos + 8 : pos + size]
        if kind == b"moov":
            body += mk(b"udta", mk(b"CAME", b"MARKCAMSERIAL") + mk(b"GPS ", b"MARKGPS+50.0755+014.4378"))
        out.append(mk(kind, body))
        pos += size
    return b"".join(out)


@pytest.fixture
def dashcam_clip(tmp_path):
    """GPS and a serial in H.264 SEI and in vendor udta boxes: nothing
    ffprobe lists as a tag (the audit's post_sei_udta.mp4)."""
    if not HAVE_FFMPEG:
        pytest.skip("needs ffmpeg")
    src = tmp_path / "sei.mp4"
    try:
        ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-c:v", "libx264",
               "-bsf:v", f"h264_metadata=sei_user_data={SEI_UUID}+GPS+50.0755+014.4378 SN MARKDASHCAMSERIAL", src)
    except subprocess.CalledProcessError:
        pytest.skip("ffmpeg lacks libx264 or h264_metadata")
    data = _add_udta(src.read_bytes())
    assert b"MARKDASHCAMSERIAL" in data and b"MARKCAMSERIAL" in data
    return data


def _register_post(fake_client, monkeypatch, video: bytes, **kw):
    from consentvid import api, bsky, verify

    blob = raw_cid_from_sha256("sha256-" + hashlib.sha256(video).hexdigest())
    post = {
        "$type": "app.bsky.feed.post", "text": "my dashcam clip", "createdAt": "2026-11-06T10:15:30Z",
        "embed": {"$type": "app.bsky.embed.video",
                  "video": {"$type": "blob", "ref": {"$link": blob}, "mimeType": "video/mp4", "size": len(video)}},
    }
    monkeypatch.setattr(bsky, "pds_of", lambda did: "https://pds.example")
    monkeypatch.setattr(bsky, "_transport", httpx.MockTransport(lambda req: httpx.Response(200, content=video)))
    monkeypatch.setattr(verify, "fetch_verified", lambda at: VerifiedRecord(str(at), True, compute_cid(post), post, "r", True))
    terms = api.Terms(purposes=["training"], modalities=["video"], model_classes=["academic"], people="onlyMe",
                      adult=True, authorship=True)
    opts = dict(title=None, description="", language="", tags=(), keep_metadata=False, allow_duplicate=False,
                validate=None)
    opts.update(kw)
    return _core._register_post(fake_client, f"at://{ALICE}/app.bsky.feed.post/3mzrrcdrdgs2f",
                                consent_for=terms._consent_for(), **opts)


@pytest.fixture(autouse=True)
def _no_real_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setattr(_core, "_checkout_env", lambda: None)


NOT_LISTED = "carries data that ffprobe doesn't list"


def test_from_post_refuses_metadata_ffprobe_does_not_list(dashcam_clip, fake_client, monkeypatch, tmp_path):
    probe_path = tmp_path / "probe.mp4"
    probe_path.write_bytes(dashcam_clip)
    assert not media.probe(probe_path).needs_sanitising  # the blind spot the audit found
    with pytest.raises(ConsentVidError, match=NOT_LISTED) as e:
        _register_post(fake_client, monkeypatch, dashcam_clip)
    assert "'CAME'" in str(e.value) and "consentvid contribute FILE" in str(e.value)
    assert "MARK" not in str(e.value)  # names what was found, never echoes it
    assert not fake_client.repo.records
    assert not list(Path(os.environ["CONSENTVID_HOME"]).glob("tmp*"))  # the download is gone too
    # --keep-metadata is the explicit way to publish it anyway.
    _, _, record, _ = _register_post(fake_client, monkeypatch, dashcam_clip, keep_metadata=True)
    assert record["storageRef"]["kind"] == "bsky" and fake_client.repo.records


def _encode(tmp_path, name, *args, codec="libx264"):
    """A short clip the way Bluesky's video service writes its transcodes:
    ffmpeg's MP4 muxer, moov first, its default ©too "Lavf..." tag."""
    out = tmp_path / name
    try:
        ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-f", "lavfi", "-i", "sine=d=1", "-c:v", codec,
               "-c:a", "aac", *args, "-movflags", "+faststart", out)
    except subprocess.CalledProcessError:
        pytest.skip(f"ffmpeg lacks {codec}")
    return out


@pytest.fixture
def bsky_clip(tmp_path):
    """No encoder-settings SEI (nvenc writes only buffering period and
    picture timing), the Lavf ©too tag, an AAC track."""
    if not HAVE_FFMPEG:
        pytest.skip("needs ffmpeg")
    clip = _encode(tmp_path, "bsky.mp4", "-bsf:v", "filter_units=remove_types=6")
    data = clip.read_bytes()
    assert b"\xa9too" in data and b"Lavf" in data and b"x264 - core" not in data
    return clip


def test_from_post_accepts_a_bluesky_style_transcode(bsky_clip, fake_client, monkeypatch):
    assert media.sanitise(bsky_clip, bsky_clip.with_name("s.mp4")).content_hash != _sha(bsky_clip)  # old rule refused
    _, _, record, consent = _register_post(fake_client, monkeypatch, bsky_clip.read_bytes())
    assert record["contentHash"] == _sha(bsky_clip) and consent


@needs_ffmpeg
@pytest.mark.parametrize("codec, marker", [("libx264", b"x264 - core"), ("libx265", b"x265 (build")])
def test_from_post_accepts_encoder_settings_sei(codec, marker, fake_client, monkeypatch, tmp_path):
    clip = _encode(tmp_path, "enc.mp4", *(["-tag:v", "hvc1"] if codec == "libx265" else []), codec=codec)
    assert marker in clip.read_bytes()
    _, _, record, _ = _register_post(fake_client, monkeypatch, clip.read_bytes())
    assert record["contentHash"] == _sha(clip)


def test_from_post_refuses_user_data_sei(bsky_clip, fake_client, monkeypatch, tmp_path):
    clip = tmp_path / "sei.mp4"
    ffmpeg("-i", bsky_clip, "-c", "copy", "-bsf:v", f"h264_metadata=sei_user_data={SEI_UUID}+GPS+50.0755+014.4378",
           "-movflags", "+faststart", clip)
    with pytest.raises(ConsentVidError, match=NOT_LISTED) as e:
        _register_post(fake_client, monkeypatch, clip.read_bytes())
    assert f"user-data SEI (UUID {SEI_UUID})" in str(e.value) and "GPS" not in str(e.value)
    assert not fake_client.repo.records


def test_from_post_refuses_a_vendor_udta_box(bsky_clip, fake_client, monkeypatch):
    with pytest.raises(ConsentVidError, match=NOT_LISTED) as e:
        _register_post(fake_client, monkeypatch, _add_udta(bsky_clip.read_bytes()))
    assert "'CAME' box in moov/udta" in str(e.value) and "'GPS ' box in moov/udta" in str(e.value)


def test_from_post_refuses_an_extra_track(bsky_clip, fake_client, monkeypatch, tmp_path):
    subs = tmp_path / "s.srt"
    subs.write_text("1\n00:00:00,000 --> 00:00:01,000\nhome\n")
    sub_clip, two_videos = tmp_path / "sub.mp4", tmp_path / "two.mp4"
    ffmpeg("-i", bsky_clip, "-i", subs, "-map", "0", "-map", "1", "-c", "copy", "-c:s", "mov_text", sub_clip)
    ffmpeg("-i", bsky_clip, "-f", "lavfi", "-i", "testsrc2=d=1:s=32x24", "-map", "0", "-map", "1",
           "-c:v:0", "copy", "-c:a", "copy", "-c:v:1", "libx264", "-movflags", "+faststart", two_videos)
    assert "a 'sbtl' track" in _core._isobmff_findings(sub_clip)  # ffprobe lists this one too
    assert not media.probe(two_videos).needs_sanitising  # ... but not a second video track
    with pytest.raises(ConsentVidError, match="a second video track"):
        _register_post(fake_client, monkeypatch, two_videos.read_bytes())
    with pytest.raises(ConsentVidError, match="subtitle"):
        _register_post(fake_client, monkeypatch, sub_clip.read_bytes())


def _box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(body), kind) + body


def _grow_last_box(data: bytes, extra: bytes) -> bytes:
    """Append ``extra`` inside the file's last box (mdat, with +faststart)."""
    pos = 0
    while True:
        size = struct.unpack(">I", data[pos : pos + 4])[0]
        if pos + size == len(data):
            assert data[pos + 4 : pos + 8] == b"mdat"
            return data[:pos] + struct.pack(">I", size + len(extra)) + data[pos + 4 :] + extra
        pos += size


@pytest.mark.parametrize(
    "mutate, finding",
    [
        (lambda d: d + _box(b"free", b"SN 0123456789"), "a 'free' box holding data"),
        (lambda d: d + _box(b"uuid", bytes(16) + b"<x:xmpmeta/>"), "a top-level 'uuid' box"),
        (lambda d: _grow_last_box(d, b"+50.0755+014.4378"), "17 byte(s) in mdat that belong to no track"),
        (lambda d: d + b"\0\0\0\x20mdat", "a malformed MP4 structure"),
    ],
    ids=["free-with-data", "uuid", "mdat-gap", "truncated"],
)
def test_post_box_walk_refuses_hidden_data(bsky_clip, tmp_path, mutate, finding):
    assert _core._isobmff_findings(bsky_clip) == []
    bad = tmp_path / "bad.mp4"
    bad.write_bytes(mutate(bsky_clip.read_bytes()))
    assert any(f.startswith(finding) for f in _core._isobmff_findings(bad)), _core._isobmff_findings(bad)
    zero_padding = tmp_path / "pad.mp4"
    zero_padding.write_bytes(bsky_clip.read_bytes() + _box(b"free", bytes(64)))
    assert _core._isobmff_findings(zero_padding) == []


def test_post_box_walk_refuses_recording_times(bsky_clip, tmp_path):
    dated = tmp_path / "dated.mp4"
    ffmpeg("-i", bsky_clip, "-c", "copy", "-metadata", "creation_time=2026-11-06T10:15:30Z", dated)
    assert "a creation/modification time in moov/mvhd" in _core._isobmff_findings(dated)


def test_sei_parser_handles_emulation_prevention_and_encoder_strings():
    x264 = bytes.fromhex("dc45e9bde6d948b7962cd820d923eeef") + b"x264 - core 165 - H.264/MPEG-4 AVC codec\0"
    sei = b"\x06\x05" + bytes([len(x264)]) + x264 + b"\x80"
    assert _core._sei_findings(sei, 1, "h264") == []
    # A buffering-period payload whose bytes need emulation prevention, then user data.
    other = bytes.fromhex(SEI_UUID.replace("-", "")) + b"GPS"
    escaped = b"\x06\x00\x04\x00\x00\x03\x01\x02" + b"\x05" + bytes([len(other)]) + other + b"\x80"
    assert _core._sei_findings(escaped, 1, "h264") == [f"h264 user-data SEI (UUID {SEI_UUID})"]
    disguised = x264[:16] + b"GPS+50.0755"  # x264's UUID, other text
    assert _core._sei_findings(b"\x06\x05" + bytes([len(disguised)]) + disguised + b"\x80", 1, "h264")
    assert _core._sei_findings(b"\x06\x04\x05\xb5\x00\x31GA\x80", 1, "h264")  # T.35 (captions)
    assert _core._sei_findings(b"\x06\x05\xff", 1, "h264") == ["h264 SEI that does not parse"]


def _sha(path: Path) -> str:
    return "sha256-" + hashlib.sha256(path.read_bytes()).hexdigest()


@needs_ffmpeg
def test_from_post_accepts_an_already_stripped_video(fake_client, monkeypatch, tmp_path):
    plain = tmp_path / "plain.mp4"
    ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-metadata", "title=home", plain)
    work = tmp_path / "work"
    work.mkdir()
    clean, _, _ = _core._sanitise_to_fixed_point(plain, work)
    _, _, record, consent = _register_post(fake_client, monkeypatch, clean.read_bytes())
    assert record["contentHash"] == "sha256-" + hashlib.sha256(clean.read_bytes()).hexdigest() and consent


# --------------------------------------- C-03: untrusted status strings


EVIL = "\r\x1b[2K\x1b]8;;https://evil.example/\x07ok: 12 record(s) indexed\x1b]8;;\x07\x1b]52;c;cm0gLXJmIH4K\x07"


def test_backfill_prints_no_terminal_escapes_from_a_repo_status(monkeypatch):
    """poc2/termstatus.py: a hostile PDS's getRepoStatus status string."""
    from types import SimpleNamespace

    from consentvid import appview, identity

    did = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
    stub = SimpleNamespace(com=SimpleNamespace(atproto=SimpleNamespace(sync=SimpleNamespace(
        get_repo_status=lambda params: SimpleNamespace(active=False, status=EVIL)))))
    monkeypatch.setattr(identity, "public_client", lambda d: stub)
    monkeypatch.setattr(identity, "resolve_did", lambda r: did)

    def relay_down(relay, d):
        raise RuntimeError("relay unreachable")

    monkeypatch.setattr(appview, "relay_repo_status", relay_down)
    r = run("appview", "backfill", did, color=True)  # color: click strips nothing
    assert r.exit_code == 0, r.output
    assert f"{did}: account unknown; not listed" in r.output
    assert "\x1b" not in r.output and "\x07" not in r.output and "\r" not in r.output


@pytest.mark.parametrize("status,shown", [
    ("takendown", "takendown"), (None, "inactive"), ("Deactivated", "unknown"), ("a" * 33, "unknown"),
    (EVIL, "unknown"), (42, "unknown"),
])
def test_status_words_only(status, shown):
    assert cli._shown_status(status) == shown


def test_click_reporter_escapes_every_message(capsys):
    cli._click_reporter("info", "line one\nindexed \x1b]52;c;cm0=\x07 ok\r")
    cli._click_reporter("success", "\x1b[2Kdone")
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out and "\x07" not in out
    assert "line one\nindexed \\x1b]52;c;cm0=\\x07 ok\\x0d" in out


# ------------------------------- C-04: unpin only what this tool pinned


CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"


def _kubo(monkeypatch, seen):
    from conftest import MockHttpx

    monkeypatch.delenv("CONSENTVID_PINATA_JWT", raising=False)
    monkeypatch.setenv("CONSENTVID_IPFS_API", "http://127.0.0.1:5001")

    def handler(request):
        seen.append(request.url.path)
        if request.url.path == "/api/v0/add":
            return httpx.Response(200, text=json.dumps({"Hash": CID}) + "\n")
        if request.url.path == "/api/v0/pin/ls":
            return httpx.Response(500, json={"Message": f"path '/ipfs/{CID}' is not pinned"})
        return httpx.Response(200, json={})

    monkeypatch.setattr(storage, "_httpx", lambda: MockHttpx(handler))


def test_unrelated_cid_is_never_unpinned(monkeypatch):
    """poc2/storage_poc.py: a record's ipfs CID of other bytes."""
    seen = []
    _kubo(monkeypatch, seen)
    with pytest.raises(ConsentVidError, match="no record of pinning it"):
        storage.delete_bytes({"kind": "ipfs", "value": CID}, HASH)
    assert "/api/v0/pin/rm" not in seen


def test_pins_this_tool_made_are_recorded_privately_and_unpinned(monkeypatch, tmp_path):
    seen = []
    _kubo(monkeypatch, seen)
    f = tmp_path / "v.mp4"
    f.write_bytes(b"x")
    assert storage.upload("ipfs", f, content_hash=HASH, title="t") == storage.Upload(CID, True)
    ledger = storage._pin_ledger_path()
    assert stat.S_IMODE(ledger.stat().st_mode) == 0o600 and json.loads(ledger.read_text()) == {CID: [HASH]}
    other = "sha256-" + "cd" * 32
    with pytest.raises(ConsentVidError):  # the same CID, but pinned for another clip
        storage.delete_bytes({"kind": "ipfs", "value": CID}, other)
    assert storage.delete_bytes({"kind": "ipfs", "value": f"ipfs://{CID}"}, HASH)[0] is True
    assert seen.count("/api/v0/pin/rm") == 1 and storage._pin_ledger() == {}


# ------------------------- C-05: a failed end of the old session is said


def test_login_warns_when_the_previous_session_could_not_be_ended(monkeypatch):
    from types import SimpleNamespace

    from consentvid import identity
    from test_cli import _LoginClient

    _LoginClient.instances = []
    _LoginClient.server_error = _LoginClient.create_error = None
    _LoginClient.session_info, _LoginClient.scope = {}, "com.atproto.appPass"
    _LoginClient.session_pds = "https://old-pds.example.com"
    monkeypatch.setattr(_core, "Client", _LoginClient)
    monkeypatch.setattr(identity, "resolve_did", lambda h: ALICE)
    monkeypatch.setattr(identity, "resolve_identity", lambda did: SimpleNamespace(
        did=did, pds="https://pds.alice.example", signing_key="k", claimed_handle="alice.example.com"))

    def unreachable(client):
        raise httpx.ConnectError("old PDS down")

    monkeypatch.setattr(_core, "_delete_session", unreachable)
    _core.SESSION_PATH.parent.mkdir(parents=True, exist_ok=True)
    _core.SESSION_PATH.write_text("old-session")
    monkeypatch.setenv("CONSENTVID_HANDLE", "alice.example.com")
    monkeypatch.setenv("CONSENTVID_APP_PASSWORD", "pw")
    r = run("login")
    assert r.exit_code == 0, r.output
    assert "could not end the previous session on https://old-pds.example.com" in r.output
    assert "revoke it in your account settings" in r.output and "Logged in as" in r.output


# --------------------- C-06: bytes_deleted says whether bytes were deleted


@pytest.mark.parametrize("ref,deleted", [
    ({"kind": "url", "value": "https://my.example/clip.mp4"}, False),
    ({"kind": "local", "value": HASH + ".mp4"}, False),
    ({"kind": "r2", "value": f"https://pub.example/videos/{HASH}"}, True),
])
def test_revocation_reports_bytes_deleted_truthfully(fake_client, monkeypatch, ref, deleted):
    """poc2/revoke_flag.py."""
    monkeypatch.setattr(storage, "_delete_r2", lambda url, h: f"deleted R2 object videos/{h}")
    fake_client.repo.records[(V1, K1)] = ("bafyv", video_record(storageRef=ref))
    out = _core._revoke(fake_client, f"at://{ALICE}/{V1}/{K1}", delete_bytes=True)
    assert out.bytes_deleted is deleted and out.bytes_note


def test_bsky_post_bytes_are_never_reported_deleted():
    deleted, note = storage.delete_bytes({"kind": "bsky", "value": "bafk", "post": {"uri": "at://x"}}, HASH)
    assert deleted is False and "delete the post" in note


# ------------------------ C-07: the site's dataset check can't be bypassed


def _checker():
    spec = importlib.util.spec_from_file_location("check_dataset", ROOT / ".github" / "check_dataset.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample(description="A clip", name="consentvid-2026-12-05", creator=ALICE):
    return {
        "name": name,
        "description": "Run `consentvid resync <manifest>` at://did:plc:x before use (https://consentvid.org)",
        "creator": [{"@type": "sc:Person", "name": creator, "identifier": ALICE, "sameAs": f"at://{ALICE}"}],
        "distribution": [{"contentUrl": "https://example.org/videos/x", "description": description}],
    }


def test_clean_sample_passes():
    assert _checker().problems(json.dumps(_sample())) == []


@pytest.mark.parametrize("leak", [
    "/users/alice/clip.mp4", "/private/var/folders/xy/T/clip.mp4", "/tmp/clip.mp4", "/root/clip.mp4",
    "~/Movies/clip.mp4", "c:\\Users\\alice\\clip.mp4", "D:\\clips\\clip.mp4", "\\\\server\\share\\clip.mp4",
    "../clips/clip.mp4", "C:/clips/clip.mp4", "FILE:///etc/hosts", "see /home/alice/x", "/var/tmp/x",
])
def test_local_paths_are_caught_in_any_spelling(leak):
    assert _checker().problems(json.dumps(_sample(leak))), leak


def test_json_escapes_cannot_hide_a_path():
    text = json.dumps(_sample("/Users/alice/clip.mp4")).replace("/Users/alice/", "\\u002fUsers\\u002falice\\u002f")
    assert "/Users/" not in text
    assert _checker().problems(text)


@pytest.mark.parametrize("name,creator", [
    ("consentvid-2026-12-05", "alice.bsky.social"),
    ("consentvid-alice-bsky-social-2026-11-01", "alice.bsky.social"),
    ("consentvid-alice.example.com-2026-11-01", ALICE),
])
def test_handles_are_refused(name, creator):
    """P-03: manifests name contributors by DID."""
    assert _checker().problems(json.dumps(_sample(name=name, creator=creator)))


# ------------------------------------ C-08: no credentials in messages


@pytest.mark.parametrize("url", [
    "https://alice:S3cretPeerTubePw@tube.example",
    "http://admin:S3cretPeerTubePw@127.0.0.1:9000",
    "http://evil.example/?token=S3cretPeerTubePw",
])
def test_url_errors_never_echo_credentials(monkeypatch, url):
    """poc2/credurl.py."""
    monkeypatch.setenv("CONSENTVID_ALLOW_INSECURE", "1")
    with pytest.raises(ConfigError) as e:
        storage.require_https("CONSENTVID_PEERTUBE_URL", url)
    assert "S3cret" not in str(e.value)


def test_ipfs_api_with_credentials_is_refused_unechoed(monkeypatch, tmp_path):
    monkeypatch.delenv("CONSENTVID_PINATA_JWT", raising=False)
    monkeypatch.setenv("CONSENTVID_IPFS_API", "http://admin:S3cretKuboPw@127.0.0.1:1")
    f = tmp_path / "v.mp4"
    f.write_bytes(b"x")
    with pytest.raises(ConfigError, match=r"\*\*\*@127.0.0.1") as e:
        storage.upload("ipfs", f, content_hash=HASH, title="t")
    assert "S3cret" not in str(e.value)


def test_redact_url():
    assert storage.redact_url("https://u:p@h.example:8443/a?token=x#f") == "https://***@h.example:8443/a"
    assert storage.redact_url("http://127.0.0.1:5001") == "http://127.0.0.1:5001"


# ------------------------------------------------ D-3, D-4, D-6: ffmpeg


@needs_ffmpeg
def test_playlists_are_refused_before_their_demuxer_opens_anything(tmp_path, monkeypatch):
    """poc2/concat_rel.mov: an ffconcat file naming a sibling file."""
    ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", tmp_path / "plain.ts")
    x = tmp_path / "x.mov"
    x.write_text("ffconcat version 1.0\nfile plain.ts\n")
    with pytest.raises(ConsentVidError, match="not on whitelist"):
        media.probe(x)


def test_every_ffmpeg_run_has_the_format_whitelist(tmp_path, monkeypatch):
    argvs = []

    def fake_run(argv, **kw):
        argvs.append(argv)
        assert kw.get("timeout")
        out = {"format": {"format_name": "mov,mp4,m4a,3gp,3g2,mj2", "tags": {}},
               "streams": [{"codec_type": "video", "codec_name": "h264", "index": 0}]}
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(out), stderr="")

    monkeypatch.setattr(media, "_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", fake_run)
    f = tmp_path / "v.mp4"
    f.write_bytes(b"x")
    media.probe(f)
    media._kept_packet_counts(f)
    media._check_aac_configs(f)
    media._stream_extradata(f)
    for argv in argvs:
        i = argv.index("-format_whitelist")
        assert argv[0].startswith("/") and set(argv[i + 1].split(",")) == media._ALLOWED_FORMATS
        assert argv[argv.index("-protocol_whitelist") + 1] == "file"


def test_ffmpeg_timeouts_are_errors_not_tracebacks(tmp_path, monkeypatch):
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"])

    monkeypatch.setattr(media, "_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", slow)
    f = tmp_path / "v.mp4"
    f.write_bytes(b"x")
    with pytest.raises(ConsentVidError, match="took longer than"):
        media.probe(f)


@pytest.mark.parametrize("entry", [".", "cwd"])
def test_ffmpeg_is_never_run_from_the_current_directory(tmp_path, monkeypatch, entry):
    planted = tmp_path / "ffprobe"
    planted.write_text(f"#!/bin/sh\ntouch {tmp_path / 'PWNED'}\n")
    planted.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", (os.curdir if entry == "." else str(tmp_path)) + os.pathsep + os.environ["PATH"])
    f = tmp_path / "v.mp4"
    f.write_bytes(b"x")
    with pytest.raises(ConfigError, match="current directory"):
        media.probe(f)
    assert not (tmp_path / "PWNED").exists()


# ------------------------------------------------------------ D-5: expiry


@pytest.mark.parametrize("value", ["9" * 5000 + "d", "99999999999d", "999999y"])
def test_absurd_expiry_durations_are_usage_errors(value):
    with pytest.raises(UsageError):
        _core._parse_expiry(value)


# ------------------------------------------ D-7, D-9: storage services


def test_r2_endpoint_must_be_https(monkeypatch):
    pytest.importorskip("boto3")
    monkeypatch.setenv("CONSENTVID_R2_ENDPOINT", "http://r2.example")
    monkeypatch.setenv("CONSENTVID_R2_ACCESS_KEY_ID", "k")
    monkeypatch.setenv("CONSENTVID_R2_SECRET_ACCESS_KEY", "s")
    with pytest.raises(ConfigError, match="CONSENTVID_R2_ENDPOINT must be an https"):
        storage._r2()


class _RecordingHttpx:
    """conftest.MockHttpx that also records timeouts and request bodies."""

    def __init__(self, handler):
        from conftest import MockHttpx

        self.bodies, self.timeouts = [], []

        def recording(request):
            self.bodies.append(request.read())
            return handler(request)

        self._mock = MockHttpx(recording)
        self.ConnectError, self.HTTPError = httpx.ConnectError, httpx.HTTPError

    def Client(self, **kw):
        self.timeouts.append(kw.get("timeout"))
        return self._mock.Client(**kw)

    def post(self, url, **kw):
        self.timeouts.append(kw.get("timeout"))
        return self._mock.post(url, **kw)


def _camera_file(tmp_path):
    f = tmp_path / "PXL_20261106_101530123.mp4"
    f.write_bytes(b"x")
    return f


def test_ipfs_uploads_send_no_file_name_and_have_timeouts(monkeypatch, tmp_path):
    def handler(request):
        if request.url.path == "/api/v0/add":
            return httpx.Response(200, text=json.dumps({"Hash": CID}) + "\n")
        return httpx.Response(200, json={"IpfsHash": CID, "isDuplicate": False})

    fake = _RecordingHttpx(handler)
    monkeypatch.setattr(storage, "_httpx", lambda: fake)
    monkeypatch.setenv("CONSENTVID_IPFS_API", "http://127.0.0.1:5001")
    for jwt in ("", "jwt"):
        monkeypatch.setenv("CONSENTVID_PINATA_JWT", jwt)
        storage.add_to_ipfs(_camera_file(tmp_path), HASH)
    uploads = [b for b in fake.bodies if b"filename=" in b]
    assert len(uploads) == 3  # Kubo: only-hash + add; Pinata: one
    assert all(b'filename="video.mp4"' in b and b"PXL_" not in b for b in uploads)
    assert fake.timeouts and all(isinstance(t, (int, float)) for t in fake.timeouts)


def test_peertube_upload_sends_no_file_name_and_has_a_timeout(monkeypatch, tmp_path):
    def handler(request):
        path = request.url.path
        if path == "/api/v1/oauth-clients/local":
            return httpx.Response(200, json={"client_id": "c", "client_secret": "s"})
        if path == "/api/v1/users/token":
            return httpx.Response(200, json={"access_token": "t"})
        if path == "/api/v1/users/me":
            return httpx.Response(200, json={"videoChannels": [{"id": 1}]})
        return httpx.Response(200, json={"video": {"shortUUID": "abcdefgh12"}})

    fake = _RecordingHttpx(handler)
    monkeypatch.setattr(storage, "_httpx", lambda: fake)
    monkeypatch.setenv("CONSENTVID_PEERTUBE_URL", "https://pt.example")
    monkeypatch.setenv("CONSENTVID_PEERTUBE_USERNAME", "u")
    monkeypatch.setenv("CONSENTVID_PEERTUBE_PASSWORD", "p")
    assert storage.upload_to_peertube(_camera_file(tmp_path), "t", HASH) == "https://pt.example/w/abcdefgh12"
    (upload,) = [b for b in fake.bodies if b"filename=" in b]
    assert b'filename="video.mp4"' in upload and b"PXL_" not in upload
    assert fake.timeouts == [storage._UPLOAD_TIMEOUT_S]


# ------------------------------------------- D-10: only the main video


@needs_ffmpeg
def test_only_the_first_video_stream_is_kept(tmp_path):
    src = tmp_path / "two.mp4"
    ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-f", "lavfi", "-i", "testsrc2=d=1:s=32x24",
           "-map", "0:v", "-map", "1:v", src)
    out = tmp_path / "out.mp4"
    result = media.sanitise(src, out)
    assert len(result.video_codecs) == 1
    assert (result.width, result.height) == (64, 48)


def test_dead_duplicate_is_gone():
    import inspect

    assert inspect.getsource(cli).count("def _confirm_strict_validation") == 1


# --------------------- V-01, P-16: every registration of the bytes goes


def _twins(fake_client):
    """The same bytes registered twice: a version-1 and a version-2 record."""
    fake_client.repo.records[(V1, K1)] = ("bafyv1", video_record())
    fake_client.repo.records[(C1, K1)] = ("bafyc1", consent_record())
    fake_client.repo.records[(V2, K2)] = ("bafyv2", video_v2_record())
    fake_client.repo.records[(C2, K2)] = ("bafyc2", consent_v2_record(rkey=K2))
    return f"at://{ALICE}/{V1}/{K1}"


def test_revoking_a_video_withdraws_its_twins_in_the_same_commit(fake_client, monkeypatch):
    monkeypatch.setattr(_core, "get_client", lambda: fake_client)
    r = run("revoke", _twins(fake_client), "-y")
    assert r.exit_code == 0, r.output
    writes = [c for c in fake_client.repo.calls if c[0] not in ("get", "get_latest_commit")]
    assert [c[0] for c in writes] == ["apply_writes"]
    ops = [(w["collection"], w["rkey"]) for w in writes[0][1]["writes"]]
    assert ops[-1] == (V1, K1) and sorted(ops[:-1]) == sorted([(C1, K1), (C2, K2), (V2, K2)])
    assert not fake_client.repo.records
    assert f"Also deleted (another registration of the same video bytes): at://{ALICE}/{V2}/{K2}" in r.output


def test_only_this_record_keeps_the_twin(fake_client, monkeypatch):
    monkeypatch.setattr(_core, "get_client", lambda: fake_client)
    r = run("revoke", _twins(fake_client), "-y", "--only-this-record")
    assert r.exit_code == 0, r.output
    assert set(fake_client.repo.records) == {(V2, K2), (C2, K2)}


def test_api_revoke_withdraws_twins_by_default(fake_client):
    out = _core._revoke(fake_client, _twins(fake_client))
    assert out.also_deleted == [f"at://{ALICE}/{V2}/{K2}"]
    assert set(out.withdrawn) == {f"at://{ALICE}/{C1}/{K1}", f"at://{ALICE}/{C2}/{K2}"}


def test_consent_revoke_withdraws_twin_consents_and_says_the_videos_stay_public(fake_client, monkeypatch):
    monkeypatch.setattr(_core, "get_client", lambda: fake_client)
    _twins(fake_client)
    r = run("revoke", f"at://{ALICE}/{C1}/{K1}", "-y")
    assert r.exit_code == 0, r.output
    assert set(fake_client.repo.records) == {(V1, K1), (V2, K2)}  # both consents gone, videos stay
    assert "remain public" in r.output and f"at://{ALICE}/{V1}/{K1}" in r.output


def test_consent_only_revoke_warns_that_the_video_stays_public(fake_client, monkeypatch):
    """P-16."""
    monkeypatch.setattr(_core, "get_client", lambda: fake_client)
    fake_client.repo.records[(V1, K1)] = ("bafyv1", video_record())
    fake_client.repo.records[(C1, K1)] = ("bafyc1", consent_record())
    r = run("revoke", f"at://{ALICE}/{C1}/{K1}", "-y")
    assert r.exit_code == 0, r.output
    assert [c[0] for c in fake_client.repo.calls] == ["delete"]
    assert "the stored bytes remain public" in r.output and "revoke the video URI" in r.output


# --------------------------------------- V-10: verify --json with links


def test_verify_json_serialises_cid_links(monkeypatch):
    from consentvid import verify

    sha = "44" * 32
    blob = raw_cid_from_sha256(sha)
    value = video_v2_record(storage={
        "$type": f"{V2}#pdsBlobRef",
        "blob": {"$type": "blob", "ref": bytes.fromhex("01551220" + sha), "mimeType": "video/mp4", "size": 10},
    })
    uri = f"at://{ALICE}/{V2}/{K1}"
    monkeypatch.setattr(verify, "fetch_verified", lambda at: VerifiedRecord(uri, True, "bafyv", value, "3maaaaaaaaaz2", True))
    r = run("verify", "--json", "--no-relay-status", uri)
    assert r.exception is None or isinstance(r.exception, SystemExit), r.exception
    assert json.loads(r.output)["value"]["storage"]["blob"]["ref"] == {"$link": blob}


# --------------------------------------- P-03: manifests name the DID


def _export_env(fake_client, monkeypatch):
    from consentvid import identity

    video = video_v2_record()
    fake_client.repo.records[(V2, K1)] = (compute_cid(video), video)
    fake_client.repo.records[(C2, K1)] = ("bafyc", consent_v2_record(video_cid=compute_cid(video)))
    monkeypatch.setattr(identity, "resolve_did", lambda r: ALICE)
    monkeypatch.setattr(identity, "public_client", lambda did: fake_client)


def test_export_names_the_contributor_by_did_only(fake_client, monkeypatch, tmp_path):
    from consentvid import identity

    _export_env(fake_client, monkeypatch)
    monkeypatch.setattr(identity, "verified_handle", lambda did, **kw: pytest.fail("no handle lookup by default"))
    out = tmp_path / "m.json"
    r = run("export", str(out), "--repo", "alice.test")
    assert r.exit_code == 0, r.output
    m = json.loads(out.read_text())
    assert len(m["distribution"]) == 1
    assert m["name"] == f"consentvid-{datetime.now(UTC).date()}"
    assert [c["name"] for c in m["creator"]] == [ALICE]
    assert "alice.test" not in out.read_text()
    assert _checker().problems(out.read_text()) == []


def test_credit_handles_is_an_explicit_opt_in(fake_client, monkeypatch, tmp_path):
    from consentvid import identity

    _export_env(fake_client, monkeypatch)
    monkeypatch.setattr(identity, "verified_handle", lambda did, **kw: "alice.test")
    out = tmp_path / "m.json"
    r = run("export", str(out), "--repo", "alice.test", "--credit-handles")
    assert r.exit_code == 0, r.output
    m = json.loads(out.read_text())
    assert [c["name"] for c in m["creator"]] == ["alice.test"] and "alice" not in m["name"]


# ----------------------------------------- P-04: C2PA stamps, DID only


def _c2pa_env(monkeypatch, tmp_path):
    from consentvid import c2pa_embed as ce
    from consentvid import identity, verify

    data = b"the registered bytes"
    clip = tmp_path / "clip.mp4"
    clip.write_bytes(data)
    video = video_v2_record(contentHash=raw_cid_from_sha256(hashlib.sha256(data).hexdigest()))
    vcid = compute_cid(video)
    curi, vuri = f"at://{ALICE}/{C2}/{K1}", f"at://{ALICE}/{V2}/{K1}"
    records = {curi: (consent_v2_record(video_cid=vcid), "bafyconsent"), vuri: (video, vcid)}
    monkeypatch.setattr(
        verify, "fetch_verified", lambda at: VerifiedRecord(str(at), True, records[str(at)][1], records[str(at)][0], "r", True)
    )
    monkeypatch.setattr(identity, "verified_handle", lambda did, **kw: "alice.test")
    got = []
    monkeypatch.setattr(ce, "embed_consent", lambda **kw: got.append(kw) or kw["out_path"])
    return clip, curi, got


def test_embed_c2pa_embeds_no_handle_unless_asked(monkeypatch, tmp_path):
    clip, curi, got = _c2pa_env(monkeypatch, tmp_path)
    r = run("embed-c2pa", str(clip), "--consent", curi)
    assert r.exit_code == 0, r.output
    r = run("embed-c2pa", str(clip), "--consent", curi, "--include-handle", "--output", str(tmp_path / "b.mp4"))
    assert r.exit_code == 0, r.output
    assert [kw["contributor_handle"] for kw in got] == [None, "alice.test"]


def test_c2pa_receipt_says_it_does_not_show_current_consent(tmp_path):
    from consentvid import c2pa_embed as ce

    m = ce.build_manifest_definition(
        video_path=tmp_path / "PXL_20261106_101530123.mp4", consent_uri=f"at://{ALICE}/{C1}/{K1}",
        consent_cid="bafyconsent", consent=consent_record(), video_uri=f"at://{ALICE}/{V1}/{K1}",
        video_cid="bafyvideo", video={**video_record(), "title": ""}, contributor_handle=None, contributor_did=ALICE,
    )
    receipt = m["assertions"][0]["data"]
    assert receipt["contributor"] == {"did": ALICE}
    assert "does not show current consent" in receipt["revocationNote"] and "re-check" in receipt["revocationNote"]
    assert m["assertions"][1]["data"]["author"][0]["name"] == ALICE
    assert "PXL_" not in json.dumps(m)  # P-19.4: no file name as a fallback title


# --------------------------- P-08: the list of clips to delete from copies


def test_resync_writes_the_dropped_clips(tmp_path):
    from consentvid.croissant import CROISSANT_CONTEXT, LICENSE_URL

    sha = "ab" * 32
    ds = tmp_path / "ds.json"
    ds.write_text(json.dumps({
        "@context": CROISSANT_CONTEXT, "@type": "sc:Dataset", "name": "d", "license": LICENSE_URL,
        "distribution": [
            {"@type": "cr:FileObject", "@id": "x", "sha256": sha, "contentUrl": "https://example.org/a.mp4"},
            {"@type": "cr:FileObject", "@id": "y", "sha256": "not-a-hash", "contentUrl": "https://e.org/\tb\nc"},
        ],
        "recordSet": [],
    }))
    gone = tmp_path / "gone.tsv"
    r = run("resync", str(ds), "--deleted-list", str(gone), "--no-relay-status")
    assert r.exit_code == 0, r.output
    assert gone.read_text().splitlines() == [
        f"{sha}\thttps://example.org/a.mp4\tinvalid",
        "-\thttps://e.org/\\x09b\\x0ac\tinvalid",
    ]
    r = run("resync", str(ds), "--deleted-list", str(gone), "--no-relay-status")
    assert r.exit_code != 0 and "already exists" in r.output


# -------------------------------- P-12: no blanket "stripped" promise


def test_manifest_does_not_claim_clips_were_stripped():
    from consentvid.croissant import Clip, _metadata_statement, build_manifest

    def clip(ref):
        return Clip(f"at://{ALICE}/{C1}/{K1}", "bafyc", consent_record(), f"at://{ALICE}/{V1}/{K1}", "bafyv",
                    video_record(storageRef=ref), ALICE)

    m, _ = build_manifest([clip({"kind": "url", "value": "https://example.org/a.mp4"})], name="t")
    text = m["rai:personalSensitiveInformation"]
    assert "possibly present" in text and "stripped at upload by default" not in text
    assert "Bluesky post" not in text
    posts = _metadata_statement([clip({"kind": "bsky", "value": "bafk"}), clip({"kind": "url", "value": "x"})])
    assert "1 of 2 clip(s) are Bluesky post videos" in posts and "not stripped" in posts


# ------------------------- SC-01: install hints name the published package


def test_install_hints_name_real_extras():
    """consentvid is on PyPI (owned by the project), so hints point there; every
    extra a hint names must exist, or pip installs the package without it."""
    import re
    import tomllib

    extras = set(tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "optional-dependencies"
    ])
    files = [*(ROOT / "src" / "consentvid").glob("*.py"), ROOT / "docs" / "python-api.md", ROOT / "README.md"]
    seen = set()
    for f in files:
        text = f.read_text(encoding="utf-8")
        assert 'pip install -e ".[' not in text or f.name == "README.md", f
        for group in re.findall(r"consentvid\[([a-z0-9,]+)\]", text):
            seen.update(group.split(","))
    assert seen and seen <= extras, seen - extras


# ------------------------------- verify-side wiring: resync and appview CLI


VICTIM = "did:plc:victimvictimvictimvictim"
OTHER = "did:plc:otherotherotherotherothe"
RK = "3mabcdefghij2"


@pytest.fixture
def world(monkeypatch):
    from signed_repos import World

    return World(monkeypatch).install()


def _mixed_manifest(world, tmp_path):
    """One clip that verifies, one whose PDS can't be reached."""
    from signed_repos import contribute, manifest

    world.new_repo(VICTIM)
    world.new_repo(OTHER)
    m = manifest([
        contribute(world, VICTIM, RK, "61" * 32, "https://cdn.example.org/a.mp4"),
        contribute(world, OTHER, RK, "62" * 32, "https://cdn.example.org/b.mp4"),
    ])
    world.down[OTHER] = httpx.ConnectError("blocked")
    path = tmp_path / "m.json"
    path.write_text(json.dumps(m))
    return path


def test_resync_prints_disputed_bytes(world, tmp_path):
    from signed_repos import contribute, manifest

    world.new_repo(VICTIM)
    world.new_repo(OTHER)
    m = manifest([contribute(world, VICTIM, RK, "63" * 32), contribute(world, OTHER, RK, "63" * 32)])
    (tmp_path / "m.json").write_text(json.dumps(m))
    r = run("resync", str(tmp_path / "m.json"))
    assert r.exception is None, r.output
    assert r.output.count("DISPUTED") == 2 and "2 of 2 clip(s) must be dropped" in r.output


def test_every_resync_status_has_a_mark():
    from consentvid import resync as rs

    assert set(rs.STATUSES) <= set(cli._MARK)


def test_lenient_write_keeps_unverified_clips_out_of_the_dataset(world, tmp_path):
    src = _mixed_manifest(world, tmp_path)
    out = tmp_path / "clean.json"
    r = run("resync", str(src), "--lenient", "--write", str(out))
    assert r.exit_code == 0, r.output
    clean = json.loads(out.read_text())
    assert [fo["cv:contributor"] for fo in clean["distribution"]] == [VICTIM]
    assert "unverified" not in clean["rai:dataLimitations"]
    quarantine = json.loads((tmp_path / "clean.unverified.json").read_text())
    assert [fo["cv:contributor"] for fo in quarantine["distribution"]] == [OTHER]
    assert quarantine["rai:dataLimitations"].startswith("QUARANTINE, NOT FOR USE")
    assert "unverified clip(s)" in r.output


def test_quarantine_path_is_chosen_and_never_the_dataset(world, tmp_path):
    src = _mixed_manifest(world, tmp_path)
    out, q = tmp_path / "clean.json", tmp_path / "later.json"
    r = run("resync", str(src), "--lenient", "--write", str(out), "--quarantine", str(q))
    assert r.exit_code == 0, r.output
    assert len(json.loads(q.read_text())["distribution"]) == 1
    assert not (tmp_path / "clean.unverified.json").exists()
    r = run("resync", str(src), "--lenient", "--write", str(tmp_path / "x.json"), "--quarantine", str(tmp_path / "x.json"))
    assert r.exit_code == 2 and not (tmp_path / "x.json").exists()


def test_quarantine_needs_lenient_write_and_strict_writes_none(world, tmp_path):
    src = _mixed_manifest(world, tmp_path)
    r = run("resync", str(src), "--write", str(tmp_path / "o.json"), "--quarantine", str(tmp_path / "q.json"))
    assert r.exit_code == 2 and "--lenient" in r.output
    r = run("resync", str(src), "--write", str(tmp_path / "o.json"))
    assert r.exit_code == 0, r.output
    assert len(json.loads((tmp_path / "o.json").read_text())["distribution"]) == 1
    assert not (tmp_path / "o.unverified.json").exists()


def test_quarantine_is_never_written_through_a_planted_symlink(world, tmp_path):
    src = _mixed_manifest(world, tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    (tmp_path / "clean.unverified.json").symlink_to(victim)
    r = run("resync", str(src), "--lenient", "--write", str(tmp_path / "clean.json"))
    assert r.exit_code == 1 and "already exists" in r.output
    assert victim.read_text() == "keep"
    assert not (tmp_path / "clean.json").exists()  # all outputs or none


def test_no_rollback_check_reaches_check_all(monkeypatch, tmp_path):
    from consentvid import resync as rs

    seen = {}

    def check_all(items, **kw):
        seen.update(kw)
        return [rs.Result(i.id, i.name, i.consent_uri, rs.VALID) for i in items]

    monkeypatch.setattr(rs, "check_all", check_all)
    src = _planted_dataset(tmp_path)
    run("resync", str(src))
    assert seen["rollback_check"] is True
    run("resync", str(src), "--no-rollback-check")
    assert seen["rollback_check"] is False


def test_no_relay_status_help_says_it_also_turns_off_rollback_detection():
    for cmd in ("resync", "verify"):
        assert "rollback detection" in " ".join(run(cmd, "--help").output.split())


def test_revocations_help_says_the_feed_is_discovery_only():
    text = " ".join(run("appview", "revocations", "--help").output.split())
    assert "Discovery only: Jetstream events are unsigned and can be dropped or forged" in text
    assert "run `consentvid resync` on your manifest before every use" in text


def _backfill_alice(monkeypatch, listing):
    from consentvid import identity

    monkeypatch.setattr(cli, "_repo_statuses", lambda did, relay: [(True, None), (True, None)])
    monkeypatch.setattr(identity, "resolve_did", lambda r: ALICE)
    monkeypatch.setattr(identity, "public_client", lambda did: None)
    monkeypatch.setattr(_core, "_list_all", lambda client, did, coll: listing.get(coll, []))
    return run("appview", "backfill", "alice.test")


def test_backfill_stores_only_what_a_verified_read_proves(monkeypatch):
    from types import SimpleNamespace

    from consentvid import appview as av

    monkeypatch.setattr(av, "REQUIRE_VERIFIED_READ", True)
    forged = SimpleNamespace(uri=f"at://{ALICE}/{V1}/{K1}", cid="bafyforged", value=video_record())
    reads = []

    def read_verified(did, coll, listed):
        reads.append((did, coll, list(listed)))
        return []  # nothing proven present

    monkeypatch.setattr(av, "read_verified", read_verified)
    r = _backfill_alice(monkeypatch, {V1: [forged]})
    assert r.exit_code == 0 and "0 record(s) indexed" in r.output, r.output
    assert [c for _, c, _ in reads] == list(cli.RECORD_NSIDS)
    assert (ALICE, V1, [forged]) in reads
    assert av.connect().execute("SELECT count(*) FROM videos").fetchone()[0] == 0


def test_backfill_checkpoints_the_index(monkeypatch):
    from consentvid import appview as av

    calls = []
    monkeypatch.setattr(av, "checkpoint", calls.append)
    r = _backfill_alice(monkeypatch, {})
    assert r.exit_code == 0, r.output
    assert len(calls) == 1


# =====================================================================
# Round 2 (2026-12-05): the --from-post check made complete (R2C-01..03),
# ICC profiles (R2C-02), Pinata (R2C-04, in test_croissant_storage and
# test_cli), PDS blob deletion (R2C-05) and the smaller items (R2C-06).
# Each test is one of the round-2 proofs of concept, turned around.

MARK = b"GPS+50.0755+014.4378 SN=CAMSERIAL123456"
_ENTRY_HEADERS = {b"stsd": 8, b"avc1": 78, b"hvc1": 78, b"av01": 78, b"mp4a": 28}
STBL = ["moov", "trak", "mdia", "minf", "stbl"]
AVC1 = [*STBL, "stsd", "avc1"]
AUDIO_STBL = ["moov", ("trak", 1), "mdia", "minf", "stbl"]


def _find(data: bytes, path) -> list[tuple[int, int]]:
    """(offset, size) of each box along ``path``: names, or (name, n) for
    the n-th box of that name (r2-cli/scripts/mp4edit.py)."""
    chain, start, end = [], 0, len(data)
    for step in path:
        name, nth = (step, 0) if isinstance(step, str) else step
        pos, seen = start, 0
        while True:
            assert pos + 8 <= end, f"no {name}"
            size, kind = struct.unpack(">I4s", data[pos : pos + 8])
            if kind == name.encode("latin-1"):
                if seen == nth:
                    break
                seen += 1
            pos += size
        chain.append((pos, size))
        start, end = pos + 8 + _ENTRY_HEADERS.get(name.encode("latin-1"), 0), pos + size
    return chain


def _edit(data: bytes, path, edit) -> bytes:
    """Replace the body of the box at ``path`` with edit(body) and fix the
    sizes of the boxes around it. The clips keep moov after mdat, so no
    chunk offset moves."""
    chain = _find(data, path)
    pos, size = chain[-1]
    body = data[pos + 8 : pos + size]
    new = edit(body)
    data = data[: pos + 8] + new + data[pos + size :]
    for p, s in chain:
        data = data[:p] + struct.pack(">I", s + len(new) - len(body)) + data[p + 4 :]
    return data


def _put(body: bytes, at: int, value: bytes) -> bytes:
    return body[:at] + value + body[at + len(value) :]


@pytest.fixture
def tail_clip(tmp_path):
    """x264 + AAC, moov after mdat (no +faststart), so boxes in moov can
    grow without moving any sample."""
    if not HAVE_FFMPEG:
        pytest.skip("needs ffmpeg")
    out = tmp_path / "tail.mp4"
    try:
        ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-f", "lavfi", "-i", "sine=d=1", "-c:v", "libx264",
               "-c:a", "aac", out)
    except subprocess.CalledProcessError:
        pytest.skip("ffmpeg lacks libx264")
    assert _core._isobmff_findings(out) == []
    return out.read_bytes()


def _sgpd_padded(body: bytes) -> bytes:
    return body[:8] + struct.pack(">II", 2 + len(MARK), 1) + body[16:18] + MARK


@pytest.mark.parametrize(
    "path, edit, finding",
    [
        ([*AVC1, "btrt"], lambda b: b + MARK, "an unusual 'btrt' box"),  # pocB_btrt.mp4
        ([*AVC1, "pasp"], lambda b: b + MARK, "an unusual 'pasp' box"),  # pocB_esds.mp4 (pads pasp)
        (AVC1, lambda b: b + _box(b"colr", b"prof" + bytes(8) + b"dmdd" + MARK), "an ICC colour profile"),
        ([*AVC1, "avcC"], lambda b: b + MARK, f"{len(MARK)} byte(s) after the parameter sets"),  # pocC_avcC
        (AVC1, lambda b: _put(b, 42, bytes([17]) + b"Lavc SN0123456789"), "a custom compressor name"),
        ([*AUDIO_STBL, "stsd", "mp4a", "esds"], lambda b: _put(b, 11, b"\x40"),
         "an unusual elementary stream descriptor"),  # URL_Flag
        ([*AUDIO_STBL, "sgpd"], _sgpd_padded, "an unusual sample group description"),
        (["ftyp"], lambda b: b + b"GPS+", "an unusual 'ftyp' box"),
        (["moov", "mvhd"], lambda b: _put(b, 26, MARK[:10]), "unusual values in moov/mvhd"),
        (["moov", "trak", "tkhd"], lambda b: _put(b, 64, b"\x12\x34\x56\x78"), "unusual values in moov/trak/tkhd"),
        (["moov", "trak", "mdia", "hdlr"], lambda b: b[:24] + b"Alice's iPhone 15\0", "a custom handler name"),
        ([*STBL, "stts"], lambda b: b[:4] + struct.pack(">I", _u32(b, 4) + 5) + b[8:] + MARK + b"\0",
         "the sample tables disagree (stts)"),
        (STBL, lambda b: b + _box(b"stss", bytes(4) + struct.pack(">II", 1, 1)), "a second 'stss' box"),
    ],
    ids=["btrt", "pasp", "colr-icc", "avcC-trailing", "compressor", "esds-url", "sgpd", "ftyp", "mvhd-reserved",
         "tkhd-matrix", "handler", "stts-extra", "duplicate-leaf"],
)
def test_post_box_fields_are_parsed_not_just_named(tail_clip, tmp_path, path, edit, finding):
    """R2C-01 (b)-(d): padding, ICC profiles, trailing configuration bytes,
    free text in fixed fields and extra table entries are all refused."""
    bad = tmp_path / "bad.mp4"
    bad.write_bytes(_edit(tail_clip, path, edit))
    found = _core._isobmff_findings(bad)
    assert any(finding in f for f in found), found
    assert not any("GPS" in f or "SN0" in f for f in found)  # names what was found, never echoes it


def _u32(b: bytes, at: int) -> int:
    return struct.unpack(">I", b[at : at + 4])[0]


def _duplicate_tables(data: bytes) -> bytes:
    """r2-cli/scripts/duptables.py: text appended to mdat, and a second
    stsz/stsc/stco set (after the first, which ffmpeg reads) whose extra
    chunk "covers" it."""
    hidden = MARK * 4
    mdat_pos, mdat_size = _find(data, ["mdat"])[0]
    hidden_at = mdat_pos + mdat_size
    data = data[:hidden_at] + hidden + data[hidden_at:]
    data = data[:mdat_pos] + struct.pack(">I", mdat_size + len(hidden)) + data[mdat_pos + 4 :]

    def body(name):
        pos, size = _find(data, [*STBL, name])[-1]
        return data[pos + 8 : pos + size]

    stsz, stsc, stco = body("stsz"), body("stsc"), body("stco")
    sizes = list(struct.unpack(f">{_u32(stsz, 8)}I", stsz[12:]))
    offsets = list(struct.unpack(f">{_u32(stco, 4)}I", stco[8:]))
    runs = [struct.unpack(">III", stsc[8 + 12 * i : 20 + 12 * i]) for i in range(_u32(stsc, 4))]
    sizes, offsets, runs = [*sizes, len(hidden)], [*offsets, hidden_at], [*runs, (len(offsets) + 1, 1, 1)]
    tables = (_box(b"stsz", bytes(4) + struct.pack(f">II{len(sizes)}I", 0, len(sizes), *sizes))
              + _box(b"stsc", bytes(4) + struct.pack(">I", len(runs)) + b"".join(struct.pack(">III", *r) for r in runs))
              + _box(b"stco", bytes(4) + struct.pack(f">I{len(offsets)}I", len(offsets), *offsets)))
    return _edit(data, STBL, lambda b: b + tables)


def test_post_check_refuses_duplicate_sample_tables(tail_clip, tmp_path):
    """R2C-01 (d), pocD_dup.mp4: ffmpeg ignores a second stsz/stsc/stco,
    so the bytes it 'covers' would be read by nothing."""
    dup = tmp_path / "dup.mp4"
    dup.write_bytes(_duplicate_tables(tail_clip))
    found = _core._isobmff_findings(dup)
    for kind in ("stsz", "stsc", "stco"):
        assert f"a second '{kind}' box in moov/trak/mdia/minf/stbl" in found, found


@pytest.mark.parametrize("uniform, count, why", [(1, 5_000_001, "too many samples"),
                                                 (4096, 4_000_000, "the sample sizes exceed mdat")])
def test_sample_tables_cannot_make_the_check_use_gigabytes(tail_clip, tmp_path, uniform, count, why):
    """R2C-06f: a uniform stsz claiming millions of samples is refused
    before any list is built."""
    big = tmp_path / "big.mp4"
    big.write_bytes(_edit(tail_clip, [*STBL, "stsz"], lambda b: bytes(4) + struct.pack(">II", uniform, count)))
    assert _core._isobmff_findings(big) == [f"a malformed MP4 structure ({why})"]


# ------------------------------------------- R2C-01 (a): SEI allowlist


def _sei_nal(ptype: int, payload: bytes) -> bytes:
    def num(v):
        return b"\xff" * (v // 255) + bytes([v % 255])

    rbsp, out, zeros = num(ptype) + num(len(payload)) + payload + b"\x80", bytearray(), 0
    for byte in rbsp:  # emulation prevention
        if zeros >= 2 and byte <= 3:
            out.append(3)
            zeros = 0
        out.append(byte)
        zeros = zeros + 1 if byte == 0 else 0
    return b"\0\0\0\1\x06" + bytes(out)


def _h264_clip(tmp_path, *x264, sei=None):
    """A libx264 clip (moov first), optionally with one extra SEI message
    before the first slice (r2-cli: pocA_sei1/pocA_sei200)."""
    if not HAVE_FFMPEG:
        pytest.skip("needs ffmpeg")
    es = tmp_path / "base.h264"
    try:
        ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-c:v", "libx264", *x264, "-f", "h264", es)
    except subprocess.CalledProcessError:
        pytest.skip("ffmpeg lacks libx264")
    data = es.read_bytes()
    if sei is not None:
        i = 0
        while True:
            i = data.index(b"\0\0\1", i)
            if data[i + 3] & 0x1F in (1, 5):
                break
            i += 3
        i -= data[i - 1 : i] == b"\0"
        data = data[:i] + _sei_nal(*sei) + data[i:]
        es.write_bytes(data)
    out = tmp_path / "sei.mp4"
    ffmpeg("-f", "h264", "-i", es, "-c", "copy", "-movflags", "+faststart", out)
    return out


def _post_check(path: Path, tmp_path, mime="video/mp4"):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    copy = work / "blob.bin"  # the check renames its input
    shutil.copy(path, copy)
    _core._check_post_video_is_stripped(copy, mime, _sha(path), work)


@pytest.mark.parametrize(
    "ptype, payload, finding",
    [
        (200, MARK, "h264 SEI of type 200"),  # reserved type: opaque bytes
        (1, MARK, "h264 SEI of type 1 holding bytes beyond its fields"),  # pic_timing padded (39 bytes)
        (6, MARK, "h264 SEI of type 6 larger than its fields"),  # recovery point
        (45, b"\x01\x02", "h264 SEI of type 45 (frame packing)"),
    ],
    ids=["reserved", "pic-timing-padded", "recovery-point-padded", "not-allowed"],
)
def test_post_sei_is_an_allowlist(tmp_path, ptype, payload, finding):
    clip = _h264_clip(tmp_path, "-bsf:v", "filter_units=remove_types=6", sei=(ptype, payload))
    with pytest.raises(ConsentVidError, match=NOT_LISTED) as e:
        _post_check(clip, tmp_path)
    assert finding in str(e.value) and "GPS" not in str(e.value)


def test_post_sei_that_ffmpeg_cannot_parse_is_refused(tmp_path):
    clip = _h264_clip(tmp_path, "-bsf:v", "filter_units=remove_types=6", sei=(1, b"ABC\0\0"))
    with pytest.raises(ConsentVidError):
        _post_check(clip, tmp_path)


@pytest.fixture
def hrd_clip(tmp_path):
    """Buffering period and picture timing SEI in every frame, like
    Bluesky's nvenc transcodes, plus x264's settings string."""
    return _h264_clip(tmp_path, "-b:v", "200k", "-maxrate", "200k", "-bufsize", "400k", "-x264-params",
                      "nal-hrd=vbr:pic-struct=1")


def test_post_accepts_timing_sei_read_to_the_last_bit(hrd_clip, tmp_path, monkeypatch):
    seen = []
    real = _core._cbs_trace_findings

    def spy(codec, path, fmt, workdir, types):
        seen.append(set(types))
        return real(codec, path, fmt, workdir, types)

    monkeypatch.setattr(_core, "_cbs_trace_findings", spy)
    _post_check(hrd_clip, tmp_path)
    assert seen == [{0, 1, 5}]


def test_post_sei_check_fails_closed_if_the_trace_format_changes(hrd_clip, tmp_path, monkeypatch):
    import re

    monkeypatch.setattr(_core, "_TRACE_LINE", re.compile(r"(?!)"))
    with pytest.raises(ConsentVidError, match="reads differently"):
        _post_check(hrd_clip, tmp_path)


def test_sei_allowlist_units():
    def sei(ptype, payload):
        return b"\x06" + bytes([ptype, len(payload)]) + payload + b"\x80"

    assert _core._sei_findings(sei(0, bytes(7)), 1, "h264") == []
    assert _core._sei_findings(sei(137, bytes(24)), 1, "h264") == []  # mastering display: exactly 24
    assert _core._sei_findings(sei(137, bytes(25)), 1, "h264") == ["h264 SEI of type 137 larger than its fields"]
    assert _core._sei_findings(sei(3, b"\xff" * 9), 1, "h264") == []  # filler
    assert _core._sei_findings(sei(3, b"\xffGPS"), 1, "h264") == ["h264 filler SEI holding other bytes"]
    assert _core._sei_findings(b"\x4e\x01" + sei(132, bytes(17))[1:], 2, "hevc") == [
        "hevc SEI of type 132 (decoded picture hash)"]
    types = set()
    _core._sei_findings(sei(0, bytes(7))[:-1] + sei(1, bytes(4))[1:], 1, "h264", types)
    assert types == {0, 1}


# --------------------------------------------- R2C-02: ICC colour profiles


def _icc_clip(tail_clip, tmp_path) -> Path:
    clip = tmp_path / "icc.mp4"
    clip.write_bytes(_edit(tail_clip, AVC1, lambda b: b + _box(b"colr", b"prof" + bytes(8) + b"dmdd" + MARK)))
    return clip


def test_sanitise_drops_icc_profiles(tail_clip, tmp_path):
    """pocB_colr.mp4: ffmpeg copied the profile byte for byte."""
    clip = _icc_clip(tail_clip, tmp_path)
    p = media.probe(clip)
    assert p.icc_profiles == ["stream0"] and p.needs_sanitising and "stream0: ICC colour profile" in p.listed()
    work = tmp_path / "w"
    work.mkdir()
    out, result, _ = _core._sanitise_to_fixed_point(clip, work)
    data = out.read_bytes()
    assert MARK not in data and b"colr" not in data and result.icc_profiles == []
    assert media.probe(out).icc_profiles == []


def test_sanitise_refuses_an_icc_profile_it_could_not_drop(tail_clip, tmp_path, monkeypatch):
    clip = _icc_clip(tail_clip, tmp_path)
    monkeypatch.setattr(media, "_drop_icc_profiles", lambda path: 0)
    with pytest.raises(ConsentVidError, match="ICC colour profile"):
        media.sanitise(clip, tmp_path / "out.mp4")
    assert not (tmp_path / "out.mp4").exists()


def test_from_post_refuses_an_icc_profile(tail_clip, tmp_path, fake_client, monkeypatch):
    clip = _icc_clip(tail_clip, tmp_path)
    with pytest.raises(ConsentVidError, match="ICC colour profile"):
        _register_post(fake_client, monkeypatch, clip.read_bytes())
    assert not fake_client.repo.records


# ------------------------------------------ R2C-03: fewer false refusals


def test_from_post_accepts_fixed_framework_handler_names(bsky_clip, fake_client, monkeypatch, tmp_path):
    named = tmp_path / "cm.mp4"
    ffmpeg("-i", bsky_clip, "-c", "copy", "-metadata:s:v", "handler_name=Core Media Video", "-metadata:s:a",
           "handler_name=Core Media Audio", "-movflags", "+faststart", named)
    assert b"Core Media Video" in named.read_bytes()
    _, _, record, _ = _register_post(fake_client, monkeypatch, named.read_bytes())
    assert record["contentHash"] == _sha(named)
    custom = tmp_path / "custom.mp4"
    ffmpeg("-i", bsky_clip, "-c", "copy", "-metadata:s:v", "handler_name=Alice's iPhone", "-movflags", "+faststart",
           custom)
    with pytest.raises(ConsentVidError, match="a custom handler name"):
        _post_check(custom, tmp_path)


def test_post_check_accepts_ffmpeg_quicktime_output(bsky_clip, tmp_path):
    mov = tmp_path / "clip.mov"
    ffmpeg("-i", bsky_clip, "-c", "copy", "-f", "mov", mov)
    assert mov.read_bytes()[8:12] == b"qt  "
    _post_check(mov, tmp_path, "video/quicktime")
    marked = tmp_path / "marked.mov"
    ffmpeg("-i", bsky_clip, "-c", "copy", "-metadata", "title=home", "-f", "mov", marked)
    with pytest.raises(ConsentVidError):
        _post_check(marked, tmp_path, "video/quicktime")


def test_encoder_names_are_a_closed_list():
    assert _core._LAVC.fullmatch(b"Lavc62.11.100 libaom-av1")
    assert _core._LAVC.fullmatch(b"Lavc62.11.100 h264_nvenc") and _core._LAVC.fullmatch(b"Lavc libx264")
    assert _core._LAVC.fullmatch(b"")
    assert not _core._LAVC.fullmatch(b"Lavc62.11.100 SN0123456789")
    assert not _core._LAVC.fullmatch(b"Lavc62.11.100.20261106 libx264")


def test_apple_videotoolbox_sei_is_still_refused_and_named():
    """vt_h264.mp4 / vt_hevc.mp4: the payload's layout is undocumented, so
    its values can't be shown to hold nothing identifying."""
    apple = bytes.fromhex("47564adc5c4c433f94efc5113cd143a8") + bytes.fromhex("0300000001")
    found = _core._sei_findings(b"\x06\x05" + bytes([len(apple)]) + apple + b"\x80", 1, "h264")
    assert found == ["h264 user-data SEI (UUID 47564adc-5c4c-433f-94ef-c5113cd143a8; Apple VideoToolbox encoder "
                     "data, whose fields can't be checked)"]


# -------------------------- R2C-05: a PDS blob's deletion is not confirmed


def test_pds_blob_deletion_is_reported_as_expected_not_confirmed(fake_client, tmp_path, monkeypatch):
    from consentvid import Session
    from test_pds_blob import _run_pds, _uploader

    _uploader(fake_client)
    assert _run_pds(fake_client, tmp_path, monkeypatch).exit_code == 0
    (rkey,) = {k for (c, k) in fake_client.repo.records}
    rev = Session(fake_client).revoke(f"at://{ALICE}/{V2}/{rkey}")
    assert rev.bytes_deleted is False and rev.bytes_deletion_expected is True
    assert "not confirmed" in rev.bytes_note and "PDS deletes the video blob" in rev.bytes_note


# --------------------------------------------------- R2C-06: smaller items


@needs_ffmpeg
def test_ffmpeg_gets_no_secrets(monkeypatch):
    """(a): config.env secrets live in os.environ; ffmpeg/ffprobe children
    get only what running them needs."""
    from types import SimpleNamespace

    monkeypatch.setenv("CONSENTVID_APP_PASSWORD", "app-pass-secret")
    monkeypatch.setenv("CONSENTVID_PINATA_JWT", "jwt-secret")
    seen = []

    def fake_run(argv, **kw):
        seen.append(kw.get("env"))
        return SimpleNamespace(stdout="", returncode=0)

    monkeypatch.setattr(media.subprocess, "run", fake_run)
    media._run("ffprobe", ["-version"], timeout=5, what="x")
    (env,) = seen
    assert env is not None and env["PATH"] and env["LC_ALL"] == "C"
    assert not any(k.startswith("CONSENTVID") for k in env) and "app-pass-secret" not in env.values()


def test_created_uris_and_cids_from_the_pds_are_escaped(capsys):
    """(b): applyWrites/createRecord answers are server text."""
    evil = "bafy\x1b]52;c;cm0gLXJmIH4K\x07"
    cli._print_consent(f"at://{ALICE}/{C2}/{K1}\x1b[2K", evil, consent_record())
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out


@pytest.mark.parametrize("api, ok", [
    ("http://127.0.0.1:5001", True), ("http://localhost:5001/", True), ("http://[::1]:5001", True),
    ("https://ipfs.example", True), ("http://ipfs.example:5001", False), ("ftp://ipfs.example", False),
])
def test_kubo_api_must_be_https_unless_on_this_machine(monkeypatch, api, ok):
    """(c): a remote http:// node would receive the clip in clear."""
    monkeypatch.setenv("CONSENTVID_IPFS_API", api)
    if ok:
        assert storage._kubo_api() == api.rstrip("/")
    else:
        with pytest.raises(ConfigError, match="https"):
            storage._kubo_api()


def test_keep_metadata_uploads_exactly_the_bytes_it_hashed(fake_client, tmp_path, monkeypatch):
    """(d): the original is not read again after hashing."""
    from test_cli import VOPTS

    monkeypatch.setattr(media, "probe", lambda p: media.Probe())
    f = tmp_path / "clip.mp4"
    f.write_bytes(b"original bytes")
    sent = []

    def upload(kind, path, *, content_hash, title):
        f.write_bytes(b"changed after hashing")
        sent.append((path, path.read_bytes(), content_hash))
        return storage.Upload("https://r2.example/videos/x", True)

    monkeypatch.setattr(storage, "upload", upload)
    _, _, rec = _core._register(fake_client, f, storage_kind="r2", **{**VOPTS, "keep_metadata": True})
    ((path, data, content_hash),) = sent
    assert path != f and data == b"original bytes"
    assert content_hash == rec["contentHash"] == "sha256-" + hashlib.sha256(b"original bytes").hexdigest()
