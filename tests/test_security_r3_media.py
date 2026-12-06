"""Round-3 audit, R3C-01: bytes after an H.264 SPS/PPS stop bit or after
the AAC AudioSpecificConfig's last field. The audit's PoCs (spstail.py,
asctail.py, chk.py, san.py) turned around: the --from-post check refuses
them and local stripping cuts (SPS/PPS) or refuses (AAC) them."""

import hashlib
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from consentvid import _core, media
from consentvid.errors import ConsentVidError
from consentvid.paramsets import (
    ParamError,
    aac_config_bits,
    aac_config_tail,
    avcc_param_sets,
    trim_h264_param_set,
    trim_h264_param_sets,
)

HAVE_FFMPEG = bool(shutil.which("ffmpeg") and shutil.which("ffprobe"))
needs_ffmpeg = pytest.mark.skipif(not HAVE_FFMPEG, reason="needs ffmpeg")
MARK = b"GPS+50.0755+014.4378 SN=CAMSERIAL123456"
_CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl"}
# The web app's test vectors (app/test/mp4build.js, round2.test.js).
SPS = bytes.fromhex("6742c00ad9047b011000000300100000030140f1226480")
PPS = bytes([0x68, 0xCB, 0x83, 0xCB, 0x20])


def ffmpeg(*args):
    subprocess.run(["ffmpeg", "-v", "error", "-y", *map(str, args)], check=True)


# ------------------------------------------------------------- parsers --


def test_param_set_parser_matches_the_web_app():
    assert trim_h264_param_set(SPS) == (SPS, 0, 1)
    assert trim_h264_param_set(SPS + b"SPS-TAIL-SN0042")[1] == 15
    assert trim_h264_param_set(PPS)[:2] == (PPS, 0)
    trimmed, cut, _ = trim_h264_param_set(PPS + b"PPS-TAIL")
    assert (trimmed, cut) == (PPS, 8)
    with pytest.raises(ParamError):
        trim_h264_param_set(bytes([0x67, 0x42, 0xC0, 0x00]))  # does not parse: refused, not kept whole
    with pytest.raises(ParamError):
        trim_h264_param_set(bytes([0x65, 0x88, 0x80]))  # a slice is not a parameter set
    assert [c for _, c in trim_h264_param_sets([SPS + b"\x55", PPS + b"\x01"])] == [1, 1]


def test_aac_config_parser_matches_the_web_app():
    assert aac_config_bits(bytes([0x12, 0x10])) == 16
    for clean in ([0x12, 0x10], [0x12, 0x08, 0x56, 0xE5, 0x00], [0x13, 0x88, 0x56, 0xE5, 0xA0], [0x12, 0x10, 0, 0]):
        assert aac_config_tail(bytes(clean)) == 0, clean  # ffmpeg's SBR sync, HE-AAC, zero padding
    assert aac_config_tail(bytes([0x12, 0x10]) + b"AAC-DSI-SN0042")
    assert aac_config_tail(bytes([0x12, 0x10, 0x01]))  # one set bit after the last field
    with pytest.raises(ParamError, match="extension flag"):
        aac_config_bits(bytes([0x12, 0x11]))
    with pytest.raises(ParamError, match="program config"):
        aac_config_bits(bytes([0x12, 0x00]))
    with pytest.raises(ParamError, match="object type"):
        aac_config_bits(bytes([0xF8, 0xF0, 0x20, 0x00]))  # ELD (escape 31 + 7): not checked to its end


# ------------------------------------------------------ PoC file editing --


def _sample_entry_chain(d: bytes, entry: bytes, child: bytes, header: int):
    def find(start, end, chain):
        p = start
        while p + 8 <= end:
            sz, k = struct.unpack(">I4s", d[p : p + 8])
            if k in _CONTAINERS:
                r = find(p + 8, p + sz, [*chain, p])
                if r:
                    return r
            elif k == b"stsd":
                e = p + 16
                esz, ek = struct.unpack(">I4s", d[e : e + 8])
                if ek == entry:
                    q = e + 8 + header
                    while q < e + esz:
                        csz, ck = struct.unpack(">I4s", d[q : q + 8])
                        if ck == child:
                            return [*chain, p, e, q]
                        q += csz
            p += sz
        return None

    chain = find(0, len(d), [])
    assert chain, f"no {child!r}"
    return chain


def _grow(d: bytearray, chain: list[int], delta: int) -> bytes:
    for b in chain:
        d[b : b + 4] = struct.pack(">I", struct.unpack(">I", d[b : b + 4])[0] + delta)
    return bytes(d)


def sps_tail(data: bytes, which: str = "sps", mark: bytes = MARK) -> bytes:
    """spstail.py: append ``mark`` inside the first SPS (or PPS) NAL of the
    avcC. moov after mdat, so no chunk offset moves."""
    d = bytearray(data)
    chain = _sample_entry_chain(d, b"avc1", b"avcC", 78)
    q = chain[-1]
    csz = struct.unpack(">I", d[q : q + 4])[0]
    cfg = bytes(d[q + 8 : q + csz])
    at = 6
    n = int.from_bytes(cfg[at : at + 2], "big")
    if which == "pps":
        at = at + 2 + n + 1
        n = int.from_bytes(cfg[at : at + 2], "big")
    new = cfg[:at] + (n + len(mark)).to_bytes(2, "big") + cfg[at + 2 : at + 2 + n] + mark + cfg[at + 2 + n :]
    d[q + 8 : q + csz] = new
    return _grow(d, chain, len(new) - len(cfg))


def asc_tail(data: bytes, nbytes: int) -> bytes:
    """asctail.py: append ``nbytes`` of marker to the AudioSpecificConfig
    in esds (ffmpeg writes 4-byte descriptor sizes)."""
    mark = (MARK + b" ") * 8
    mark = mark[:nbytes]
    d = bytearray(data)
    chain = _sample_entry_chain(d, b"mp4a", b"esds", 28)
    q = chain[-1]
    esz = struct.unpack(">I", d[q : q + 4])[0]
    body = bytearray(d[q + 8 : q + esz])

    def desc(i):
        j, size = i + 1, 0
        while True:
            b = body[j]
            j += 1
            size = (size << 7) | (b & 0x7F)
            if not b & 0x80:
                return body[i], i + 1, j - i - 1, j, size

    def setsize(at, n, size):
        body[at : at + n] = bytes((size >> (7 * (n - 1 - k))) & 0x7F | (0x80 if k < n - 1 else 0) for k in range(n))

    t3 = desc(4)
    t4 = desc(t3[3] + 3)
    t5 = desc(t4[3] + 13)
    assert (t3[0], t4[0], t5[0]) == (3, 4, 5) and t3[2] == t4[2] == t5[2] == 4
    body[t5[3] + t5[4] : t5[3] + t5[4]] = mark
    for t in (t5, t4, t3):
        setsize(t[1], 4, t[4] + len(mark))
    d[q + 8 : q + esz] = body
    return _grow(d, chain, len(mark))


@pytest.fixture
def clip(tmp_path):
    """x264 + AAC, moov after mdat (the PoCs' x264_aac.mp4)."""
    if not HAVE_FFMPEG:
        pytest.skip("needs ffmpeg")
    out = tmp_path / "x264_aac.mp4"
    try:
        ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-f", "lavfi", "-i", "sine=d=1", "-c:v", "libx264",
               "-pix_fmt", "yuv420p", "-c:a", "aac", out)
    except subprocess.CalledProcessError:
        pytest.skip("ffmpeg lacks libx264")
    return out.read_bytes()


def post_check(data: bytes, tmp_path: Path, name: str = "post") -> None:
    """chk.py: the --from-post check on a copy (it moves its input)."""
    work = tmp_path / f"work-{name}"
    work.mkdir()
    f = work / "in.bin"
    f.write_bytes(data)
    probe = media.probe(f)
    assert probe and not probe.needs_sanitising
    _core._check_post_video_is_stripped(f, "video/mp4", "sha256-" + hashlib.sha256(data).hexdigest(), work, probe)


def strip(data: bytes, tmp_path: Path, name: str = "strip", suffix: str = ".mp4") -> bytes:
    """san.py: local stripping to its fixed point, on a copy."""
    work = tmp_path / f"work-{name}"
    work.mkdir()
    f = work / f"in{suffix}"
    f.write_bytes(data)
    out, _, _ = _core._sanitise_to_fixed_point(f, work)
    return out.read_bytes()


def _avcc(data: bytes, tmp_path: Path) -> bytes:
    f = tmp_path / "avcc-probe.mp4"
    f.write_bytes(data)
    try:
        return next(cfg for codec, cfg in media._stream_extradata(f) if codec == "h264")
    finally:
        f.unlink()


# ------------------------------------------------------- the post check --


@needs_ffmpeg
def test_post_check_accepts_the_clean_clip(clip, tmp_path):
    post_check(clip, tmp_path)


@needs_ffmpeg
@pytest.mark.parametrize("which", ["sps", "pps"])
def test_post_check_refuses_bytes_after_the_parameter_set_stop_bit(clip, tmp_path, which):
    tailed = sps_tail(clip, which)
    with pytest.raises(ConsentVidError, match=f"{len(MARK)} byte\\(s\\) after the stop bit of an h264 {which.upper()}") as e:
        post_check(tailed, tmp_path)
    assert "GPS" not in str(e.value)


@needs_ffmpeg
def test_post_check_refuses_a_short_aac_config_tail(clip, tmp_path):
    """A 2-byte AudioSpecificConfig plus 10 bytes stays under the old size
    cap (16 bytes): only the exact parse catches it."""
    asc = _core._MAX_AUDIO_CONFIG - 2 - 4
    with pytest.raises(ConsentVidError, match="unusual elementary stream descriptor"):
        post_check(asc_tail(clip, asc), tmp_path)


@needs_ffmpeg
def test_post_check_refuses_an_in_band_sps_tail(tmp_path):
    raw = tmp_path / "v.h264"
    try:
        ffmpeg("-f", "lavfi", "-i", "testsrc=d=1:s=64x48", "-c:v", "libx264", "-pix_fmt", "yuv420p",
               "-bsf:v", "filter_units=remove_types=6", raw)
    except subprocess.CalledProcessError:
        pytest.skip("ffmpeg lacks libx264")
    units = raw.read_bytes().split(b"\0\0\0\1")
    raw.write_bytes(b"\0\0\0\1".join(u + MARK if u and u[0] & 0x1F == 7 else u for u in units))
    mp4 = tmp_path / "v.mp4"
    ffmpeg("-f", "h264", "-i", raw, "-c", "copy", mp4)
    data = mp4.read_bytes()
    assert MARK in data
    with pytest.raises(ConsentVidError, match="after the stop bit of an h264 SPS"):
        post_check(data, tmp_path, "tailed")
    out = strip(data, tmp_path)
    assert MARK not in out
    post_check(out, tmp_path, "stripped")


# ------------------------------------------------------- local stripping --


@needs_ffmpeg
@pytest.mark.parametrize("which", ["sps", "pps"])
def test_strip_cuts_parameter_sets_at_their_stop_bit(clip, tmp_path, which):
    tailed = sps_tail(clip, which)
    assert MARK in tailed
    out = strip(tailed, tmp_path)
    assert MARK not in out
    assert avcc_param_sets(_avcc(out, tmp_path)) == avcc_param_sets(_avcc(clip, tmp_path))
    post_check(out, tmp_path)


@needs_ffmpeg
@pytest.mark.parametrize("nbytes", [14, 120])
def test_strip_refuses_an_aac_config_tail(clip, tmp_path, nbytes):
    with pytest.raises(ConsentVidError, match=r"AAC configuration .* carries data after its last field"):
        strip(asc_tail(clip, nbytes), tmp_path)


@needs_ffmpeg
def test_parameter_set_rewrite_changes_nothing_in_a_clean_file(clip, tmp_path, monkeypatch):
    with_rewrite = strip(clip, tmp_path, "a")
    monkeypatch.setattr(media, "_H264_REWRITE", "null")
    assert strip(clip, tmp_path, "b") == with_rewrite
    post_check(with_rewrite, tmp_path)


@needs_ffmpeg
def test_strip_refuses_when_the_rewrite_keeps_a_tail(clip, tmp_path, monkeypatch):
    """Fails closed if ffmpeg's rewrite didn't cut (here: no rewrite)."""
    monkeypatch.setattr(media, "_H264_REWRITE", "null")
    with pytest.raises(ConsentVidError, match=r"could not cut the H\.264 parameter sets"):
        strip(sps_tail(clip), tmp_path)
