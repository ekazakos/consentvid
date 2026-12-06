"""Exact lengths of the codec parameters a stripped or checked video may
keep (R3C-01, ported from the web app's app/src/paramsets.js).

* An H.264 SPS or PPS ends at its rbsp_stop_one_bit. Bytes after it are
  read by no decoder and by neither ffmpeg's trace nor its stream copy, so
  they are free space for any data. :func:`trim_h264_param_set` finds the
  stop bit by parsing the syntax and returns how many bytes follow it.
* An AAC AudioSpecificConfig ends at its last field.
  :func:`aac_config_bits` parses it (AAC Main/LC/SSR/LTP, with explicit or
  backward-compatible SBR / PS signalling) and returns its length in bits.

Anything these parsers can't read raises :class:`ParamError`; callers
refuse it (cutting blindly could break the video, keeping it whole could
keep hidden data)."""

from __future__ import annotations


class ParamError(ValueError):
    """A parameter set or audio configuration that does not parse."""


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.total = len(data) * 8

    def bit(self) -> int:
        if self.pos >= self.total:
            raise ParamError("truncated")
        v = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return v

    def bits(self, n: int) -> int:
        v = 0
        for _ in range(n):
            v = (v << 1) | self.bit()
        return v

    def ue(self) -> int:
        zeros = 0
        while not self.bit():
            zeros += 1
            if zeros > 31:
                raise ParamError("bad Exp-Golomb code")
        return (1 << zeros) - 1 + self.bits(zeros)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if k % 2 else -(k // 2)


def _stop_bit(rbsp: bytes) -> int:
    """Index of the last set bit, or -1."""
    i = len(rbsp) - 1
    while i >= 0 and rbsp[i] == 0:
        i -= 1
    if i < 0:
        return -1
    bit = 7
    while not (rbsp[i] >> (7 - bit)) & 1:
        bit -= 1
    return i * 8 + bit


def _scaling_list(r: _Reader, size: int) -> None:
    last = nxt = 8
    for _ in range(size):
        if nxt != 0:
            nxt = (last + r.se() + 256) % 256
        last = last if nxt == 0 else nxt


def _hrd(r: _Reader) -> None:
    n = r.ue()
    if n > 31:
        raise ParamError("bad HRD parameters")
    r.bits(8)
    for _ in range(n + 1):
        r.ue()
        r.ue()
        r.bit()
    r.bits(20)


_HIGH_PROFILES = frozenset({100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135})


def _sps_syntax(rbsp: bytes) -> tuple[int, int]:
    """Parses an SPS RBSP (header byte excluded) up to its trailing bits.
    Returns (bit position of the stop bit, chroma_format_idc)."""
    r = _Reader(rbsp)
    profile = r.bits(8)
    r.bits(16)
    r.ue()
    chroma = 1
    if profile in _HIGH_PROFILES:
        chroma = r.ue()
        if chroma > 3:
            raise ParamError("bad chroma format")
        if chroma == 3:
            r.bit()
        r.ue()
        r.ue()
        r.bit()
        if r.bit():
            for i in range(8 if chroma != 3 else 12):
                if r.bit():
                    _scaling_list(r, 16 if i < 6 else 64)
    r.ue()
    poc = r.ue()
    if poc == 0:
        r.ue()
    elif poc == 1:
        r.bit()
        r.se()
        r.se()
        n = r.ue()
        if n > 255:
            raise ParamError("bad picture order count cycle")
        for _ in range(n):
            r.se()
    elif poc != 2:
        raise ParamError("bad picture order count type")
    r.ue()
    r.bit()
    r.ue()
    r.ue()
    if not r.bit():
        r.bit()
    r.bit()
    if r.bit():
        for _ in range(4):
            r.ue()
    if r.bit():  # VUI (Annex E.1.1)
        if r.bit() and r.bits(8) == 255:
            r.bits(32)
        if r.bit():
            r.bit()
        if r.bit():
            r.bits(4)
            if r.bit():
                r.bits(24)
        if r.bit():
            r.ue()
            r.ue()
        if r.bit():
            r.bits(65)
        nal = r.bit()
        if nal:
            _hrd(r)
        vcl = r.bit()
        if vcl:
            _hrd(r)
        if nal or vcl:
            r.bit()
        r.bit()
        if r.bit():
            r.bit()
            for _ in range(6):
                r.ue()
    return r.pos, chroma


def _pps_syntax(rbsp: bytes, chroma: int, optional: bool = True) -> int:
    """Parses a PPS RBSP. Its optional last fields exist only if data
    follows (more_rbsp_data), so bytes appended to a PPS without them read
    as those fields: ``optional`` False reads the PPS as ending before them,
    the fallback when the full reading has no stop bit where it ends."""
    r = _Reader(rbsp)
    stop = _stop_bit(rbsp) if optional else -1
    r.ue()
    r.ue()
    r.bit()
    r.bit()
    if r.ue() != 0:
        raise ParamError("slice groups")
    r.ue()
    r.ue()
    r.bit()
    r.bits(2)
    r.se()
    r.se()
    r.se()
    r.bits(3)
    if r.pos < stop:
        t8 = r.bit()
        if r.bit():
            for i in range(6 + (2 if chroma != 3 else 6) * t8):
                if r.bit():
                    _scaling_list(r, 16 if i < 6 else 64)
        r.se()
    return r.pos


def trim_h264_param_set(nal: bytes, chroma: int = 1) -> tuple[bytes, int, int]:
    """The SPS or PPS NAL unit ``nal`` (header byte included, emulation
    prevention as stored) cut right after the byte holding its stop bit.
    ``chroma`` (chroma_format_idc of the SPS) is needed for a PPS. Returns
    (nal, bytes cut, chroma_format_idc). Raises ParamError if it does not
    parse, is not an SPS/PPS, or the stop bit is not where the syntax
    ends."""
    if len(nal) < 2 or nal[0] & 0x80:
        raise ParamError("not a NAL unit")
    kind = nal[0] & 0x1F
    if kind not in (7, 8):
        raise ParamError(f"NAL unit type {kind} is not an SPS or PPS")
    raw = nal[1:]
    index: list[int] = []  # RBSP byte -> its offset in raw
    rbsp = bytearray()
    zeros = 0
    for i, b in enumerate(raw):
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        zeros = zeros + 1 if b == 0 else 0
        index.append(i)
        rbsp.append(b)
    body = bytes(rbsp)

    def stops_at(pos: int) -> bool:  # the stop bit, then zero bits to the byte boundary
        byte = pos >> 3
        if byte >= len(body):
            return False
        shift = 7 - (pos & 7)
        return (body[byte] >> shift) & 1 == 1 and body[byte] & ((1 << shift) - 1) == 0

    if kind == 7:
        pos, chroma = _sps_syntax(body)
    else:
        try:
            pos = _pps_syntax(body, chroma)
        except ParamError:
            pos = -1
        if pos < 0 or not stops_at(pos):
            pos = _pps_syntax(body, chroma, optional=False)
    if not stops_at(pos):
        raise ParamError("no stop bit where the syntax ends")
    keep = 1 + index[pos >> 3] + 1
    return nal[:keep], len(nal) - keep, chroma


def avcc_param_sets(cfg: bytes) -> list[bytes]:
    """The SPS and PPS NAL units of an avcC record, in order (SPS first).
    Raises ParamError if it is not one."""
    if len(cfg) < 7 or cfg[0] != 1:
        raise ParamError("not an avcC record")
    out: list[bytes] = []
    i = 6
    for count in (cfg[5] & 0x1F, None):
        if count is None:
            if i >= len(cfg):
                raise ParamError("truncated avcC")
            count = cfg[i]
            i += 1
        for _ in range(count):
            if i + 2 > len(cfg):
                raise ParamError("truncated avcC")
            n = int.from_bytes(cfg[i : i + 2], "big")
            if n < 2 or i + 2 + n > len(cfg):
                raise ParamError("truncated avcC")
            out.append(cfg[i + 2 : i + 2 + n])
            i += 2 + n
    return out


def annexb_nal_units(data: bytes) -> list[bytes]:
    """NAL units of an Annex B byte stream (trailing zero bytes dropped)."""
    out = []
    i = data.find(b"\0\0\1")
    while i >= 0:
        start = i + 3
        nxt = data.find(b"\0\0\1", start)
        end = len(data) if nxt < 0 else nxt
        while end > start and data[end - 1] == 0:
            end -= 1
        if end > start:
            out.append(data[start:end])
        i = nxt
    return out


def h264_config_param_sets(cfg: bytes) -> list[bytes]:
    """SPS/PPS units of an H.264 decoder configuration, avcC or Annex B."""
    if cfg[:1] == b"\x01":
        return avcc_param_sets(cfg)
    return [n for n in annexb_nal_units(cfg) if n[0] & 0x1F in (7, 8)]


def trim_h264_param_sets(units: list[bytes]) -> list[tuple[bytes, int]]:
    """(trimmed unit, bytes cut) for each SPS/PPS, in order; a PPS takes
    the chroma format of the SPS before it (4:2:0 if none)."""
    chroma = 1
    out = []
    for nal in units:
        trimmed, cut, c = trim_h264_param_set(nal, chroma)
        if nal[0] & 0x1F == 7:
            chroma = c
        out.append((trimmed, cut))
    return out


# ------------------------------------------------------------------ AAC --

_GA_TYPES = frozenset({1, 2, 3, 4})
_SAMPLE_RATES = 13  # valid samplingFrequencyIndex values: 0-12, 15 = explicit


def aac_config_bits(asc: bytes) -> int:
    """Bit length of an AAC AudioSpecificConfig (ISO 14496-3 1.6.2.1) of
    AAC Main, LC, SSR or LTP, with explicit SBR / PS (5, 29) or the
    backward-compatible SBR / PS extension. Raises ParamError for anything
    else (other object types, a program config element)."""
    r = _Reader(asc)

    def aot() -> int:
        t = r.bits(5)
        return 32 + r.bits(6) if t == 31 else t

    def freq() -> None:
        i = r.bits(4)
        if i == 15:
            r.bits(24)
        elif i >= _SAMPLE_RATES:
            raise ParamError("bad sampling frequency index")

    kind = aot()
    freq()
    channels = r.bits(4)
    explicit_sbr = False
    if kind in (5, 29):
        explicit_sbr = True
        freq()
        kind = aot()
    if kind not in _GA_TYPES:
        raise ParamError(f"audio object type {kind}")
    if channels == 0:
        raise ParamError("program config element")
    r.bit()  # frameLengthFlag
    if r.bit():  # dependsOnCoreCoder
        r.bits(14)
    if r.bit():  # extensionFlag: not used by object types 1-4
        raise ParamError("extension flag")
    end = r.pos
    # Backward-compatible SBR / PS signalling (sync words 0x2b7, 0x548).
    if not explicit_sbr and r.total - end >= 16 and r.bits(11) == 0x2B7:
        if aot() != 5:
            raise ParamError("unknown extension")
        if r.bit():
            freq()
            end = r.pos
            if r.total - end >= 12 and r.bits(11) == 0x548:
                r.bit()
                end = r.pos
        else:
            end = r.pos
    return end


def aac_config_tail(asc: bytes) -> int:
    """How many bits of ``asc`` follow its last field and are not zero
    padding: 0 for a clean configuration. Trailing zero bytes (and the
    zero bits that fill its last byte) carry nothing and are allowed.
    Raises ParamError if it does not parse."""
    bits = aac_config_bits(asc)
    tail = int.from_bytes(asc, "big") & ((1 << (len(asc) * 8 - bits)) - 1) if len(asc) * 8 > bits else 0
    return tail.bit_length()
