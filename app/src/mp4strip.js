// Lossless, in-browser removal of identifying metadata from MP4 / MOV
// (ISO-BMFF / QuickTime) files: the browser counterpart of the CLI's ffmpeg
// stream copy. Nothing is re-encoded. The output is rebuilt from an
// ALLOWLIST; anything not listed below is dropped, and anything this file
// cannot clean is refused with an Mp4Error (the caller then points to the
// consentvid command-line tool).
//
// What the output contains (everything else in the input is dropped):
//   * ftyp, rebuilt: standard brands only (isom, mp4x, qt, 3gp, codec
//     brands), minor version 0. Camera or vendor brands are dropped;
//   * one moov holding mvhd and the kept tracks, then ONE new mdat holding
//     only the kept tracks' samples. Bytes of the input's mdat boxes that no
//     kept track uses (dropped tracks' samples, leftovers, gaps) are not
//     copied, and the chunk offsets are rewritten for the new layout;
//   * exactly ONE video track (the first 'vide' track; further video
//     tracks are dropped if their codec is allowed, else the file is
//     refused) and every sound track (each must be in an allowed codec);
//   * in each kept track: tkhd, edts holding only elst, mdia with mdhd,
//     hdlr and minf;
//     minf holds vmhd or smhd, a NEW dinf/dref with a single
//     self-contained 'url ' entry (no location string), and stbl with only
//     stsd, stts, ctts, stsc, stsz, stz2, stco/co64, stss, sdtp, and
//     sgpd/sbgp of the 'roll', 'prol', 'rap ' and 'sync' groupings. Every
//     table is cut to the length its entry count gives;
//   * in stsd, the one sample entry with its fixed fields and only its
//     codec configuration: avcC, hvcC, av1C or vpcC (rebuilt: hvcC keeps
//     only VPS/SPS/PPS, av1C only sequence headers, vpcC no initialisation
//     data), esds (rebuilt), dOps, pasp, colr (nclx/nclc only), btrt, fiel,
//     clli, mdcv, and QuickTime's audio 'wave' (rebuilt). Other children
//     (uuid, chan, chnl, ICC colr, ...) are dropped. The QuickTime vendor
//     field, the compressorname and quality fields are zeroed;
//   * codec configurations cut to what their syntax defines (R2W-05): each
//     H.264 SPS and PPS ends at its stop bit, in avcC and also when it is
//     repeated inside the frames (R3W-01), the avcC SPS-extension list is
//     dropped, the AAC AudioSpecificConfig ends at its last field, and bytes
//     after an avcC, hvcC, av1C, vpcC, dOps or esds structure are not
//     copied. HEVC parameter sets and the AV1 sequence header are kept
//     whole (not parsed);
//   * reserved and pre_defined header fields (mvhd, tkhd, mdhd, vmhd, smhd,
//     sample entries, avcC, av1C) are zeroed or set to their defined value.
// What necessarily stays, because playback needs it: handler types, track
// IDs, dimensions, durations, frame timing and edit lists, and the codec
// parameters (SPS/PPS/VPS with their VUI, AV1 sequence header, AAC and Opus
// configuration).
//
// What is changed or removed:
//   * creation and modification times in mvhd, tkhd and mdhd are set to 0,
//     every track's language to 'und', and handler names (hdlr) are emptied;
//   * udta (©xyz location, ©mak, ©mod, ©day, ©ART, ...), meta (Apple and
//     Android keys, ilst, cover art), XMP and other uuid boxes, free/skip/
//     wide padding, iods, tref, elng, QuickTime's data-handler hdlr in minf
//     (which can name a file) and every unknown box, wherever they are;
//     every track that is not video or sound (timed metadata 'mebx',
//     GoPro 'gpmd', DJI-style subtitle telemetry, timecode, chapters);
//   * inside the kept video frames, an ALLOWLIST of units is kept, as the
//     CLI does: H.264 NAL types 1-5 and 7-11, HEVC 0-9, 16-21 and 32-37,
//     AV1 OBU types 1-4 and 6-8. So H.264/HEVC SEI (user data such as
//     camera serials or GPS, and encoder settings strings), filler and
//     unspecified units, and AV1 metadata and padding OBUs are removed; the
//     sample sizes and chunk offsets are rebuilt. VP9 frames are copied
//     as they are;
//   * Dolby Vision profile 8 (8.1, 8.2, 8.4: HDR10, SDR or HLG base layer,
//     the iPhone's HDR video): its dvcC/dvvC box and its RPU units (HEVC
//     type 62, removed with the units above) are dropped, and a dvh1 / dvhe
//     sample entry becomes hvc1 / hev1, leaving plain HEVC (R3W-02).
//
// What is refused (Mp4Error):
//   * files that are not ISO-BMFF, have a broken or truncated box or
//     table, sample tables that disagree, chunks outside the media data or
//     shared between tracks, more or fewer than one moov, or no mdat;
//   * fragmented MP4 (moof or mvex);
//   * no video track; a video track in any codec other than H.264 (avc1,
//     avc3), HEVC (hvc1, hev1), AV1 (av01) or VP9 (vp09), e.g. MJPEG,
//     MPEG-4 Part 2, ProRes; Dolby Vision other than profile 8 with an
//     HDR10, SDR or HLG base layer (profiles 5 and 7, a dvwC box, an
//     unreadable configuration), which would lose its enhancement data;
//   * a sound track in any codec other than AAC or MP3 in 'mp4a', or Opus
//     (e.g. PCM, ALAC, AC-3, AMR); AAC with a program config element
//     (channelConfiguration 0, whose comment field holds free text);
//   * a kept track with several sample descriptions, or with media in
//     another file (a dref entry that is not self-contained);
//   * a missing or malformed codec configuration, an H.264 SPS or PPS (in
//     avcC or in a frame) this code cannot parse to its stop bit, malformed
//     NAL / OBU lengths in the kept video frames, and a video frame made
//     only of units that are removed.
// The result is then audited: its whole box tree must be on the allowlist,
// every table and chunk must lie inside it, and gates.scanMetadata must
// find nothing. The same code, as a dry run, is the check of an already
// posted video (postedVideoProblems, below the findings section).
//
// Not covered (also not by the CLI): what the picture and sound show
// (faces, plates, burnt-in timestamps, voices), and private data inside
// AAC frames (data stream / fill elements) or inside the slice data itself.
//
// Memory and time stay proportional to the file size: every count read
// from the file is checked against the bytes that hold it before it is
// used.

import { DAMAGED, rbspOf, scanMetadata, SEI_MAX, seiWalk, UNKNOWN_CONTAINER } from './gates.js'
import { ParamError, trimAacConfig, trimH264ParamSet } from './paramsets.js'

export class Mp4Error extends Error {}

// ------------------------------------------------------------- findings --
//
// Every change the stripper makes is recorded as a finding {label: benign}.
// The upload path shows the labels as what was removed. The posted-video
// check (postedVideoProblems) runs the same code as a dry run: a post,
// which can't be changed, passes only if every finding is benign, i.e.
// something Bluesky's own transcodes carry (R2W-03): empty padding;
// ffmpeg's "Lavf<version>" encoder tag (udta/meta/ilst ©too, nothing else);
// zero creation and modification times; handler names VideoHandler /
// SoundHandler; the compressorname "Lavc<version> <encoder>"; and in the
// frames, SEI buffering period, picture timing and recovery point messages
// (size-capped) and x264 / x265 encoder-settings strings (in their own
// shape: see encoderSettings), and filler data.
// Track languages are treated as benign (a closed list of language codes,
// at most the device's language setting). Everything else (another box,
// brand, name, SEI type, AV1 metadata OBU, reserved field, trailing byte)
// is not.

function makeFindings() {
  const findings = new Map()
  return {
    findings,
    /** Something removed or changed; `benign` if Bluesky's transcodes carry
     * it. A label seen both ways counts as not benign. */
    drop(label, benign = false) {
      findings.set(label, (findings.has(label) ? findings.get(label) : true) && benign)
    },
  }
}

const allZero = (a) => {
  for (let i = 0; i < a.length; i++) if (a[i] !== 0) return false
  return true
}

const PADDING = new Set(['free', 'skip', 'wide'])

/** A box that is not kept: benign only if it is padding holding zeros. */
function dropBox(ctx, bytes, b, label) {
  const padding = PADDING.has(b.type) && allZero(bytes.subarray(b.start + b.header, b.end))
  ctx.drop(padding ? 'empty padding' : label, padding)
}

const ENCODER_SEI = {
  dc45e9bde6d948b7962cd820d923eeef: 'x264 - core ',
  '2ca2de09b51747dbbb55a4fe7fc2fc4e': 'x265 (build ',
}
// SEI payload types Bluesky's transcodes carry, with the largest size seen
// as reasonable: buffering period, picture timing, recovery point.
const SEI_BENIGN_SIZE = { 0: 32, 1: 32, 6: 8 }

const hexOf = (a) => Array.from(a, (x) => x.toString(16).padStart(2, '0')).join('')

// The settings string x264 and x265 write (R3W-03): a header of at most 200
// characters ("x264 - core 164 r3108 31e19f9 - H.264/MPEG-4 AVC codec -
// ..."), then " - options: " and the options separated by single spaces,
// each key=value (x265 also writes bare flags such as no-wpp); at most
// 4096 bytes in all (Bluesky's x264 strings are about 730).
const ENCODER_SETTINGS_MAX = 4096
const ENCODER_OPTION = /^[a-z0-9][a-z0-9_-]*(=[0-9A-Za-z.:,/_+-]*)?$/

function encoderSettings(text, prefix) {
  if (!text.startsWith(prefix)) return false
  const at = text.indexOf(' - options: ')
  if (at < 0 || at > 200) return false
  const options = text.slice(at + 12).split(' ')
  return options.every((o) => ENCODER_OPTION.test(o) && (prefix.startsWith('x265') || o.includes('=')))
}

function seiMessageBenign(rbsp, type, a, z) {
  if (type in SEI_BENIGN_SIZE) return z - a <= SEI_BENIGN_SIZE[type]
  if (type !== 5 || z - a < 16 || z - a > 16 + ENCODER_SETTINGS_MAX) return false
  const prefix = ENCODER_SEI[hexOf(rbsp.subarray(a, a + 16))]
  if (!prefix) return false
  let end = z
  while (end > a + 16 && rbsp[end - 1] === 0) end--
  for (let i = a + 16; i < end; i++) if (rbsp[i] < 0x20 || rbsp[i] > 0x7e) return false
  return encoderSettings(String.fromCharCode(...rbsp.subarray(a + 16, end)), prefix)
}

/** Records a removed SEI NAL unit's payload (header bytes excluded). */
function noteSei(ctx, payload, where) {
  const rbsp = rbspOf(payload)
  let bad = null
  const end = seiWalk(rbsp, (type, a, z) => {
    if (seiMessageBenign(rbsp, type, a, z)) return false
    bad = type
    return true
  })
  if (bad !== null) ctx.drop(`${where} (SEI type ${bad})`)
  else if (end !== 'ok') ctx.drop(`${where} (SEI)`)
  else ctx.drop(`${where.replace('metadata', 'timing and encoder information')} (SEI)`, true)
}

/** Filler data: 0xFF bytes, then the trailing bits. */
function fillerBenign(payload) {
  let i = 0
  while (i < payload.length && payload[i] === 0xff) i++
  return i === payload.length || (payload[i] === 0x80 && allZero(payload.subarray(i + 1)))
}

const TOOL = 'use the consentvid command-line tool'
const VIDEO_CODECS = new Set(['avc1', 'avc3', 'hvc1', 'hev1', 'av01', 'vp09'])
const AUDIO_CODECS = new Set(['mp4a', 'Opus'])
const CONFIG_OF = { avc1: 'avcC', avc3: 'avcC', hvc1: 'hvcC', hev1: 'hvcC', dvh1: 'hvcC', dvhe: 'hvcC', av01: 'av1C', vp09: 'vpcC', Opus: 'dOps' }
const DOLBY_VISION = new Set(['dvcC', 'dvvC', 'dvwC'])
// Dolby Vision profile 8 (see dolbyVisionBaseLayer): its HEVC sample entry
// types and the plain HEVC types they become, the sample entry types it is
// accepted in, and the base layers accepted (HDR10, SDR, HLG).
const DV_ENTRY = { dvh1: 'hvc1', dvhe: 'hev1' }
const DV_HEVC = new Set(['hvc1', 'hev1', 'dvh1', 'dvhe'])
const DV_BASE_LAYERS = new Set([1, 2, 4])
const STBL_KEEP = new Set(['stsd', 'stts', 'ctts', 'stsc', 'stsz', 'stz2', 'stco', 'co64', 'stss', 'sdtp', 'sgpd', 'sbgp'])
// Sample-group description entry sizes of the groupings that are kept.
const GROUPS = { roll: 2, prol: 2, 'rap ': 1, sync: 1 }
const BRANDS = new Set([
  'isom', 'iso2', 'iso3', 'iso4', 'iso5', 'iso6', 'iso7', 'iso8', 'iso9', 'mp41', 'mp42', 'mp71', 'avc1', 'hvc1',
  'hev1', 'av01', 'vp09', 'qt  ', 'M4V ', 'M4A ', '3gp4', '3gp5', '3gp6', '3gp7', '3gp8', '3gp9', '3g2a', '3g2b', '3g2c',
])
// Fixed sizes (box content) of the small boxes kept inside sample entries.
const FIXED_CHILD = { pasp: 8, btrt: 12, fiel: 2, clli: 4, mdcv: 24 }
const AV1_KEEP = new Set([1, 2, 3, 4, 6, 7, 8])
const AAC_OTI = new Set([0x40, 0x66, 0x67, 0x68])
const MP3_OTI = new Set([0x69, 0x6b])

// --------------------------------------------------------------- parsing --

function fourcc(bytes, i) {
  return String.fromCharCode(bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3])
}

/** A box type as text that is safe to show (© kept, other bytes as ?). */
function show(type) {
  return [...type].map((c) => (c === '©' || (c >= ' ' && c <= '~') ? c : '?')).join('')
}

/** The boxes in bytes[start, end): {type, start, end, header}. Throws on a
 * broken structure. */
export function readBoxes(bytes, start = 0, end = bytes.length) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const boxes = []
  let i = start
  while (i < end) {
    if (i + 8 > end) throw new Mp4Error('truncated box header')
    let size = view.getUint32(i)
    let header = 8
    if (size === 1) {
      if (i + 16 > end) throw new Mp4Error('truncated box header')
      const big = view.getBigUint64(i + 8)
      if (big > BigInt(end - i)) throw new Mp4Error('box larger than its container')
      size = Number(big)
      header = 16
    } else if (size === 0) {
      size = end - i
    }
    const type = fourcc(bytes, i + 4)
    if (type === 'uuid') header += 16
    if (size < header || i + size > end) throw new Mp4Error(`bad size for box '${show(type)}'`)
    boxes.push({ type, start: i, end: i + size, header })
    i += size
  }
  return boxes
}

const kids = (bytes, b, skip = 0) => readBoxes(bytes, b.start + b.header + skip, b.end)

/** The single child of a type, or null; two of them are refused. */
function one(list, type) {
  const found = list.filter((b) => b.type === type)
  if (found.length > 1) throw new Mp4Error(`duplicate '${show(type)}' box`)
  return found[0] || null
}

/** Bounds-checked reads inside a box's content: a field outside the box is
 * an Mp4Error, never a RangeError or a read of the next box. */
function fields(bytes, b) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const s = b.start + b.header
  const e = b.end
  const need = (o, n) => {
    if (!(o >= 0 && n >= 0 && s + o + n <= e)) throw new Mp4Error(`truncated '${show(b.type)}' box`)
  }
  return {
    length: e - s,
    need,
    u8: (o) => (need(o, 1), bytes[s + o]),
    u16: (o) => (need(o, 2), view.getUint16(s + o)),
    u32: (o) => (need(o, 4), view.getUint32(s + o)),
    u64: (o) => (need(o, 8), Number(view.getBigUint64(s + o))),
    type: (o) => (need(o, 4), fourcc(bytes, s + o)),
    slice: (o, n) => (need(o, n), bytes.slice(s + o, s + o + n)),
  }
}

function child(bytes, box, type) {
  return readBoxes(bytes, box.start + box.header, box.end).find((b) => b.type === type) || null
}

function path(bytes, box, ...types) {
  let cur = box
  for (const t of types) cur = cur && child(bytes, cur, t)
  return cur
}

function handlerType(bytes, trak) {
  const hdlr = path(bytes, trak, 'mdia', 'hdlr')
  if (!hdlr) return null
  const p = hdlr.start + hdlr.header + 8 // version/flags, pre_defined (QuickTime: component type)
  return p + 4 <= hdlr.end ? fourcc(bytes, p) : null
}

/** [start, end) of each mdat's payload, in file order. */
function payloads(top) {
  return top.filter((b) => b.type === 'mdat').map((m) => [m.start + m.header, m.end])
}

/** Throws unless [a, a + len) lies inside one mdat payload. */
function insideMdat(mdats, a, len) {
  let lo = 0
  let hi = mdats.length - 1
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1
    if (mdats[mid][0] <= a) lo = mid
    else hi = mid - 1
  }
  const m = mdats[lo]
  if (!m || a < m[0] || a + len > m[1]) throw new Mp4Error('a track points outside the media data')
}

/** The chunks of a track from its sample table: [{a, len, first, n}] (n
 * samples starting with sample number `first`, at bytes [a, a + len)),
 * plus the sample count and sizes. Every count is checked against the table
 * that holds it, and every chunk against the mdat boxes, so the work is
 * bounded by the file size. */
function sampleTable(bytes, stblKids, mdats) {
  const co = stblKids.filter((b) => b.type === 'stco' || b.type === 'co64')
  if (co.length !== 1) throw new Mp4Error('a track has no single chunk offset table')
  const C = fields(bytes, co[0])
  const wide = co[0].type === 'co64'
  const nChunks = C.u32(4)
  C.need(8, nChunks * (wide ? 8 : 4))
  const offset = (c) => (wide ? C.u64(8 + 8 * c) : C.u32(8 + 4 * c))

  const stsc = one(stblKids, 'stsc')
  if (!stsc) throw new Mp4Error('a track has no sample-to-chunk table')
  const S = fields(bytes, stsc)
  const nRuns = S.u32(4)
  S.need(8, 12 * nRuns)
  for (let r = 0; r < nRuns; r++) {
    const first = S.u32(8 + 12 * r)
    if (r === 0 ? first !== 1 : first <= S.u32(8 + 12 * (r - 1))) throw new Mp4Error('bad sample-to-chunk table')
  }

  const sz = stblKids.filter((b) => b.type === 'stsz' || b.type === 'stz2')
  if (sz.length !== 1) throw new Mp4Error('a track has no single sample-size table')
  const Z = fields(bytes, sz[0])
  let constant = 0
  let sizeOf
  const count = Z.u32(8)
  if (sz[0].type === 'stsz') {
    constant = Z.u32(4)
    if (!constant) Z.need(12, 4 * count)
    sizeOf = constant ? () => constant : (k) => Z.u32(12 + 4 * k)
  } else {
    const bits = Z.u8(7)
    if (bits !== 4 && bits !== 8 && bits !== 16) throw new Mp4Error('bad compact sample-size table')
    Z.need(12, Math.ceil((count * bits) / 8))
    sizeOf =
      bits === 16 ? (k) => Z.u16(12 + 2 * k) : bits === 8 ? (k) => Z.u8(12 + k) : (k) => (Z.u8(12 + (k >> 1)) >> (k & 1 ? 0 : 4)) & 15
  }

  const chunks = []
  let run = -1
  let per = 0
  let sample = 0
  for (let c = 0; c < nChunks; c++) {
    while (run + 1 < nRuns && S.u32(8 + 12 * (run + 1)) <= c + 1) {
      run++
      per = S.u32(8 + 12 * run + 4)
    }
    const n = Math.min(per, count - sample)
    let len = 0
    if (constant) len = n * constant
    else for (let k = 0; k < n; k++) len += sizeOf(sample + k)
    const a = offset(c)
    if (n > 0) insideMdat(mdats, a, len)
    chunks.push({ a, len, first: sample, n })
    sample += n
  }
  if (sample !== count) throw new Mp4Error('the sample tables disagree')
  return { chunks, count, sizeOf }
}

/** [start, end) byte ranges of every sample of a track. */
function sampleRanges(bytes, trak) {
  const stbl = path(bytes, trak, 'mdia', 'minf', 'stbl')
  if (!stbl) throw new Mp4Error('track without a sample table')
  const { chunks, sizeOf } = sampleTable(bytes, kids(bytes, stbl), payloads(readBoxes(bytes)))
  const ranges = []
  for (const { a, first, n } of chunks) {
    let at = a
    for (let k = first; k < first + n; k++) {
      ranges.push([at, at + sizeOf(k)])
      at += sizeOf(k)
    }
  }
  return ranges
}

// -------------------------------------------------------------- building --

function concat(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let i = 0
  for (const p of parts) {
    out.set(p, i)
    i += p.length
  }
  return out
}

function u16(n) {
  return Uint8Array.of(n >> 8, n & 255)
}

function u32(n) {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, n)
  return b
}

function u64(n) {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, BigInt(n))
  return b
}

const latin1 = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0))

/** A full box (version 0, flags 0) holding `head` 32-bit fields, then the
 * entry count and one 32- or 64-bit field per value. Built in place: a
 * table can have millions of entries. */
function tableOf(type, head, values, wide = false) {
  const width = wide ? 8 : 4
  const out = new Uint8Array(8 + 4 + 4 * head.length + 4 + width * values.length)
  const view = new DataView(out.buffer)
  view.setUint32(0, out.length)
  out.set(latin1(type), 4)
  let at = 12
  for (const h of head) {
    view.setUint32(at, h)
    at += 4
  }
  view.setUint32(at, values.length)
  at += 4
  for (const v of values) {
    if (wide) view.setBigUint64(at, BigInt(v))
    else view.setUint32(at, v)
    at += width
  }
  return out
}

function makeBox(type, ...content) {
  const body = concat(content)
  return concat([u32(8 + body.length), latin1(type), body])
}

/** Packed ISO 639-2 letters (or a QuickTime Macintosh language code). */
function languageOk(code) {
  if (code < 0x400 || code === 0x7fff) return true
  if (code & 0x8000) return false
  return [10, 5, 0].every((s) => {
    const x = (code >> s) & 31
    return x >= 1 && x <= 26
  })
}

/** mvhd / tkhd / mdhd cut to their fixed size, times set to 0, reserved
 * and pre_defined fields zeroed (R2W-05), and for mdhd the language set to
 * 'und'. sizes: content length for version 0 / 1. */
function timesBox(bytes, b, sizes, ctx) {
  const F = fields(bytes, b)
  const v = F.u8(0)
  if (v > 1) throw new Mp4Error(`unknown '${b.type}' version`)
  const c = F.slice(0, sizes[v])
  if (F.length > sizes[v]) ctx.drop(`bytes after the '${b.type}' header`)
  const w = v ? 8 : 4
  if (!allZero(c.subarray(4, 4 + 2 * w))) ctx.drop('creation or modification time')
  c.fill(0, 4, 4 + 2 * w)
  const base = 4 + 2 * w
  const zero = (a, z) => {
    if (!allZero(c.subarray(a, z))) ctx.drop('data in reserved header fields')
    c.fill(0, a, z)
  }
  if (b.type === 'mvhd') {
    // timescale, duration, rate, volume, reserved (10), matrix (36),
    // pre_defined (24; QuickTime preview, poster and selection times).
    const r = base + 4 + w + 6
    zero(r, r + 10)
    zero(r + 46, r + 70)
  } else if (b.type === 'tkhd') {
    // track_ID, reserved, duration, reserved (8), layer, alternate_group,
    // volume, reserved (2), matrix, width, height.
    zero(base + 4, base + 8)
    const r = base + 8 + w
    zero(r, r + 8)
    zero(r + 14, r + 16)
  } else if (b.type === 'mdhd') {
    const lang = base + 4 + w
    if (!languageOk((c[lang] << 8) | c[lang + 1])) ctx.drop('track language field')
    c.set([0x55, 0xc4], lang) // 'und', packed ISO 639-2
    zero(lang + 2, lang + 4)
  }
  return makeBox(b.type, c)
}

const HANDLER_NAMES = new Set(['', 'VideoHandler', 'SoundHandler'])

function hdlrBox(bytes, b, ctx) {
  // version/flags, pre_defined (QuickTime: component type), handler_type,
  // 12 reserved bytes (QuickTime: manufacturer, flags), then the name. One
  // zero byte is an empty name both as a C string and a counted string.
  const F = fields(bytes, b)
  F.need(0, 24)
  if (F.u32(4) !== 0 && F.type(4) !== 'mhlr') ctx.drop('handler component type')
  if (!allZero(F.slice(12, 12))) ctx.drop('data in reserved header fields')
  // The name, as a C string or a counted (Pascal) string.
  let name = F.slice(24, F.length - 24)
  if (name.length && name[0] === name.length - 1) name = name.subarray(1)
  let end = name.length
  while (end > 0 && name[end - 1] === 0) end--
  const text = String.fromCharCode(...name.subarray(0, Math.min(end, 64)))
  const benign = end <= 64 && HANDLER_NAMES.has(text)
  if (end) ctx.drop(benign ? 'handler name (VideoHandler, SoundHandler)' : 'handler name', benign)
  return makeBox('hdlr', new Uint8Array(4), F.slice(4, 8), new Uint8Array(13))
}

/** The length a table's entry count gives (content bytes). */
function tableLength(F, type, sampleCount) {
  switch (type) {
    case 'stts':
    case 'ctts':
      return 8 + 8 * F.u32(4)
    case 'stsc':
      return 8 + 12 * F.u32(4)
    case 'stss':
    case 'stco':
      return 8 + 4 * F.u32(4)
    case 'co64':
      return 8 + 8 * F.u32(4)
    case 'stsz':
      return 12 + (F.u32(4) ? 0 : 4 * F.u32(8))
    case 'stz2':
      return 12 + Math.ceil((F.u32(8) * F.u8(7)) / 8)
    case 'elst':
      return 8 + (F.u8(0) === 1 ? 20 : 12) * F.u32(4)
    case 'sdtp':
      return Math.min(F.length, 4 + sampleCount)
    default:
      throw new Mp4Error(`internal: no table layout for '${type}'`)
  }
}

/** Notes bytes after a table's entries (they are not copied). */
function tableTail(bytes, b, sampleCount, ctx) {
  const F = fields(bytes, b)
  if (F.length > tableLength(F, b.type, sampleCount)) ctx.drop(`bytes after the '${show(b.type)}' table`)
}

/** A table cut to the length its entry count gives. */
function tableBox(bytes, b, sampleCount, ctx) {
  const F = fields(bytes, b)
  let len
  if (ctx) tableTail(bytes, b, sampleCount, ctx)
  switch (b.type) {
    case 'stts':
    case 'ctts':
      len = 8 + 8 * F.u32(4)
      break
    case 'stsc':
      len = 8 + 12 * F.u32(4)
      break
    case 'stss':
      len = 8 + 4 * F.u32(4)
      break
    case 'stsz':
      len = 12 + (F.u32(4) ? 0 : 4 * F.u32(8))
      break
    case 'stz2':
      len = 12 + Math.ceil((F.u32(8) * F.u8(7)) / 8)
      break
    case 'elst':
      len = 8 + (F.u8(0) === 1 ? 20 : 12) * F.u32(4)
      break
    case 'sdtp':
      len = Math.min(F.length, 4 + sampleCount)
      break
    default:
      throw new Mp4Error(`internal: no table layout for '${b.type}'`)
  }
  return makeBox(b.type, F.slice(0, len))
}

/** sgpd of a kept grouping, cut to its entries; null to drop it. */
function sgpdBox(bytes, b, ctx) {
  const F = fields(bytes, b)
  const v = F.u8(0)
  const size = GROUPS[F.type(4)]
  if (!size) return null
  let o = 8
  let defaultLength = size
  if (v >= 1) {
    defaultLength = F.u32(o)
    o += 4
  }
  if (v >= 2) o += 4
  const n = F.u32(o)
  o += 4
  for (let k = 0; k < n; k++) {
    let len = defaultLength
    if (v >= 1 && defaultLength === 0) {
      len = F.u32(o)
      o += 4
    }
    if (len !== size) return null
    F.need(o, len)
    o += len
  }
  if (F.length > o) ctx.drop("bytes after the 'sgpd' table")
  return makeBox('sgpd', F.slice(0, o))
}

function sbgpBox(bytes, b, ctx) {
  const F = fields(bytes, b)
  if (!GROUPS[F.type(4)]) return null
  const o = F.u8(0) === 1 ? 12 : 8
  const len = o + 4 + 8 * F.u32(o)
  if (F.length > len) ctx.drop("bytes after the 'sbgp' table")
  return makeBox('sbgp', F.slice(0, len))
}

// ------------------------------------------------- codec configurations --

function avcC(c, ctx) {
  // ISO 14496-15 §5.3.3: 5 header bytes, SPS list, PPS list, then (High
  // profiles) chroma/bit-depth fields and SPS extensions. Only these are
  // kept; trailing bytes are dropped, every SPS and PPS is cut at its stop
  // bit and the reserved bits are set as the format defines them (R2W-05).
  if (c.length < 7 || c[0] !== 1) throw new Mp4Error('bad H.264 configuration')
  const lenSize = (c[4] & 3) + 1
  if (lenSize === 3) throw new Mp4Error('bad H.264 NAL length size')
  let i = 0
  let chroma = 1
  const list = (n, nalType, out, kind) => {
    for (let k = 0; k < n; k++) {
      if (i + 2 > c.length) throw new Mp4Error('truncated H.264 configuration')
      const len = (c[i] << 8) | c[i + 1]
      if (len < 1 || i + 2 + len > c.length || (c[i + 2] & 0x1f) !== nalType) throw new Mp4Error('bad H.264 configuration')
      let nal = c.subarray(i + 2, i + 2 + len)
      if (kind) {
        let t
        try {
          t = trimH264ParamSet(nal, kind, chroma)
        } catch (e) {
          if (!(e instanceof ParamError)) throw e
          throw new Mp4Error(`an H.264 parameter set can't be checked in the browser (${e.message}); ${TOOL}`)
        }
        if (kind === 'sps' && k === 0) chroma = t.chromaFormat
        if (t.cut) ctx.drop('data after an H.264 parameter set')
        nal = t.nal
      }
      out.push(u16(nal.length), nal)
      i += 2 + len
    }
  }
  const head = Uint8Array.of(c[0], c[1], c[2], c[3], 0xfc | (c[4] & 3), 0xe0 | (c[5] & 0x1f))
  let reservedChanged = head[4] !== c[4] || head[5] !== c[5]
  const parts = [head]
  i = 6
  list(c[5] & 0x1f, 7, parts, 'sps')
  if (i >= c.length) throw new Mp4Error('truncated H.264 configuration')
  parts.push(c.subarray(i, i + 1))
  i += 1
  list(c[i - 1], 8, parts, 'pps')
  // The extension exists for every profile but Baseline, Main and Extended.
  // Its chroma and bit-depth fields are kept; its SPS-extension list (NAL
  // type 13) is not (R3W-01): it only serves auxiliary (alpha) pictures,
  // whose NAL units (type 19) the frames lose anyway, and it is free space.
  if (![66, 77, 88].includes(c[1]) && i + 4 <= c.length) {
    const at = i
    try {
      const fixed = Uint8Array.of(0xfc | (c[i] & 3), 0xf8 | (c[i + 1] & 7), 0xf8 | (c[i + 2] & 7), 0)
      i += 4
      list(c[at + 3], 13, [], null)
      parts.push(fixed)
      if (fixed.subarray(0, 3).some((x, k) => x !== c[at + k])) reservedChanged = true
      if (c[at + 3]) ctx.drop('H.264 SPS extension (auxiliary pictures)')
    } catch (e) {
      if (!(e instanceof Mp4Error)) throw e
      i = at // malformed optional extension: dropped
    }
  }
  if (i < c.length) ctx.drop('bytes after the H.264 configuration')
  if (reservedChanged) ctx.drop('data in reserved header fields')
  return { content: concat(parts), lenSize, chroma }
}

function hvcC(c, ctx) {
  // ISO 14496-15 §8.3.3: 22 fixed bytes, then arrays of NAL units. Only the
  // VPS, SPS and PPS arrays are kept (SEI arrays are dropped), and bytes
  // after the last array are not copied.
  if (c.length < 23 || c[0] !== 1) throw new Mp4Error('bad HEVC configuration')
  const lenSize = (c[21] & 3) + 1
  if (lenSize === 3) throw new Mp4Error('bad HEVC NAL length size')
  const arrays = []
  let count = 0
  let i = 23
  for (let k = 0; k < c[22]; k++) {
    if (i + 3 > c.length) throw new Mp4Error('truncated HEVC configuration')
    const type = c[i] & 0x3f
    const n = (c[i + 1] << 8) | c[i + 2]
    const head = c.slice(i, i + 3)
    i += 3
    const nals = []
    for (let j = 0; j < n; j++) {
      if (i + 2 > c.length) throw new Mp4Error('truncated HEVC configuration')
      const len = (c[i] << 8) | c[i + 1]
      if (len < 2 || i + 2 + len > c.length) throw new Mp4Error('truncated HEVC configuration')
      const nalType = (c[i + 2] >> 1) & 0x3f
      if (type >= 32 && type <= 34 && nalType === type) nals.push(c.subarray(i, i + 2 + len))
      else if ((type === 39 || type === 40) && (nalType === 39 || nalType === 40)) {
        noteSei(ctx, c.subarray(i + 4, i + 2 + len), 'metadata in the codec configuration')
      } else ctx.drop('metadata in the codec configuration')
      i += 2 + len
    }
    if (nals.length) {
      head.set(u16(nals.length), 1)
      arrays.push(head, ...nals)
      count++
    }
  }
  if (i < c.length) ctx.drop('bytes after the HEVC configuration')
  return { content: concat([c.subarray(0, 22), Uint8Array.of(count), ...arrays]), lenSize }
}

function leb128(bytes, i, end) {
  let value = 0
  for (let k = 0; k < 8; k++) {
    if (i + k >= end) throw new Mp4Error('truncated AV1 data')
    const b = bytes[i + k]
    value += (b & 0x7f) * 2 ** (7 * k)
    if (!(b & 0x80)) return [value, i + k + 1]
  }
  throw new Mp4Error('bad AV1 size field')
}

/** Walk the AV1 OBUs in bytes[a, z); calls keep(start, end, type). */
function obus(bytes, a, z, keep) {
  let i = a
  while (i < z) {
    const h = bytes[i]
    if (h & 0x80) throw new Mp4Error('malformed AV1 data')
    const type = (h >> 3) & 15
    let p = i + 1 + ((h >> 2) & 1)
    let e = z
    if (p > z) throw new Mp4Error('truncated AV1 data')
    if (h & 2) {
      let size
      ;[size, p] = leb128(bytes, p, z)
      e = p + size
    }
    if (e > z) throw new Mp4Error('truncated AV1 data')
    keep(i, e, type)
    i = e
  }
}

function av1C(c, ctx) {
  // 4 fixed bytes (3 reserved bits zeroed), then configOBUs: only sequence
  // headers are kept.
  if (c.length < 4 || c[0] !== 0x81) throw new Mp4Error('bad AV1 configuration')
  const head = c.slice(0, 4)
  if (head[3] & 0xe0) ctx.drop('data in reserved header fields')
  head[3] &= 0x1f
  const parts = [head]
  obus(c, 4, c.length, (s, e, type) => {
    if (type === 1) parts.push(c.subarray(s, e))
    else ctx.drop('metadata in the codec configuration')
  })
  return { content: concat(parts), lenSize: 0 }
}

function vpcC(c, ctx) {
  // FullBox; version 1: 8 fields + codecInitializationDataSize (which must
  // be 0 for VP9); version 0: 6 bytes + that size.
  const n = c[0] === 1 ? 12 : c[0] === 0 ? 10 : 0
  if (!n || c.length < n) throw new Mp4Error('bad VP9 configuration')
  const out = c.slice(0, n)
  if (c.length > n || !allZero(out.subarray(n - 2))) ctx.drop('bytes after the VP9 configuration')
  out.fill(0, n - 2)
  return { content: out, lenSize: 0 }
}

function dOps(c, ctx) {
  // Version, OutputChannelCount, PreSkip, InputSampleRate, OutputGain,
  // ChannelMappingFamily, then (family != 0) the channel mapping table.
  if (c.length < 11) throw new Mp4Error('bad Opus configuration')
  const n = c[10] ? 11 + 2 + c[1] : 11
  if (c.length < n) throw new Mp4Error('bad Opus configuration')
  if (c.length > n) ctx.drop('bytes after the Opus configuration')
  return { content: c.slice(0, n), lenSize: 0 }
}

/** An MPEG-4 descriptor at bytes[i]: [tag, length, start of content]. */
function descriptor(bytes, i, end) {
  if (i >= end) throw new Mp4Error('truncated audio configuration')
  const tag = bytes[i++]
  let len = 0
  for (let k = 0; k < 4; k++) {
    if (i >= end) throw new Mp4Error('truncated audio configuration')
    const x = bytes[i++]
    len = len * 128 + (x & 0x7f)
    if (!(x & 0x80)) {
      if (i + len > end) throw new Mp4Error('truncated audio configuration')
      return [tag, len, i]
    }
  }
  throw new Mp4Error('bad audio configuration')
}

function writeDescriptor(tag, ...content) {
  const body = concat(content)
  const len = []
  for (let n = body.length; ; n >>= 7) {
    len.unshift((n & 0x7f) | (len.length ? 0x80 : 0))
    if (n < 128) break
  }
  return concat([Uint8Array.of(tag, ...len), body])
}

/** channelConfiguration of an AAC AudioSpecificConfig (ISO 14496-3
 * 1.6.2.1): object type (5 bits, 31 = 6 more), frequency index (4 bits,
 * 15 = 24 more), then 4 bits. */
function aacChannelConfig(asc) {
  let pos = 0
  const take = (n) => {
    let v = 0
    for (let k = 0; k < n; k++, pos++) {
      if (pos >> 3 >= asc.length) throw new Mp4Error('truncated AAC configuration')
      v = v * 2 + ((asc[pos >> 3] >> (7 - (pos & 7))) & 1)
    }
    return v
  }
  if (take(5) === 31) take(6)
  if (take(4) === 15) take(24)
  return take(4)
}

/** A new esds from the old one's decoder configuration: ES_ID 0, no URL or
 * dependency fields, the 13-byte DecoderConfigDescriptor, the decoder
 * specific info (AAC) and a predefined SLConfigDescriptor. */
function esds(bytes, b, ctx) {
  const end = b.end
  let [tag, len, i] = descriptor(bytes, b.start + b.header + 4, end)
  if (tag !== 3) throw new Mp4Error('bad audio configuration')
  const esEnd = i + len
  if (esEnd < end) ctx.drop('bytes after the audio configuration')
  if (i + 3 > esEnd) throw new Mp4Error('truncated audio configuration')
  const flags = bytes[i + 2]
  if (flags & 0xe0) ctx.drop('stream reference or URL in the audio configuration')
  i += 3
  if (flags & 0x80) i += 2
  if (flags & 0x40) i += 1 + (i < esEnd ? bytes[i] : 0)
  if (flags & 0x20) i += 2
  let dcd = null
  while (i < esEnd) {
    const [t, l, j] = descriptor(bytes, i, esEnd)
    if (t === 4 && !dcd) dcd = [j, j + l]
    else if (!(t === 6 && l === 1 && bytes[j] === 2)) ctx.drop('extra descriptors in the audio configuration')
    i = j + l
  }
  if (!dcd || dcd[1] - dcd[0] < 13) throw new Mp4Error('audio without a decoder configuration')
  const fixed = bytes.slice(dcd[0], dcd[0] + 13)
  let dsi = null
  for (let k = dcd[0] + 13; k < dcd[1]; ) {
    const [t, l, j] = descriptor(bytes, k, dcd[1])
    if (t === 5 && !dsi) dsi = bytes.slice(j, j + l)
    else ctx.drop('extra descriptors in the audio configuration')
    k = j + l
  }
  const oti = fixed[0]
  if (AAC_OTI.has(oti)) {
    if (!dsi) throw new Mp4Error('AAC audio without its configuration')
    if (aacChannelConfig(dsi) === 0) {
      throw new Mp4Error(`AAC audio with a program config element can carry free text; ${TOOL}`)
    }
    // Cut to its parsed length (R2W-05).
    try {
      const t = trimAacConfig(dsi)
      if (t.changed) ctx.drop('bytes after the AAC configuration')
      dsi = t.asc
    } catch (e) {
      if (!(e instanceof ParamError)) throw e
      throw new Mp4Error(`this kind of AAC audio can't be checked in the browser (${e.message}); ${TOOL}`)
    }
  } else if (MP3_OTI.has(oti)) {
    if (dsi) ctx.drop('extra descriptors in the audio configuration')
    dsi = null
  } else {
    throw new Mp4Error(`audio of MPEG-4 object type 0x${oti.toString(16)} can't be cleaned in the browser; ${TOOL}`)
  }
  const dcdOut = writeDescriptor(4, fixed, dsi ? writeDescriptor(5, dsi) : new Uint8Array(0))
  return makeBox('esds', new Uint8Array(4), writeDescriptor(3, u16(0), Uint8Array.of(0), dcdOut, writeDescriptor(6, Uint8Array.of(2))))
}

/** QuickTime's 'wave' (sound description extension): frma, mp4a, the
 * rebuilt esds and the terminator. */
function wave(bytes, b, ctx) {
  const list = kids(bytes, b)
  const e = one(list, 'esds')
  if (!e) throw new Mp4Error('audio without a decoder configuration')
  for (const k of list) if (!WAVE_KIDS.has(k.type)) dropBox(ctx, bytes, k, `sample description '${show(k.type)}' box`)
  return makeBox('wave', makeBox('frma', latin1('mp4a')), makeBox('mp4a', new Uint8Array(4)), esds(bytes, e, ctx), u32(8), new Uint8Array(4))
}

/** Children of a sample entry; a QuickTime entry may end with 4 zero bytes. */
function entryKids(bytes, start, end) {
  try {
    return readBoxes(bytes, start, end)
  } catch (e) {
    const zeros = end - start >= 4 && bytes.subarray(end - 4, end).every((x) => x === 0)
    if (zeros && e instanceof Mp4Error) return readBoxes(bytes, start, end - 4)
    throw e
  }
}

/** Size of a sample entry's fixed fields. QuickTime sound descriptions of
 * version 1 and 2 add 16 / 36 bytes (as ffmpeg reads them: in QuickTime
 * files, or when stsd is version 0). */
function entryFixed(bytes, entry, handler, qtLayout) {
  if (handler === 'vide') return 78
  const v = fields(bytes, entry).u16(8)
  if (qtLayout && v > 2) throw new Mp4Error('unknown sound description version')
  return 28 + (qtLayout && v === 1 ? 16 : qtLayout && v === 2 ? 36 : 0)
}

// The compressorname Bluesky's transcodes carry: ffmpeg's encoder name.
const BENIGN_COMPRESSOR = /^Lavc(\d+(\.\d+)*)? [a-z0-9_-]{1,24}$/

/** The rebuilt sample entry: fixed fields (reserved fields, vendor,
 * quality and compressorname zeroed, data_reference_index 1) and the
 * allowlisted codec configuration. Returns {box, lenSize}. */
function sampleEntry(bytes, entry, handler, qtLayout, ctx) {
  const codec = entry.type
  const F = fields(bytes, entry)
  const fixed = entryFixed(bytes, entry, handler, qtLayout)
  const head = F.slice(0, fixed)
  const zero = (a, z, label = 'data in reserved header fields') => {
    if (!allZero(head.subarray(a, z))) ctx.drop(label)
    head.fill(0, a, z)
  }
  zero(0, 6)
  head.set([0, 1], 6) // data_reference_index: the single self-contained entry
  if (handler === 'vide') {
    zero(8, 24, 'vendor fields in the sample description') // QuickTime version, revision, vendor, temporal and spatial quality
    zero(36, 40) // reserved (QuickTime data size)
    // compressorname: a counted string in 32 bytes.
    const n = head[42]
    if (n) {
      const name = n <= 31 ? String.fromCharCode(...head.subarray(43, 43 + n)) : ''
      const benign = BENIGN_COMPRESSOR.test(name) && allZero(head.subarray(43 + n, 74))
      ctx.drop(benign ? 'encoder name (Lavc)' : 'encoder or camera name (compressorname)', benign)
    } else if (!allZero(head.subarray(42, 74))) ctx.drop('encoder or camera name (compressorname)')
    head.fill(0, 42, 74)
    if (head[76] !== 0xff || head[77] !== 0xff) ctx.drop('data in reserved header fields')
    head.set([0xff, 0xff], 76) // pre_defined = -1
  } else {
    zero(10, 16, 'vendor fields in the sample description') // QuickTime revision and vendor
    zero(22, 24) // reserved (QuickTime packet size)
  }
  const out = [head]
  let config = null
  let lenSize = 0
  const start = entry.start + entry.header + fixed
  const children = entryKids(bytes, start, entry.end)
  const used = children.length ? children.at(-1).end : start
  if (!allZero(bytes.subarray(used, entry.end))) ctx.drop('bytes after the sample description')
  let chroma = 1
  let dolby = false
  for (const c of children) {
    const content = () => bytes.subarray(c.start + c.header, c.end)
    if (DOLBY_VISION.has(c.type)) {
      dolbyVisionBaseLayer(content(), c.type, codec)
      dolby = true
      ctx.drop('Dolby Vision metadata')
    } else if (c.type === CONFIG_OF[codec] && !config) {
      const parsed = { avcC, hvcC, av1C, vpcC, dOps }[c.type](content(), ctx)
      config = makeBox(c.type, parsed.content)
      lenSize = parsed.lenSize
      chroma = parsed.chroma ?? 1
      out.push(config)
    } else if (codec === 'mp4a' && (c.type === 'esds' || c.type === 'wave') && !config) {
      config = c.type === 'esds' ? esds(bytes, c, ctx) : wave(bytes, c, ctx)
      out.push(config)
    } else if (FIXED_CHILD[c.type] && content().length >= FIXED_CHILD[c.type]) {
      if (content().length > FIXED_CHILD[c.type]) ctx.drop(`bytes after the '${c.type}' box`)
      out.push(makeBox(c.type, content().slice(0, FIXED_CHILD[c.type])))
    } else if (c.type === 'colr' && handler === 'vide' && content().length >= 10 && ['nclx', 'nclc'].includes(fourcc(content(), 0))) {
      const n = fourcc(content(), 0) === 'nclx' ? 11 : 10
      if (content().length < n) ctx.drop('colour information')
      else {
        if (content().length > n) ctx.drop("bytes after the 'colr' box")
        out.push(makeBox('colr', content().slice(0, n)))
      }
    } else if (c.type === 'colr') {
      ctx.drop('colour profile (ICC)')
    } else {
      dropBox(ctx, bytes, c, `sample description '${show(c.type)}' box`)
    }
  }
  if (!config) throw new Mp4Error(`the '${show(codec)}' track has no decoder configuration`)
  if (DV_ENTRY[codec] && !dolby) throw new Mp4Error(`a '${codec}' track without its Dolby Vision configuration can't be cleaned in the browser`)
  if (DV_ENTRY[codec]) ctx.drop('Dolby Vision metadata')
  return { box: makeBox(DV_ENTRY[codec] ?? codec, concat(out)), lenSize, chroma }
}

/** Dolby Vision (R3W-02). Profile 8 is one HEVC stream whose base layer is
 * plain HEVC (bl_signal_compatibility_id 1 = HDR10, 2 = SDR, 4 = HLG); the
 * Dolby Vision part is dynamic metadata only: this configuration box and
 * the RPU NAL units (type 62) in the frames. Both are dropped (a 'dvh1' /
 * 'dvhe' sample entry becomes 'hvc1' / 'hev1'), which leaves a plain HEVC
 * file that decodes to the same pictures. Every other profile (5: no
 * standard base layer; 7: an enhancement layer) or a configuration this
 * cannot read is refused. `c` is the DOVIDecoderConfigurationRecord:
 * dv_version_major, dv_version_minor, dv_profile (7 bits), dv_level (6),
 * rpu, el and bl present flags, dv_bl_signal_compatibility_id (4), ... */
function dolbyVisionBaseLayer(c, type, codec) {
  const profile = c.length >= 5 ? c[2] >> 1 : null
  const ok =
    type !== 'dvwC' &&
    c.length >= 5 &&
    c[0] === 1 &&
    profile === 8 &&
    (c[3] & 3) === 1 && // no enhancement layer, a base layer
    DV_BASE_LAYERS.has(c[4] >> 4) &&
    DV_HEVC.has(codec)
  if (!ok) {
    const which = profile === null ? '' : ` (profile ${profile}${profile === 8 ? `.${c[4] >> 4}` : ''})`
    throw new Mp4Error(`Dolby Vision video${which} would lose its enhancement data; convert it to plain HEVC or H.264 first`)
  }
}

// ------------------------------------------------------- video frames ----

const NAL_KEEP = {
  // The CLI's allowlists (media.py _SEI_FILTERS).
  avcC: (h) => {
    const t = h & 0x1f
    return (t >= 1 && t <= 5) || (t >= 7 && t <= 11)
  },
  hvcC: (h) => {
    const t = (h >> 1) & 0x3f
    return t <= 9 || (t >= 16 && t <= 21) || (t >= 32 && t <= 37)
  },
}

/** Records a unit removed from a frame (only in the first, measuring pass). */
function noteUnit(ctx, bytes, s, e, kind, lenSize) {
  if (kind === 'avcC') {
    const t = bytes[s + lenSize] & 0x1f
    const payload = bytes.subarray(s + lenSize + 1, e)
    if (t === 6) noteSei(ctx, payload, 'in-frame metadata')
    else if (t === 12) ctx.drop(fillerBenign(payload) ? 'filler data' : 'in-frame data (filler data with content)', fillerBenign(payload))
    else ctx.drop(`in-frame data (H.264 unit type ${t})`)
  } else if (kind === 'hvcC') {
    const t = (bytes[s + lenSize] >> 1) & 0x3f
    const payload = bytes.subarray(s + lenSize + 2, e)
    if (t === 39 || t === 40) noteSei(ctx, payload, 'in-frame metadata')
    else if (t === 38) ctx.drop(fillerBenign(payload) ? 'filler data' : 'in-frame data (filler data with content)', fillerBenign(payload))
    else if (t === 62) ctx.drop('Dolby Vision metadata (in-frame RPU)')
    else ctx.drop(`in-frame data (HEVC unit type ${t})`)
  } else {
    const t = (bytes[s] >> 3) & 15
    ctx.drop(t === 5 ? 'in-frame metadata (AV1 metadata unit)' : `in-frame data (AV1 unit type ${t})`)
  }
}

/** An H.264 SPS or PPS inside a frame (R3W-01), cut at its stop bit as the
 * avcC copies are. `ps` holds the track's state: `chroma`, the chroma
 * format of the last SPS (a PPS's length depends on it), and `cuts`, the
 * kept NAL length of each unit that was cut, by its offset in the file.
 * The measuring pass (ctx given) parses, in decoding order, and fills
 * `cuts`; the writing pass only reads it. Returns the kept NAL length. */
function inFrameParamSet(bytes, i, e, lenSize, ps, ctx) {
  if (!ctx) return ps.cuts.get(i) ?? e - i - lenSize
  const nal = bytes.subarray(i + lenSize, e)
  let t
  try {
    t = trimH264ParamSet(nal, (nal[0] & 0x1f) === 7 ? 'sps' : 'pps', ps.chroma)
  } catch (err) {
    if (!(err instanceof ParamError)) throw err
    throw new Mp4Error(`an H.264 parameter set in a frame can't be checked in the browser (${err.message}); ${TOOL}`)
  }
  if ((nal[0] & 0x1f) === 7) ps.chroma = t.chromaFormat
  if (t.cut) {
    ctx.drop('data after an H.264 parameter set')
    ps.cuts.set(i, t.nal.length)
  }
  return t.nal.length
}

/** Walk one video sample bytes[a, z); emit(start, end) for each unit that
 * is kept as it is, emit(null, null, bytes) for one that is rewritten, and
 * with `ctx` record each unit that is not kept. `ps`: see
 * inFrameParamSet. Returns the kept length. */
function filterSample(bytes, a, z, kind, lenSize, ps, emit, ctx = null) {
  let kept = 0
  const keep = (s, e) => {
    kept += e - s
    if (emit) emit(s, e)
  }
  if (kind === 'avcC' || kind === 'hvcC') {
    const allowed = NAL_KEEP[kind]
    for (let i = a; i < z; ) {
      if (i + lenSize > z) throw new Mp4Error('malformed video frame (NAL length)')
      let n = 0
      for (let k = 0; k < lenSize; k++) n = n * 256 + bytes[i + k]
      const e = i + lenSize + n
      if (n < (kind === 'hvcC' ? 2 : 1) || e > z) throw new Mp4Error('malformed video frame (NAL length)')
      const type = bytes[i + lenSize] & 0x1f
      if (kind === 'avcC' && (type === 7 || type === 8)) {
        const len = inFrameParamSet(bytes, i, e, lenSize, ps, ctx)
        if (len === n) keep(i, e)
        else {
          kept += lenSize + len
          if (emit) {
            const unit = new Uint8Array(lenSize + len)
            for (let k = 0, x = len; k < lenSize; k++, x = Math.floor(x / 256)) unit[lenSize - 1 - k] = x & 255
            unit.set(bytes.subarray(i + lenSize, i + lenSize + len), lenSize)
            emit(null, null, unit)
          }
        }
      } else if (allowed(bytes[i + lenSize])) keep(i, e)
      else if (ctx) noteUnit(ctx, bytes, i, e, kind, lenSize)
      i = e
    }
  } else if (kind === 'av1C') {
    obus(bytes, a, z, (s, e, type) => {
      if (AV1_KEEP.has(type)) keep(s, e)
      else if (ctx) noteUnit(ctx, bytes, s, e, kind, 0)
    })
  } else {
    keep(a, z)
  }
  if (z > a && kept === 0) throw new Mp4Error('a video frame holds only in-frame metadata')
  return kept
}

// ------------------------------------------------------------------ main --

// ffmpeg's minor version for isom / mp4 / mov files is 0x200.
const MINOR_VERSIONS = new Set([0, 1, 0x200])

function ftypBox(bytes, ftyp, ctx) {
  const F = fields(bytes, ftyp)
  F.need(0, 8)
  const brands = []
  for (let o = 8; o + 4 <= F.length; o += 4) brands.push(F.type(o))
  if (F.length % 4) ctx.drop('bytes after the file type box')
  const major = F.type(0)
  if (!BRANDS.has(major) || brands.some((b) => !BRANDS.has(b))) ctx.drop('vendor or camera file type (ftyp brand)')
  if (!MINOR_VERSIONS.has(F.u32(4))) ctx.drop('file type version (ftyp)')
  const compatible = [...new Set(brands.filter((b) => BRANDS.has(b)))]
  const keepMajor = BRANDS.has(major) ? major : 'isom'
  if (!compatible.includes(keepMajor)) compatible.unshift(keepMajor)
  return makeBox('ftyp', latin1(keepMajor), u32(0), ...compatible.map(latin1))
}

function isQuickTime(bytes, ftyp) {
  const F = fields(bytes, ftyp)
  if (F.type(0) === 'qt  ') return true
  for (let o = 8; o + 4 <= F.length; o += 4) if (F.type(o) === 'qt  ') return true
  return false
}

/** Is this movie-level udta what ffmpeg writes and Bluesky's transcodes
 * carry: one ISO meta (hdlr 'mdir', reserved 'appl' or zeros, no name)
 * whose ilst holds only ©too = "Lavf<version>", and empty padding? */
function benignUdta(bytes, udta) {
  try {
    for (const m of kids(bytes, udta)) {
      if (PADDING.has(m.type) && allZero(bytes.subarray(m.start + m.header, m.end))) continue
      if (m.type !== 'meta' || !allZero(bytes.subarray(m.start + m.header, m.start + m.header + 4))) return false
      for (const c of kids(bytes, m, 4)) {
        const body = bytes.subarray(c.start + c.header, c.end)
        if (PADDING.has(c.type) && allZero(body)) continue
        if (c.type === 'hdlr') {
          if (body.length < 24 || body.length > 25 || !allZero(body.subarray(0, 8)) || fourcc(body, 8) !== 'mdir') return false
          const r = body.subarray(12)
          if (!(allZero(r) || (fourcc(r, 0) === 'appl' && allZero(r.subarray(4))))) return false
        } else if (c.type === 'ilst') {
          for (const it of kids(bytes, c)) {
            if (it.type !== '\xa9too') return false
            const d = kids(bytes, it)
            if (d.length !== 1 || d[0].type !== 'data') return false
            const db = bytes.subarray(d[0].start + d[0].header, d[0].end)
            if (db.length < 8 || db[3] !== 1 || !allZero(db.subarray(0, 3)) || !allZero(db.subarray(4, 8))) return false
            if (!/^Lavf\d+(\.\d+)*$/.test(String.fromCharCode(...db.subarray(8, 40))) || db.length > 40) return false
          }
        } else return false
      }
    }
    return true
  } catch (e) {
    if (e instanceof Mp4Error) return false
    throw e
  }
}

/** The parts of a kept track that don't depend on the new layout. */
function prepareTrack(bytes, trak, handler, qt, mdats, ctx) {
  const tk = kids(bytes, trak)
  const mdia = one(tk, 'mdia')
  const md = kids(bytes, mdia)
  const minf = one(md, 'minf')
  if (!minf) throw new Mp4Error('a track has no media information')
  const mi = kids(bytes, minf)
  const stbl = one(mi, 'stbl')
  if (!stbl) throw new Mp4Error('a track has no sample table')
  const sb = kids(bytes, stbl)
  const stsd = one(sb, 'stsd')
  if (!stsd) throw new Mp4Error('a track has no sample description')
  const D = fields(bytes, stsd)
  const entries = kids(bytes, stsd, 8)
  if (D.u32(4) !== 1 || entries.length !== 1) {
    throw new Mp4Error(`a track has ${D.u32(4)} sample descriptions; ${TOOL}`)
  }
  const dinf = one(mi, 'dinf')
  const dinfKids = dinf ? kids(bytes, dinf) : []
  const dref = dinf && one(dinfKids, 'dref')
  for (const c of dinfKids) if (c.type !== 'dref') dropBox(ctx, bytes, c, `track '${show(c.type)}' box`)
  if (dref) {
    const refs = kids(bytes, dref, 8)
    for (const d of refs) {
      if (!(fields(bytes, d).u32(0) & 1)) throw new Mp4Error(`the video refers to media in another file; ${TOOL}`)
    }
    // A bare self-reference is what every muxer writes; anything more can
    // hold a path or a volume name.
    const bare = refs.length === 1 && ['url ', 'alis'].includes(refs[0].type) && refs[0].end - refs[0].start === 12
    if (!bare || fields(bytes, dref).u32(4) !== 1) ctx.drop('file path reference (dref)')
  }
  const entry = sampleEntry(bytes, entries[0], handler, qt || D.u8(0) === 0, ctx)
  const table = sampleTable(bytes, sb, mdats)
  const kind = handler === 'vide' ? CONFIG_OF[entries[0].type] : null

  const tkhd = one(tk, 'tkhd')
  const mdhd = one(md, 'mdhd')
  const hdlr = one(md, 'hdlr')
  if (!tkhd || !mdhd || !hdlr) throw new Mp4Error('a track lacks its header boxes')
  for (const c of tk) if (!['tkhd', 'edts', 'mdia'].includes(c.type)) dropBox(ctx, bytes, c, `track '${show(c.type)}' box`)
  for (const c of md) if (!['mdhd', 'hdlr', 'minf'].includes(c.type)) dropBox(ctx, bytes, c, `track '${show(c.type)}' box`)
  for (const c of mi) if (!['vmhd', 'smhd', 'dinf', 'stbl'].includes(c.type)) dropBox(ctx, bytes, c, `track '${show(c.type)}' box`)

  const edts = one(tk, 'edts')
  const edtsKids = edts ? kids(bytes, edts) : []
  for (const c of edtsKids) if (c.type !== 'elst') dropBox(ctx, bytes, c, `track '${show(c.type)}' box`)
  const elst = edts && one(edtsKids, 'elst')
  const header = [timesBox(bytes, tkhd, [84, 96], ctx)]
  if (elst) header.push(makeBox('edts', tableBox(bytes, elst, 0, ctx)))
  const mediaHeader = [timesBox(bytes, mdhd, [24, 36], ctx), hdlrBox(bytes, hdlr, ctx)]
  // vmhd: graphicsmode copy, opcolor 0; smhd: balance kept, reserved 0.
  const mhd = one(mi, handler === 'vide' ? 'vmhd' : 'smhd')
  let mediaInfoHeader
  if (handler === 'vide') {
    const standard = Uint8Array.of(0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
    if (mhd && !fields(bytes, mhd).slice(0, Math.min(12, mhd.end - mhd.start - mhd.header)).every((x, k) => x === standard[k])) {
      ctx.drop('data in reserved header fields')
    }
    mediaInfoHeader = makeBox('vmhd', standard)
  } else {
    const c = new Uint8Array(8)
    if (mhd && mhd.end - mhd.start - mhd.header >= 8) {
      const F = fields(bytes, mhd)
      c.set(F.slice(4, 2), 4)
      if (!allZero(F.slice(0, 4)) || !allZero(F.slice(6, 2))) ctx.drop('data in reserved header fields')
    }
    mediaInfoHeader = makeBox('smhd', c)
  }
  if (mhd && mhd.end - mhd.start - mhd.header > (handler === 'vide' ? 12 : 8)) ctx.drop(`bytes after the '${mhd.type}' header`)
  const newDinf = makeBox('dinf', makeBox('dref', new Uint8Array(4), u32(1), makeBox('url ', Uint8Array.of(0, 0, 0, 1))))

  // stbl in its original order; stsz and stco are filled in later.
  const tables = []
  for (const c of sb) {
    if (!STBL_KEEP.has(c.type)) {
      dropBox(ctx, bytes, c, `sample table '${show(c.type)}' box`)
      continue
    }
    if (c.type === 'stsd') tables.push(makeBox('stsd', Uint8Array.of(D.u8(0), 0, 0, 0), u32(1), entry.box))
    else if (c.type === 'stco' || c.type === 'co64') {
      tableTail(bytes, c, table.count, ctx)
      tables.push('offsets')
    } else if ((c.type === 'stsz' || c.type === 'stz2') && kind) {
      tableTail(bytes, c, table.count, ctx)
      tables.push('sizes')
    } else if (c.type === 'sgpd' || c.type === 'sbgp') {
      const b = c.type === 'sgpd' ? sgpdBox(bytes, c, ctx) : sbgpBox(bytes, c, ctx)
      if (b) tables.push(b)
      else ctx.drop(`sample group '${show(c.type)}' box`)
    } else tables.push(tableBox(bytes, c, table.count, ctx))
  }
  const ps = { chroma: entry.chroma, cuts: new Map() }
  return { trak, handler, kind, lenSize: entry.lenSize, ps, table, header, mediaHeader, mediaInfoHeader, newDinf, tables, newSizes: null }
}

function trakBox(t, offsetsBox) {
  const stbl = makeBox('stbl', concat(t.tables.map((x) => (x === 'offsets' ? offsetsBox : x === 'sizes' ? t.sizesBox : x))))
  const minf = makeBox('minf', t.mediaInfoHeader, t.newDinf, stbl)
  return makeBox('trak', ...t.header, makeBox('mdia', ...t.mediaHeader, minf))
}

/** Whether the bytes of the mdat payloads that no kept chunk uses are all
 * zero. Both lists are in file order: one pass. */
function gapsZero(bytes, mdats, chunks) {
  let k = 0
  for (const [a, z] of mdats) {
    let at = a
    while (k < chunks.length && chunks[k].c.a < z) {
      const c = chunks[k].c
      if (c.a >= a) {
        if (!allZero(bytes.subarray(at, c.a))) return false
        at = Math.max(at, c.a + c.len)
      }
      k++
    }
    if (!allZero(bytes.subarray(at, z))) return false
  }
  return true
}

/** Strip identifying metadata from an MP4 / MOV file (see the top of this
 * file). Returns {bytes, removed, findings}: `removed` a list of what was
 * taken out (for the user), `findings` a Map label -> benign (see the
 * top). Throws Mp4Error when the file is not an ISO-BMFF file this code can
 * clean safely. With `dryRun` nothing is built (bytes is null): the
 * findings alone, for postedVideoProblems. */
export function stripMp4(input, { dryRun = false } = {}) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input)
  const top = readBoxes(bytes)
  if (!top.length || top[0].type !== 'ftyp') throw new Mp4Error('not an MP4/MOV file')
  if (top.some((b) => b.type === 'moof')) throw new Mp4Error('fragmented MP4 is not supported in the browser')
  const moovs = top.filter((b) => b.type === 'moov')
  const mdats = payloads(top)
  if (moovs.length !== 1 || !mdats.length) throw new Mp4Error('expected one moov box and media data')
  const moov = moovs[0]
  const mv = kids(bytes, moov)
  if (mv.some((b) => b.type === 'mvex')) throw new Mp4Error('fragmented MP4 is not supported in the browser')
  const mvhd = one(mv, 'mvhd')
  if (!mvhd) throw new Mp4Error('no movie header')
  const qt = isQuickTime(bytes, top[0])

  const ctx = makeFindings()
  const ftyp = ftypBox(bytes, top[0], ctx)
  const mvhdBox = timesBox(bytes, mvhd, [100, 112], ctx)
  for (const b of top.slice(1)) if (!['moov', 'mdat'].includes(b.type)) dropBox(ctx, bytes, b, `'${show(b.type)}' box`)
  for (const c of mv) {
    if (c.type === 'mvhd' || c.type === 'trak') continue
    if (c.type === 'udta' && benignUdta(bytes, c)) ctx.drop('encoder tag (Lavf)', true)
    else dropBox(ctx, bytes, c, `movie '${show(c.type)}' box`)
  }

  // Choose the tracks: the first video track and every sound track.
  const keptTraks = []
  let video = null
  for (const c of mv) {
    if (c.type !== 'trak') continue
    const h = handlerType(bytes, c)
    const entry = h === 'vide' || h === 'soun' ? path(bytes, c, 'mdia', 'minf', 'stbl', 'stsd') : null
    const codec = entry && entry.end - entry.start >= entry.header + 16 ? fourcc(bytes, entry.start + entry.header + 12) : '?'
    if (h === 'vide') {
      if (!VIDEO_CODECS.has(codec) && !DV_ENTRY[codec]) {
        throw new Mp4Error(
          `a video track is in '${show(codec)}' format, which the browser can't clean (only H.264, HEVC, AV1 and VP9); ${TOOL}`,
        )
      }
      if (video) {
        ctx.drop('extra video track')
        continue
      }
      video = c
      keptTraks.push([c, h])
    } else if (h === 'soun') {
      if (!AUDIO_CODECS.has(codec)) {
        throw new Mp4Error(`the sound is in '${show(codec)}' format, which the browser can't clean (only AAC, MP3 and Opus); ${TOOL}`)
      }
      keptTraks.push([c, h])
    } else {
      ctx.drop(`'${show(h || '?')}' track`)
    }
  }
  if (!video) throw new Mp4Error('no video track')

  const tracks = keptTraks.map(([c, h]) => prepareTrack(bytes, c, h, qt, mdats, ctx))

  // Every kept chunk, in file order; no two may share bytes.
  const chunks = []
  for (const t of tracks) for (const c of t.table.chunks) if (c.n > 0) chunks.push({ t, c })
  chunks.sort((x, y) => x.c.a - y.c.a)
  for (let k = 1; k < chunks.length; k++) {
    const p = chunks[k - 1].c
    if (chunks[k].c.a < p.a + p.len) throw new Mp4Error('two chunks share media data')
  }

  // New sample sizes of the filtered video track, chunk by chunk.
  let inFrame = 0
  for (const t of tracks) {
    if (!t.kind) continue
    t.newSizes = new Uint32Array(t.table.count)
    for (const c of t.table.chunks) {
      let at = c.a
      let len = 0
      for (let k = c.first; k < c.first + c.n; k++) {
        const size = t.table.sizeOf(k)
        t.newSizes[k] = filterSample(bytes, at, at + size, t.kind, t.lenSize, t.ps, null, ctx)
        len += t.newSizes[k]
        at += size
      }
      inFrame += c.len - len
      c.newLen = len
    }
    t.sizesBox = tableOf('stsz', [0], t.newSizes)
  }
  const used = chunks.reduce((n, { c }) => n + c.len, 0)
  const total = mdats.reduce((n, [a, z]) => n + (z - a), 0)
  if (total > used) {
    const zero = gapsZero(bytes, mdats, chunks)
    ctx.drop(zero ? 'empty padding' : 'media data no kept track uses', zero)
  }
  // For the user: what was not benign, then two summary items.
  const removed = [...ctx.findings].filter(([, benign]) => !benign).map(([label]) => label)
  if (inFrame > 0) removed.push('in-frame metadata (SEI)')
  removed.push('creation times, languages, handler and encoder names')
  if (dryRun) return { bytes: null, removed: [...new Set(removed)], findings: ctx.findings }

  // New layout: ftyp, moov, mdat with the kept chunks in their old order.
  let cursor = 0
  for (const { c } of chunks) {
    c.newA = cursor
    cursor += c.newLen ?? c.len
  }
  const mdatLen = cursor
  const build = (base, wide) => {
    const offsetsBox = (t) => {
      const vals = t.table.chunks.map((c) => base + (c.n > 0 ? c.newA : 0))
      return tableOf(wide ? 'co64' : 'stco', [], vals, wide)
    }
    return makeBox('moov', concat([mvhdBox, ...tracks.map((t) => trakBox(t, offsetsBox(t)))]))
  }
  const mdatHeader = mdatLen + 8 > 0xffffffff ? 16 : 8
  const moovSize = build(0, false).length
  const wide = ftyp.length + moovSize + mdatHeader + mdatLen > 0xffffffff
  const base = ftyp.length + (wide ? build(0, true).length : moovSize) + mdatHeader
  const newMoov = build(base, wide)

  const out = new Uint8Array(base + mdatLen)
  out.set(ftyp, 0)
  out.set(newMoov, ftyp.length)
  const head = ftyp.length + newMoov.length
  if (mdatHeader === 8) out.set(concat([u32(8 + mdatLen), latin1('mdat')]), head)
  else out.set(concat([u32(1), latin1('mdat'), u64(16 + mdatLen)]), head)
  for (const { t, c } of chunks) {
    let pos = base + c.newA
    if (!t.kind) {
      out.set(bytes.subarray(c.a, c.a + c.len), pos)
      continue
    }
    let at = c.a
    for (let k = c.first; k < c.first + c.n; k++) {
      const size = t.table.sizeOf(k)
      filterSample(bytes, at, at + size, t.kind, t.lenSize, t.ps, (s, e, unit = bytes.subarray(s, e)) => {
        out.set(unit, pos)
        pos += unit.length
      })
      at += size
    }
  }
  check(out)
  return { bytes: out, removed: [...new Set(removed)], findings: ctx.findings }
}

/** The posted-video check (R2W-03): the stripper's own analysis, run as a
 * dry run. A post can't be changed, so it passes only if everything the
 * stripper would remove or change is benign (see the top of this file).
 * Returns the labels of what is not ([] = passes). A file that is not
 * MP4/MOV, or that the stripper refuses (fragmented, damaged, another
 * codec), can't be checked and is never passed. */
export function postedVideoProblems(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input)
  if (!isMp4(bytes)) return [UNKNOWN_CONTAINER]
  let findings
  try {
    findings = stripMp4(bytes, { dryRun: true }).findings
  } catch (e) {
    if (!(e instanceof Mp4Error)) return [DAMAGED]
    const why = e.message.replace(/;?\s*use the consentvid command-line tool$/, '')
    return [`cannot be checked in the browser: ${why}`]
  }
  return [...findings].filter(([, benign]) => !benign).map(([label]) => label)
}

// ----------------------------------------------------------------- audit --

const TREE = {
  moov: ['mvhd', 'trak'],
  trak: ['tkhd', 'edts', 'mdia'],
  edts: ['elst'],
  mdia: ['mdhd', 'hdlr', 'minf'],
  minf: ['vmhd', 'smhd', 'dinf', 'stbl'],
  dinf: ['dref'],
  stbl: [...STBL_KEEP],
}
const ENTRY_KIDS = {
  vide: new Set(['avcC', 'hvcC', 'av1C', 'vpcC', 'pasp', 'colr', 'btrt', 'fiel', 'clli', 'mdcv']),
  soun: new Set(['esds', 'dOps', 'btrt', 'wave']),
}
const WAVE_KIDS = new Set(['frma', 'mp4a', 'esds', '\0\0\0\0'])

/** Audit a stripped file: every box on the allowlist, one video track and
 * only sound tracks besides, every table and chunk inside the file, and
 * nothing the posted-video check would flag. Throws Mp4Error otherwise. */
export function check(bytes) {
  const top = readBoxes(bytes)
  if (top.map((b) => b.type).join() !== 'ftyp,moov,mdat') throw new Mp4Error('internal: unexpected top-level boxes')
  const mdats = payloads(top)
  const qt = isQuickTime(bytes, top[0])
  const bad = (type, where) => {
    throw new Mp4Error(`internal: '${show(type)}' box left in ${where}`)
  }
  let videos = 0
  const walk = (b, handler) => {
    for (const c of kids(bytes, b)) {
      if (!TREE[b.type].includes(c.type)) bad(c.type, b.type)
      if (c.type === 'trak') {
        const h = handlerType(bytes, c)
        if (h === 'vide') videos++
        else if (h !== 'soun') bad(h || '?', 'a track handler')
        walk(c, h)
        const stbl = path(bytes, c, 'mdia', 'minf', 'stbl')
        if (!stbl) throw new Mp4Error('internal: track without a sample table')
        sampleTable(bytes, kids(bytes, stbl), mdats)
      } else if (c.type === 'dref') {
        const refs = kids(bytes, c, 8)
        if (refs.length !== 1 || refs[0].type !== 'url ' || refs[0].end - refs[0].start !== 12) bad(c.type, 'dinf')
      } else if (c.type === 'stsd') {
        const entries = kids(bytes, c, 8)
        if (entries.length !== 1) bad('stsd', 'stbl')
        for (const e of entries) {
          if (!(handler === 'vide' ? VIDEO_CODECS : AUDIO_CODECS).has(e.type)) bad(e.type, 'stsd')
          const fixed = entryFixed(bytes, e, handler, qt || fields(bytes, c).u8(0) === 0)
          for (const k of readBoxes(bytes, e.start + e.header + fixed, e.end)) {
            if (!ENTRY_KIDS[handler].has(k.type)) bad(k.type, e.type)
            if (k.type === 'wave') for (const w of kids(bytes, k)) if (!WAVE_KIDS.has(w.type)) bad(w.type, 'wave')
          }
        }
      } else if (TREE[c.type]) {
        walk(c, handler)
      }
    }
  }
  walk(top[1], null)
  if (videos !== 1) throw new Mp4Error('internal: not exactly one video track')
  const found = scanMetadata(bytes)
  if (found.length) throw new Mp4Error(`internal: the cleaned file still carries metadata (${found.join(', ')})`)
  return true
}

/** Is this an ISO-BMFF (MP4 / MOV) file? */
export function isMp4(bytes) {
  return bytes.length >= 12 && fourcc(bytes, 4) === 'ftyp'
}

/** For tests: the tracks of a file, their handler types and sample ranges. */
export const _internal = {
  tracks(bytes) {
    const moov = readBoxes(bytes).find((b) => b.type === 'moov')
    return moov ? readBoxes(bytes, moov.start + moov.header, moov.end).filter((b) => b.type === 'trak') : []
  },
  handlerType,
  sampleRanges,
}
