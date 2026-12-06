// Pre-flight checks the app runs before offering to sign: the JS mirror of
// consentvid.signals (bot self-label, community.lexicon.preference.ai) and a
// heuristic scan of the video bytes for identifying container metadata.
//
// These are courtesy checks that explain a refusal up front. The binding
// checks are the readers' (resync, export, AppView): they read the same
// records with signature and Merkle proofs and drop the clip.

import { AI_PREF_NSID, SELF_LABELS_TYPE } from './records.js'

export const BOT_LABEL = 'bot'
export const OUR_COLLECTIONS = [
  'org.consentvid.video',
  'org.consentvid.videoV2',
  'org.consentvid.consent',
  'org.consentvid.consentV2',
]

/** Does an app.bsky.actor.profile record carry the 'bot' self-label? */
export function isBotProfile(profile) {
  const labels = profile && profile.labels
  if (!labels || labels.$type !== SELF_LABELS_TYPE || !Array.isArray(labels.values)) return false
  return labels.values.some((v) => v && v.val === BOT_LABEL)
}

function scopeOf(record) {
  if (!record || record.$type !== AI_PREF_NSID) return null
  const scope = record.scope
  const t = scope && scope.$type
  if (t === '#globalScope' || t === `${AI_PREF_NSID}#globalScope`) return ['global', null]
  if ((t === '#collectionScope' || t === `${AI_PREF_NSID}#collectionScope`) && typeof scope.collection === 'string')
    return ['collection', scope.collection]
  if ((t === '#entityScope' || t === `${AI_PREF_NSID}#entityScope`) && typeof scope.entity === 'string')
    return ['entity', scope.entity]
  return null
}

function trainingAllow(record) {
  const allow = record?.preferences?.training?.allow
  return typeof allow === 'boolean' ? allow : null
}

/** {denied, detail} from the 'self' preference record (or null) and the
 * other preference records (signals.decide_training): an override scoped to
 * a ConsentVid collection beats the account-wide default, and among those a
 * deny wins. Entity-scoped overrides are ignored. */
export function decideTraining(globalRecord, overrides) {
  const relevant = []
  for (const rec of overrides || []) {
    const scope = scopeOf(rec)
    if (scope && scope[0] === 'collection' && OUR_COLLECTIONS.includes(scope[1])) {
      const allow = trainingAllow(rec)
      if (allow !== null) relevant.push([allow, scope[1]])
    }
  }
  if (relevant.length) {
    const denied = relevant.filter(([allow]) => allow === false)
    if (denied.length) return { denied: true, detail: `override for ${denied[0][1]}` }
    return { denied: false, detail: 'override allows training' }
  }
  const scope = scopeOf(globalRecord)
  if (scope && scope[0] === 'global' && trainingAllow(globalRecord) === false)
    return { denied: true, detail: 'account-wide default' }
  return { denied: false, detail: '' }
}

// A scan of MP4/MOV bytes for identifying metadata. Since R2W-03 it is no
// longer what decides a posted video (mp4strip.postedVideoProblems does,
// from the stripper's own analysis); it audits the stripper's output
// (mp4strip.check) and re-checks an upload after stripping. Two parts:
//   * a structural walk of the MP4/MOV box tree outside mdat: any user-data
//     (udta) entry, any meta keys/ilst entry, cover art, XMP or other uuid
//     boxes, padding boxes holding data, unknown boxes, tracks other than
//     video and sound, more than one video track, a picture (MJPEG/JPEG/PNG)
//     track, non-zero creation or modification times in mvhd/tkhd/mdhd, a
//     data reference with a path, and user-data SEI (payload type 5, except
//     x264's and x265's settings strings) in the HEVC configuration and the
//     first frames of an H.264/HEVC track.
//     The only entries taken as benign are ffmpeg's encoder tag ("Lavf…")
//     and empty padding;
//   * a byte search for known markers (below) in the same region, which
//     also catches them inside boxes the walk doesn't parse.
// Other containers (WebM, Matroska, AVI, ...) can't be walked: the whole
// file is searched for the long markers only, and the result always
// includes UNKNOWN_CONTAINER so that the caller refuses unless the user
// insists. A box tree that doesn't parse gives DAMAGED likewise.
export const UNKNOWN_CONTAINER = 'unknown container (cannot be checked in the browser)'
export const DAMAGED = 'damaged MP4/MOV structure (cannot be checked in the browser)'

const MARKERS = [
  ['©xyz', 'GPS location (©xyz)'],
  ['com.apple.quicktime.location', 'GPS location (Apple)'],
  ['com.apple.quicktime.make', 'device make (Apple)'],
  ['com.apple.quicktime.model', 'device model (Apple)'],
  ['com.apple.quicktime.software', 'device software (Apple)'],
  ['mebx', 'Apple timed metadata track'],
  ['loci', 'location (3GPP)'],
  ['<x:xmpmeta', 'XMP metadata'],
  ['gpmd', 'GoPro telemetry track'],
]

function bytesOf(s) {
  // Latin-1: the markers are byte strings (© is 0xA9 in QuickTime atom names).
  return Uint8Array.from([...s].map((ch) => ch.charCodeAt(0) & 0xff))
}

const COMPILED = MARKERS.map(([m, label]) => [bytesOf(m), label])

/** Labels of identifying metadata found in the bytes (deduplicated; see
 * above). In an ISO-BMFF (MP4/MOV) file the boxes outside 'mdat' are
 * walked and searched (short atom names would otherwise match by chance
 * inside compressed media); only the first frames of the video track are
 * read, for SEI. */
export function scanMetadata(bytes) {
  const regions = mp4MetadataRegions(bytes)
  const found = []
  for (const [needle, label] of COMPILED) {
    if (regions === null) {
      if (needle.length > 4 && indexOf(bytes, needle) >= 0) found.push(label)
    } else if (regions.some(([a, b]) => indexOf(bytes.subarray(a, b), needle) >= 0)) {
      found.push(label)
    }
  }
  if (regions === null) {
    found.push(bytes.length >= 8 && text(bytes, 4, 8) === 'ftyp' ? DAMAGED : UNKNOWN_CONTAINER)
  } else {
    try {
      walkMp4(bytes, found)
    } catch {
      found.push(DAMAGED)
    }
  }
  return [...new Set(found)]
}

// ------------------------------------------------- structural MP4 walk --

const XMP_UUID = 'be7acfcb97a942e89c71999491e3afac'
// The encoder-settings strings x264 and x265 write as user-data SEI.
const ENCODER_SEI_UUIDS = new Set(['dc45e9bde6d948b7962cd820d923eeef', '2ca2de09b51747dbbb55a4fe7fc2fc4e'])
// User-data and ilst entries: labels for the ones that are understood.
const ITEM_LABELS = {
  '©xyz': 'GPS location (©xyz)',
  loci: 'location (3GPP)',
  '©mak': 'device make (©mak)',
  '©mod': 'device model (©mod)',
  '©day': 'recording date (©day)',
  '©ART': 'artist or author name',
  '©aut': 'artist or author name',
  auth: 'artist or author name',
  perf: 'artist or author name',
  '©cmt': 'comment',
  '©des': 'comment',
  dscp: 'comment',
  '©nam': 'title',
  titl: 'title',
  '©too': 'software name',
  '©swr': 'software name',
  '©enc': 'software name',
  covr: 'cover art',
  XMP_: 'XMP metadata',
}
const TOP_BENIGN = new Set(['ftyp', 'mdat', 'moof', 'mfra', 'sidx', 'styp', 'ssix', 'prft'])
const STBL_BENIGN = new Set([
  'stsd', 'stts', 'ctts', 'stsc', 'stsz', 'stz2', 'stco', 'co64', 'stss', 'sdtp', 'sgpd', 'sbgp', 'cslg', 'stps', 'subs',
  'saiz', 'saio', 'stsh', 'padb', 'stdp',
])
const PICTURE_CODECS = new Set(['jpeg', 'mjpa', 'mjpb', 'mjp2', 'png '])
const SUBTITLE_HANDLERS = new Set(['text', 'sbtl', 'subt', 'clcp'])

class Broken extends Error {}

/** Latin-1 text of bytes[a, b), at most 256 characters. */
function text(bytes, a, b) {
  return String.fromCharCode(...bytes.subarray(a, Math.min(b, a + 256)))
}

/** A box type or key as text that is safe to show. */
function shown(s, max = 48) {
  return [...s]
    .slice(0, max)
    .map((c) => (c === '©' || (c >= ' ' && c <= '~') ? c : '?'))
    .join('')
}

function hex(bytes, a, n) {
  return [...bytes.subarray(a, a + n)].map((x) => x.toString(16).padStart(2, '0')).join('')
}

function walkMp4(bytes, found) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const add = (label) => found.push(label)
  const need = (b, o, n) => {
    if (b.body + o + n > b.end) throw new Broken()
  }
  const u8 = (b, o) => (need(b, o, 1), bytes[b.body + o])
  const u16 = (b, o) => (need(b, o, 2), view.getUint16(b.body + o))
  const u32 = (b, o) => (need(b, o, 4), view.getUint32(b.body + o))
  const u64 = (b, o) => (need(b, o, 8), Number(view.getBigUint64(b.body + o)))
  const fcc = (b, o) => (need(b, o, 4), text(bytes, b.body + o, b.body + o + 4))

  function boxes(start, end, trailingZeros = false) {
    const out = []
    let i = start
    while (i < end) {
      if (trailingZeros && end - i < 8 && bytes.subarray(i, end).every((x) => x === 0)) break
      if (i + 8 > end) throw new Broken()
      let size = view.getUint32(i)
      let header = 8
      if (size === 1) {
        if (i + 16 > end) throw new Broken()
        size = Number(view.getBigUint64(i + 8))
        header = 16
      } else if (size === 0) {
        size = end - i
      }
      const type = text(bytes, i + 4, i + 8)
      if (type === 'uuid') header += 16
      if (size < header || i + size > end) throw new Broken()
      out.push({ type, start: i, end: i + size, body: i + header })
      i += size
    }
    return out
  }
  const kids = (b, skip = 0) => boxes(b.body + skip, b.end, true)
  const find = (list, type) => list.find((x) => x.type === type) || null
  const allZero = (b) => bytes.subarray(b.body, b.end).every((x) => x === 0)
  const unknown = (b) => add(`unknown '${shown(b.type)}' box`)

  function uuid(b) {
    add(hex(bytes, b.body - 16, 16) === XMP_UUID ? 'XMP metadata' : 'vendor data (uuid box)')
  }

  function times(b) {
    const v = u8(b, 0)
    const [c, m] = v === 1 ? [u64(b, 4), u64(b, 12)] : [u32(b, 4), u32(b, 8)]
    if (c || m) add('creation time')
  }

  /** The text of a udta / ilst entry: an ilst 'data' box or a QuickTime
   * counted string. */
  function entryText(b) {
    const inner = b.end - b.body >= 16 && text(bytes, b.body + 4, b.body + 8) === 'data'
    if (inner) return text(bytes, b.body + 16, Math.min(b.end, b.body + view.getUint32(b.body)))
    if (b.end - b.body >= 4) return text(bytes, b.body + 4, Math.min(b.end, b.body + 4 + u16(b, 0)))
    return ''
  }

  function item(b) {
    // ffmpeg's own encoder tag ("Lavf61.7.100") is the one benign entry.
    if ((b.type === '©too' || b.type === '©swr') && /^Lavf[\d.]*$/.test(entryText(b))) return
    if (b.type === 'free' || b.type === 'skip') {
      if (!allZero(b)) add('leftover data in a padding box')
      return
    }
    if (b.type === 'meta') return meta(b)
    if (b.type === 'uuid') return uuid(b)
    add(ITEM_LABELS[b.type] || `user data '${shown(b.type)}'`)
  }

  function keyLabel(name) {
    const apple = 'com.apple.quicktime.'
    if (name.startsWith(apple + 'location')) return 'GPS location (Apple)'
    if (name === apple + 'make') return 'device make (Apple)'
    if (name === apple + 'model') return 'device model (Apple)'
    if (name === apple + 'software') return 'device software (Apple)'
    if (name === apple + 'creationdate') return 'recording date (Apple)'
    if (name.startsWith(apple)) return 'Apple metadata (com.apple.quicktime.*)'
    if (name === 'com.android.manufacturer') return 'device make (Android)'
    if (name === 'com.android.model') return 'device model (Android)'
    if (name.startsWith('com.android.')) return 'Android metadata (com.android.*)'
    return `metadata key '${shown(name)}'`
  }

  function meta(b) {
    // ISO 'meta' is a full box; QuickTime's is not: find 'hdlr' either way.
    const skip = b.end - b.body >= 8 && text(bytes, b.body + 4, b.body + 8) === 'hdlr' ? 0 : 4
    for (const c of kids(b, skip)) {
      if (c.type === 'hdlr' || c.type === 'free' || c.type === 'skip') continue
      if (c.type === 'keys') {
        const n = u32(c, 4)
        let o = 8
        for (let k = 0; k < n; k++) {
          const size = u32(c, o)
          if (size < 8) throw new Broken()
          need(c, o, size)
          add(keyLabel(text(bytes, c.body + o + 8, c.body + o + size)))
          o += size
        }
      } else if (c.type === 'ilst') {
        for (const it of kids(c)) {
          // Items named by key index (mdta) are labelled from 'keys'.
          if (it.type.charCodeAt(0) === 0) continue
          item(it)
        }
      } else if (c.type === 'xml ' || c.type === 'XML ') {
        add('XML metadata')
      } else if (['iinf', 'iloc', 'idat', 'pitm', 'iprp', 'iref'].includes(c.type)) {
        add('embedded pictures or data (meta items)')
      } else if (c.type === 'uuid') {
        uuid(c)
      } else {
        unknown(c)
      }
    }
  }

  function udta(b) {
    for (const c of kids(b)) item(c)
  }

  function dref(b) {
    for (const d of kids(b, 8)) {
      if (!(u32(d, 0) & 1) || d.end - d.body > 4) add('file path reference (dref)')
    }
  }

  /** User-data SEI (type 5, except x264's) in the first frames. */
  function sei(stbl, entry, codec) {
    const cfg = find(kids(entry, 78), codec.startsWith('avc') ? 'avcC' : 'hvcC')
    if (!cfg) return
    const isAvc = codec.startsWith('avc')
    const lenSize = ((isAvc ? u8(cfg, 4) : u8(cfg, 21)) & 3) + 1
    if (!isAvc) {
      // SEI arrays inside hvcC.
      let o = 23
      for (let k = 0, n = u8(cfg, 22); k < n; k++) {
        const type = u8(cfg, o) & 0x3f
        const count = u16(cfg, o + 1)
        o += 3
        for (let j = 0; j < count; j++) {
          const len = u16(cfg, o)
          need(cfg, o + 2, len)
          if ((type === 39 || type === 40) && len > 2) seiMessages(bytes.subarray(cfg.body + o + 4, cfg.body + o + 2 + len))
          o += 2 + len
        }
      }
    }
    const kidsOf = kids(stbl)
    const stco = find(kidsOf, 'stco') || find(kidsOf, 'co64')
    const stsz = find(kidsOf, 'stsz')
    const stsc = find(kidsOf, 'stsc')
    if (!stco || !stsz || !stsc || !u32(stco, 4) || !u32(stsc, 4)) return
    let at = stco.type === 'co64' ? u64(stco, 8) : u32(stco, 8)
    const constant = u32(stsz, 4)
    const n = Math.min(u32(stsc, 12), u32(stsz, 8), 8)
    for (let k = 0; k < n; k++) {
      const size = constant || u32(stsz, 12 + 4 * k)
      const end = Math.min(at + size, bytes.length)
      for (let i = at; i + lenSize < end; ) {
        let len = 0
        for (let j = 0; j < lenSize; j++) len = len * 256 + bytes[i + j]
        const s = i + lenSize
        const type = isAvc ? bytes[s] & 0x1f : (bytes[s] >> 1) & 0x3f
        if (isAvc ? type === 6 : type === 39 || type === 40) seiMessages(bytes.subarray(s + (isAvc ? 1 : 2), Math.min(s + len, end)))
        if (len === 0) break
        i = s + len
      }
      at += size
    }
  }

  function seiMessages(raw) {
    // Linear time (R2W-04): the RBSP is built once per NAL unit, the walk
    // stops at the first finding, and at most SEI_MAX messages are read.
    const rbsp = rbspOf(raw)
    const end = seiWalk(rbsp, (type, a) => {
      if (type === 5 && !ENCODER_SEI_UUIDS.has(hex(rbsp, a, 16))) {
        add('in-frame user data (SEI)')
        return true
      }
      return false
    })
    if (end === 'capped') add('in-frame user data (SEI)')
  }

  function trak(b, state) {
    let handler = null
    let stbl = null
    let entry = null
    const tk = kids(b)
    for (const c of tk) {
      if (c.type === 'tkhd') times(c)
      else if (c.type === 'mdia') {
        for (const m of kids(c)) {
          if (m.type === 'mdhd') times(m)
          else if (m.type === 'hdlr') handler = fcc(m, 8)
          else if (m.type === 'minf') {
            for (const n of kids(m)) {
              if (n.type === 'stbl') {
                stbl = n
                for (const s of kids(n)) {
                  if (s.type === 'stsd') entry = kids(s, 8)[0] || null
                  else if (!STBL_BENIGN.has(s.type)) unknown(s)
                }
              } else if (n.type === 'dinf') {
                const d = find(kids(n), 'dref')
                if (d) dref(d)
              } else if (n.type === 'udta') udta(n)
              else if (n.type === 'meta') meta(n)
              else if (n.type === 'uuid') uuid(n)
            }
          } else if (m.type === 'udta') udta(m)
          else if (m.type === 'meta') meta(m)
          else if (m.type === 'uuid') uuid(m)
        }
      } else if (c.type === 'udta') udta(c)
      else if (c.type === 'meta') meta(c)
      else if (c.type === 'uuid') uuid(c)
      else if (!['edts', 'tref', 'tapt'].includes(c.type)) unknown(c)
    }
    const codec = entry ? entry.type : ''
    if (entry && (handler === 'vide' || handler === 'soun')) {
      // Boxes after the sample entry's fixed fields (QuickTime sound
      // descriptions 1 and 2 are 16 / 36 bytes longer).
      const v = handler === 'soun' ? u16(entry, 8) : 0
      const fixed = handler === 'vide' ? [78] : v === 1 || v === 2 ? [v === 1 ? 44 : 64, 28] : [28]
      for (const at of fixed) {
        try {
          for (const e of kids(entry, at)) if (e.type === 'uuid') add('vendor data in the sample description')
          break
        } catch (err) {
          if (!(err instanceof Broken)) throw err
        }
      }
    }
    if (handler === 'vide') {
      state.videos++
      if (PICTURE_CODECS.has(codec)) add('picture track (can carry EXIF)')
      if (state.videos === 1 && /^(avc[13]|hvc1|hev1)$/.test(codec)) {
        try {
          sei(stbl, entry, codec)
        } catch {
          /* the SEI look is best effort */
        }
      }
    } else if (handler === 'soun') {
      /* kept */
    } else if (codec === 'mebx') add('Apple timed metadata track')
    else if (codec === 'gpmd') add('GoPro telemetry track')
    else if (SUBTITLE_HANDLERS.has(handler)) add('text or subtitle track (can hold telemetry)')
    else if (handler === 'tmcd') add('timecode track')
    else add(`'${shown(handler || '?')}' track`)
  }

  const state = { videos: 0 }
  for (const b of boxes(0, bytes.length)) {
    if (TOP_BENIGN.has(b.type)) continue
    if (b.type === 'moov') {
      for (const c of kids(b)) {
        if (c.type === 'mvhd') times(c)
        else if (c.type === 'trak') trak(c, state)
        else if (c.type === 'udta') udta(c)
        else if (c.type === 'meta') meta(c)
        else if (c.type === 'uuid') uuid(c)
        else if (c.type !== 'iods' && c.type !== 'mvex') unknown(c)
      }
    } else if (b.type === 'free' || b.type === 'skip' || b.type === 'wide') {
      if (!allZero(b)) add('leftover data in a padding box')
    } else if (b.type === 'udta') udta(b)
    else if (b.type === 'meta') meta(b)
    else if (b.type === 'uuid') uuid(b)
    else unknown(b)
  }
  if (state.videos > 1) add('more than one video track')
}

// ------------------------------------------------- H.264 / HEVC SEI ----

/** Most SEI messages read from one NAL unit; real encoders write a handful. */
export const SEI_MAX = 64

/** The RBSP of a NAL unit's payload: emulation-prevention bytes (the 03 in
 * 00 00 03) removed. One pass, one allocation. */
export function rbspOf(raw) {
  const out = new Uint8Array(raw.length)
  let n = 0
  for (let i = 0, zeros = 0; i < raw.length; i++) {
    const x = raw[i]
    if (zeros >= 2 && x === 3) {
      zeros = 0
      continue
    }
    zeros = x === 0 ? zeros + 1 : 0
    out[n++] = x
  }
  return out.subarray(0, n)
}

/** Walk the messages of an SEI RBSP: visit(type, start, end) with the
 * payload at rbsp[start, end); a visit returning true stops the walk.
 * Returns 'ok' (reached the trailing bits or the end), 'stopped',
 * 'malformed' (a size past the end) or 'capped' (more than `max`
 * messages). Linear in the RBSP length. */
export function seiWalk(rbsp, visit, max = SEI_MAX) {
  let last = rbsp.length - 1
  while (last >= 0 && rbsp[last] === 0) last--
  let i = 0
  const varint = () => {
    let v = 0
    while (i < rbsp.length && rbsp[i] === 0xff) {
      v += 255
      i++
    }
    return i < rbsp.length ? v + rbsp[i++] : -1
  }
  for (let k = 0; i <= last && !(i === last && rbsp[i] === 0x80); k++) {
    if (k >= max) return 'capped'
    const type = varint()
    const size = varint()
    if (type < 0 || size < 0 || i + size > rbsp.length) return 'malformed'
    if (visit(type, i, i + size)) return 'stopped'
    i += size
  }
  return 'ok'
}

/** [start, end) of every top-level box except 'mdat', or null if the bytes
 * don't start with an ISO-BMFF 'ftyp' box or the box structure is broken. */
export function mp4MetadataRegions(bytes) {
  const type = (i) => String.fromCharCode(bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7])
  if (bytes.length < 16 || type(0) !== 'ftyp') return null
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const regions = []
  let i = 0
  while (i + 8 <= bytes.length) {
    let size = view.getUint32(i)
    if (size === 1) {
      if (i + 16 > bytes.length) return null
      const big = view.getBigUint64(i + 8)
      if (big > BigInt(bytes.length - i)) return null
      size = Number(big)
    } else if (size === 0) {
      size = bytes.length - i
    }
    if (size < 8 || i + size > bytes.length) return null
    if (type(i) !== 'mdat') regions.push([i, i + size])
    i += size
  }
  return regions
}

function indexOf(hay, needle) {
  const first = needle[0]
  const n = needle.length
  outer: for (let i = hay.indexOf(first); i !== -1 && i <= hay.length - n; i = hay.indexOf(first, i + 1)) {
    for (let j = 1; j < n; j++) if (hay[i + j] !== needle[j]) continue outer
    return i
  }
  return -1
}
