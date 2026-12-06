// Exact lengths of the codec parameters the stripper keeps (R2W-05): an
// H.264 SPS or PPS is cut at its rbsp_stop_one_bit, an AAC
// AudioSpecificConfig at the end of its last field, so bytes appended after
// them (free space for any data) are not copied. A parameter set this code
// cannot parse is refused (ParamError): cutting it blindly could break the
// video, and keeping it whole could keep hidden data.

export class ParamError extends Error {}

function reader(b) {
  let pos = 0
  const total = b.length * 8
  const bit = () => {
    if (pos >= total) throw new ParamError('truncated')
    const v = (b[pos >> 3] >> (7 - (pos & 7))) & 1
    pos++
    return v
  }
  const bits = (n) => {
    let v = 0
    for (let k = 0; k < n; k++) v = v * 2 + bit()
    return v
  }
  const ue = () => {
    let z = 0
    while (!bit()) if (++z > 31) throw new ParamError('bad Exp-Golomb code')
    return 2 ** z - 1 + bits(z)
  }
  const se = () => {
    const k = ue()
    return k % 2 ? (k + 1) / 2 : -k / 2
  }
  return { bit, bits, ue, se, pos: () => pos, total }
}

/** Index of the last set bit (the rbsp_stop_one_bit), or -1. */
function stopBit(rbsp) {
  let i = rbsp.length - 1
  while (i >= 0 && rbsp[i] === 0) i--
  if (i < 0) return -1
  let bitIdx = 7
  while (!((rbsp[i] >> (7 - bitIdx)) & 1)) bitIdx--
  return i * 8 + bitIdx
}

function scalingList(r, size) {
  let last = 8
  let next = 8
  for (let j = 0; j < size; j++) {
    if (next !== 0) next = (last + r.se() + 256) % 256
    last = next === 0 ? last : next
  }
}

function hrd(r) {
  const n = r.ue()
  if (n > 31) throw new ParamError('bad HRD parameters')
  r.bits(8)
  for (let i = 0; i <= n; i++) {
    r.ue()
    r.ue()
    r.bit()
  }
  r.bits(20)
}

const HIGH_PROFILES = new Set([100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135])

/** Parses an H.264 SPS RBSP (header byte excluded) up to its trailing
 * bits. Returns {pos, chromaFormat}: pos = bit position of the stop bit. */
function spsSyntax(rbsp) {
  const r = reader(rbsp)
  const profile = r.bits(8)
  r.bits(16)
  r.ue()
  let chromaFormat = 1
  if (HIGH_PROFILES.has(profile)) {
    chromaFormat = r.ue()
    if (chromaFormat > 3) throw new ParamError('bad chroma format')
    if (chromaFormat === 3) r.bit()
    r.ue()
    r.ue()
    r.bit()
    if (r.bit()) for (let i = 0; i < (chromaFormat !== 3 ? 8 : 12); i++) if (r.bit()) scalingList(r, i < 6 ? 16 : 64)
  }
  r.ue()
  const poc = r.ue()
  if (poc === 0) r.ue()
  else if (poc === 1) {
    r.bit()
    r.se()
    r.se()
    const n = r.ue()
    if (n > 255) throw new ParamError('bad picture order count cycle')
    for (let i = 0; i < n; i++) r.se()
  } else if (poc !== 2) throw new ParamError('bad picture order count type')
  r.ue()
  r.bit()
  r.ue()
  r.ue()
  if (!r.bit()) r.bit()
  r.bit()
  if (r.bit()) for (let i = 0; i < 4; i++) r.ue()
  if (r.bit()) {
    // VUI (Annex E.1.1)
    if (r.bit() && r.bits(8) === 255) r.bits(32)
    if (r.bit()) r.bit()
    if (r.bit()) {
      r.bits(4)
      if (r.bit()) r.bits(24)
    }
    if (r.bit()) {
      r.ue()
      r.ue()
    }
    if (r.bit()) r.bits(65)
    const nal = r.bit()
    if (nal) hrd(r)
    const vcl = r.bit()
    if (vcl) hrd(r)
    if (nal || vcl) r.bit()
    r.bit()
    if (r.bit()) {
      r.bit()
      for (let i = 0; i < 6; i++) r.ue()
    }
  }
  return { pos: r.pos(), chromaFormat }
}

/** Parses a PPS RBSP. The optional fields at its end exist only if data
 * follows (more_rbsp_data), so bytes appended to a PPS without them would
 * be read as those fields: `optional` false reads the PPS as ending before
 * them, the fallback when the full reading has no stop bit where it ends. */
function ppsSyntax(rbsp, chromaFormat, optional = true) {
  const r = reader(rbsp)
  const stop = optional ? stopBit(rbsp) : -1
  r.ue()
  r.ue()
  r.bit()
  r.bit()
  if (r.ue() !== 0) throw new ParamError('slice groups')
  r.ue()
  r.ue()
  r.bit()
  r.bits(2)
  r.se()
  r.se()
  r.se()
  r.bits(3)
  if (r.pos() < stop) {
    const t8 = r.bit()
    if (r.bit()) for (let i = 0; i < 6 + (chromaFormat !== 3 ? 2 : 6) * t8; i++) if (r.bit()) scalingList(r, i < 6 ? 16 : 64)
    r.se()
  }
  return { pos: r.pos() }
}

/** The NAL unit `nal` (header byte included, emulation prevention as
 * stored) cut right after the byte holding its stop bit. Throws
 * ParamError if it does not parse or the stop bit is not where the syntax
 * ends. `kind` is 'sps' or 'pps'; `chromaFormat` (from the SPS) is needed
 * for a PPS. Returns {nal, cut, chromaFormat}: cut = bytes dropped. */
export function trimH264ParamSet(nal, kind, chromaFormat = 1) {
  const raw = nal.subarray(1)
  // Map each RBSP byte back to its position in `raw`.
  const map = new Uint32Array(raw.length)
  const rbsp = new Uint8Array(raw.length)
  let n = 0
  for (let i = 0, zeros = 0; i < raw.length; i++) {
    if (zeros >= 2 && raw[i] === 3) {
      zeros = 0
      continue
    }
    zeros = raw[i] === 0 ? zeros + 1 : 0
    map[n] = i
    rbsp[n++] = raw[i]
  }
  const body = rbsp.subarray(0, n)
  // The stop bit, then zero bits up to the byte boundary.
  const stopsAt = (pos) => {
    const byte = pos >> 3
    if (byte >= n) return false
    const shift = 7 - (pos & 7)
    return ((body[byte] >> shift) & 1) === 1 && (body[byte] & ((1 << shift) - 1)) === 0
  }
  let parsed
  if (kind === 'sps') parsed = spsSyntax(body)
  else {
    try {
      parsed = ppsSyntax(body, chromaFormat)
    } catch (e) {
      if (!(e instanceof ParamError)) throw e
      parsed = null
    }
    if (!parsed || !stopsAt(parsed.pos)) parsed = ppsSyntax(body, chromaFormat, false)
  }
  const pos = parsed.pos
  if (!stopsAt(pos)) throw new ParamError('no stop bit where the syntax ends')
  const keep = 1 + map[pos >> 3] + 1
  return { nal: nal.subarray(0, keep), cut: nal.length - keep, chromaFormat: parsed.chromaFormat ?? chromaFormat }
}

// ------------------------------------------------------------------ AAC --

const GA_TYPES = new Set([1, 2, 3, 4])
const SAMPLE_RATES = 13 // valid samplingFrequencyIndex values: 0-12, 15 = explicit

/** Bit length of an AAC AudioSpecificConfig (ISO 14496-3 1.6.2.1) of the
 * object types the browser stripper keeps: AAC Main, LC, SSR, LTP, with
 * explicit SBR / PS (5, 29) and the backward-compatible SBR / PS
 * extension. Throws ParamError for anything else. */
export function aacConfigBits(asc) {
  const r = reader(asc)
  const aot = () => {
    const t = r.bits(5)
    return t === 31 ? 32 + r.bits(6) : t
  }
  const freq = () => {
    const i = r.bits(4)
    if (i === 15) r.bits(24)
    else if (i >= SAMPLE_RATES) throw new ParamError('bad sampling frequency index')
  }
  let type = aot()
  freq()
  const channels = r.bits(4)
  let explicitSbr = false
  if (type === 5 || type === 29) {
    explicitSbr = true
    freq()
    type = aot()
  }
  if (!GA_TYPES.has(type)) throw new ParamError(`object type ${type}`)
  if (channels === 0) throw new ParamError('program config element')
  r.bit() // frameLengthFlag
  if (r.bit()) r.bits(14) // dependsOnCoreCoder, coreCoderDelay
  if (r.bit()) throw new ParamError('extension flag') // extensionFlag: not used by GA types 1-4
  let end = r.pos()
  // Backward-compatible SBR / PS signalling (sync words 0x2b7, 0x548).
  if (!explicitSbr && r.total - end >= 16 && r.bits(11) === 0x2b7) {
    if (aot() !== 5) throw new ParamError('unknown extension')
    if (r.bit()) {
      freq()
      end = r.pos()
      if (r.total - end >= 12 && r.bits(11) === 0x548) {
        r.bit()
        end = r.pos()
      }
    } else end = r.pos()
  }
  return end
}

/** The AudioSpecificConfig cut to its parsed length, the unused bits of
 * its last byte zeroed. Returns {asc, changed}. */
export function trimAacConfig(asc) {
  const bits = aacConfigBits(asc)
  const len = Math.ceil(bits / 8)
  const out = asc.slice(0, len)
  if (bits % 8) out[len - 1] &= 0xff << (8 - (bits % 8))
  const changed = len !== asc.length || (len > 0 && out[len - 1] !== asc[len - 1])
  return { asc: out, changed }
}
