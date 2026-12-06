// Builds small synthetic MP4 / MOV files for the stripping and scanning
// tests, so no binaries need committing. The media payloads are not
// decodable; they are shaped like the real thing (length-prefixed NAL units,
// AAC configuration, ...) as far as the code under test looks.

/** A box; `type` is a 4-character string (© as ©) or 4 raw bytes. */
export function bx(type, ...parts) {
  const body = Buffer.concat(parts.map((p) => (typeof p === 'string' ? Buffer.from(p, 'latin1') : Buffer.from(p))))
  const head = Buffer.alloc(8)
  head.writeUInt32BE(8 + body.length)
  if (typeof type === 'string') head.write(type, 4, 'latin1')
  else Buffer.from(type).copy(head, 4)
  return Buffer.concat([head, body])
}
export const full = (v = 0, flags = 0) => Buffer.from([v, (flags >> 16) & 255, (flags >> 8) & 255, flags & 255])
export const u8 = (...ns) => Buffer.from(ns)
export const u16 = (...ns) => Buffer.concat(ns.map((n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b }))
export const u32s = (ns) => { const b = Buffer.alloc(4 * ns.length); ns.forEach((n, k) => b.writeUInt32BE(n, 4 * k)); return b }
export const u32 = (...ns) => u32s(ns)
export const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b }
export const has = (bytes, s) => Buffer.from(bytes).includes(s)

// ---------------------------------------------------------- bitstreams --

/** A length-prefixed NAL unit (4-byte length). */
export const nal = (header, payload = '') => {
  const body = Buffer.concat([Buffer.from(Array.isArray(header) ? header : [header]), Buffer.from(payload, 'latin1')])
  return Buffer.concat([u32(body.length), body])
}
/** An H.264 user_data_unregistered SEI NAL (payload type 5). */
export const seiNal = (text, uuid = '086f3693b7b34f2c965321492feee5b8') => {
  const payload = Buffer.concat([Buffer.from(uuid, 'hex'), Buffer.from(text, 'latin1')])
  return nal([0x06, 5, payload.length], Buffer.concat([payload, u8(0x80)]).toString('latin1'))
}
// A real Baseline SPS (64x48, from ffmpeg/x264; it holds emulation-prevention
// bytes), since the stripper now parses it to cut it at its stop bit.
export const SPS = Buffer.from('6742c00ad9047b011000000300100000030140f1226480', 'hex')
export const PPS = Buffer.from([0x68, 0xcb, 0x83, 0xcb, 0x20])
export const avcC = () => bx('avcC', u8(1, 0x42, 0xc0, 0x1e, 0xff, 0xe1), u16(SPS.length), SPS, u8(1), u16(PPS.length), PPS)

/** A VisualSampleEntry (78 bytes of fixed fields) with its children. */
export function visual(type, children = [avcC()], { compressor = 'Acme Cam 3000', vendor = 'acme', quality = 512 } = {}) {
  const name = Buffer.alloc(32)
  name[0] = compressor.length
  name.write(compressor, 1, 'latin1')
  return bx(type, Buffer.alloc(6), u16(1), u16(0, 0), vendor, u32(quality, quality), u16(64, 48), u32(0x480000, 0x480000), u32(0), u16(1), name, u16(0x18, 0xffff), ...children)
}

/** An esds for AAC with the given AudioSpecificConfig. */
export function esds(asc = [0x12, 0x10], { url = '' } = {}) {
  const d = (tag, ...parts) => { const b = Buffer.concat(parts.map(Buffer.from)); return Buffer.concat([u8(tag, b.length), b]) }
  const flags = url ? 0x40 : 0
  const es = Buffer.concat([u16(1), u8(flags), url ? Buffer.concat([u8(url.length), Buffer.from(url)]) : Buffer.alloc(0)])
  return bx('esds', full(), d(3, es, d(4, u8(0x40, 0x15), u8(0, 0, 0), u32(128000, 128000), d(5, Buffer.from(asc))), d(6, u8(2))))
}

/** An AudioSampleEntry (28 bytes of fixed fields, version 0). */
export const audio = (type = 'mp4a', children = [esds()], { vendor = 'acme' } = {}) =>
  bx(type, Buffer.alloc(6), u16(1), u16(0, 0), vendor, u16(2, 16, 0, 0), u32(44100 * 65536), ...children)

// --------------------------------------------------------------- files --

const LANG = (s) => ((s.charCodeAt(0) - 0x60) << 10) | ((s.charCodeAt(1) - 0x60) << 5) | (s.charCodeAt(2) - 0x60)

/** A track description for movie(): handler, sample entry, samples. */
export function track(handler, entry, samples, opts = {}) {
  return { handler, entry, samples: samples.map((s) => Buffer.from(s)), ...opts }
}

function trakBox(t, offset) {
  const time = t.time || 0
  const sizes = t.samples.map((s) => s.length)
  const stbl = [
    bx('stsd', full(), u32(1), t.entry),
    bx('stts', full(), u32(1, t.samples.length, 1000)),
    t.stsc || bx('stsc', full(), u32(1), u32(1, t.samples.length, 1)),
    t.stsz || bx('stsz', full(), u32(0, sizes.length), u32s(sizes)),
    t.stco || bx('stco', full(), u32(1, offset)),
    ...(t.extraStbl || []),
  ]
  const dinf = t.dinf || bx('dinf', bx('dref', full(), u32(1), bx('url ', full(0, 1))))
  const mhd = t.handler === 'vide' ? bx('vmhd', full(0, 1), Buffer.alloc(8)) : t.handler === 'soun' ? bx('smhd', full(), Buffer.alloc(4)) : bx('nmhd', full())
  return bx('trak',
    bx('tkhd', full(0, 3), u32(time, time), u32(t.id || 1, 0, 1000), Buffer.alloc(60)),
    bx('mdia',
      bx('mdhd', full(), u32(time, time, 1000, 1000), u16(LANG(t.lang || 'eng'), 0)),
      bx('hdlr', full(), u32(0), t.handler, Buffer.alloc(12), `${t.name || 'Acme Handler'}\0`),
      bx('minf', mhd, dinf, bx('stbl', ...stbl), ...(t.minfExtra || []))),
    ...(t.trakExtra || []))
}

/** ftyp, `top` boxes, moov (mvhd, tracks, `moovExtra`), one mdat with every
 * track's samples in order, then `tail` boxes. */
export function movie({ tracks, top = [], moovExtra = [], tail = [], time = 0, brand = 'isom', ftyp: ftypBox = null }) {
  const ftyp = ftypBox || bx('ftyp', brand, u32(512), brand, 'acmeiso2')
  const build = (start) => {
    let at = start
    const traks = tracks.map((t) => {
      const b = trakBox(t, at)
      at += t.samples.reduce((n, s) => n + s.length, 0)
      return b
    })
    return bx('moov', bx('mvhd', full(), u32(time, time, 1000, 1000), u32(0x10000), u16(0x100), Buffer.alloc(70), u32(tracks.length + 1)), ...traks, ...moovExtra)
  }
  const pre = Buffer.concat([ftyp, ...top])
  const moovLen = build(0).length
  const moov = build(pre.length + moovLen + 8)
  const mdat = bx('mdat', Buffer.concat(tracks.flatMap((t) => t.samples)))
  return new Uint8Array(Buffer.concat([pre, moov, mdat, ...tail]))
}

/** A plain file: H.264 video (SPS/PPS in avcC; frames are a slice NAL) and
 * AAC audio. */
export function cleanTracks({ videoSamples, lang } = {}) {
  return [
    track('vide', visual('avc1'), videoSamples || [nal(0x65, 'KEYFRAME-1'), nal(0x41, 'FRAME-2')], { id: 1 }),
    track('soun', audio(), ['AAC-FRAME-1', 'AAC-FRAME-2'], { id: 2, lang }),
  ]
}

// ------------------------------------------------- Bluesky-style files --

/** An SEI NAL (H.264) holding the given [payloadType, payload] messages. */
export const seiMessagesNal = (messages) => {
  const body = []
  for (const [type, payload] of messages) body.push(type, payload.length, ...payload)
  return nal([0x06, ...body, 0x80])
}

const ZERO7 = [0x84, 0xf1, 0xa0, 0x00, 0x8c, 0xa0, 0x40] // a buffering period, as Bluesky's nvenc writes it
const LAVF = () =>
  bx('udta', bx('meta', full(), bx('hdlr', full(), u32(0), 'mdir', 'appl', Buffer.alloc(9)),
    bx('ilst', bx(Buffer.from([0xa9, ...Buffer.from('too')]), bx('data', u32(1, 0), 'Lavf62.3.101')))))

/** A file shaped like Bluesky's own transcodes (the blobs it stores in the
 * user's PDS): ftyp isom/512 isom iso2 avc1 mp41, zero times, 'und',
 * VideoHandler / SoundHandler, compressorname "Lavc62.11.100 h264_nvenc",
 * udta with only ©too "Lavf62.3.101", an empty top-level free box, and SEI
 * buffering period and picture timing in the frames. `edit` changes the
 * parts before building. */
export function blueskyStyle(edit = (x) => x) {
  const parts = edit({
    ftyp: bx('ftyp', 'isom', u32(0x200), 'isom', 'iso2', 'avc1', 'mp41'),
    compressor: 'Lavc62.11.100 h264_nvenc',
    videoName: 'VideoHandler',
    soundName: 'SoundHandler',
    videoLang: 'und',
    soundLang: 'und',
    videoChildren: [avcC(), bx('btrt', u32(0, 3000000, 0))],
    frames: [
      Buffer.concat([seiMessagesNal([[0, ZERO7], [1, [0, 0, 0x10, 0x10]]]), nal(0x65, 'KEYFRAME-1')]),
      Buffer.concat([seiMessagesNal([[1, [0, 0, 0x10, 0x10]]]), nal(0x41, 'FRAME-2')]),
    ],
    sound: true,
    top: [bx('free', '')],
    moovExtra: [LAVF()],
    tail: [],
    videoExtra: {},
  })
  const tracks = [
    track('vide', visual('avc1', parts.videoChildren, { compressor: parts.compressor, vendor: '\0\0\0\0', quality: 0 }), parts.frames, {
      id: 1, name: parts.videoName, lang: parts.videoLang, ...parts.videoExtra,
    }),
  ]
  if (parts.sound) tracks.push(track('soun', audio('mp4a', [esds()], { vendor: '\0\0\0\0' }), ['AAC-FRAME-1', 'AAC-FRAME-2'], { id: 2, name: parts.soundName, lang: parts.soundLang }))
  return movie({ tracks, ftyp: parts.ftyp, top: parts.top, moovExtra: parts.moovExtra, tail: parts.tail })
}
