// One test per gap found by the 2026-12-04 privacy and web-app audits
// (P-01 Table, P-02, W-04, W-09, W-10): each builds a small file in JS with
// a planted marker and checks that stripMp4 removes it (or refuses the file)
// and that scanMetadata, the check for already-posted videos, flags it.

import assert from 'node:assert/strict'
import { test } from 'node:test'

import { DAMAGED, scanMetadata, UNKNOWN_CONTAINER } from '../src/gates.js'
import { _internal, check, Mp4Error, readBoxes, stripMp4 } from '../src/mp4strip.js'
import { audio, avcC, bx, cleanTracks, esds, full, has, movie, nal, seiNal, track, u16, u32, u8, visual } from './mp4build.js'

const types = (bytes) => {
  const out = []
  const walk = (s, e, depth) => {
    for (const b of readBoxes(bytes, s, e)) {
      out.push(b.type)
      if (['moov', 'trak', 'mdia', 'minf', 'stbl', 'dinf', 'edts'].includes(b.type)) walk(b.start + b.header, b.end, depth + 1)
    }
  }
  walk(0, bytes.length, 0)
  return out
}
const videoSamples = (bytes) => {
  const t = _internal.tracks(bytes).find((x) => _internal.handlerType(bytes, x) === 'vide')
  return _internal.sampleRanges(bytes, t).map(([a, z]) => Buffer.from(bytes.subarray(a, z)))
}
const strip = (file) => {
  const out = stripMp4(file)
  assert.deepEqual(scanMetadata(out.bytes), [])
  assert.deepEqual(stripMp4(out.bytes).bytes, out.bytes, 'stripping is a fixed point')
  return out
}

test('a clean synthetic file strips: same frames, only allowlisted boxes', () => {
  const file = movie({ tracks: cleanTracks() })
  assert.deepEqual(scanMetadata(file), [])
  const { bytes } = strip(file)
  assert.deepEqual(videoSamples(bytes), [nal(0x65, 'KEYFRAME-1'), nal(0x41, 'FRAME-2')])
  assert.ok(has(bytes, 'AAC-FRAME-1AAC-FRAME-2'))
  for (const s of ['Acme', 'acme']) assert.ok(!has(bytes, s), s)
  assert.ok(check(bytes))
})

test('gap: uuid box inside the avc1 sample entry', () => {
  const uuid = bx('uuid', Buffer.from('00112233445566778899aabbccddeeff', 'hex'), 'MRK_STSD_UUID_serial')
  const tracks = cleanTracks()
  tracks[0].entry = visual('avc1', [avcC(), uuid, bx('pasp', u32(1, 1), 'MRK_PASP_TAIL')])
  const input = movie({ tracks })
  assert.ok(scanMetadata(input).includes('vendor data in the sample description'))
  const { bytes, removed } = strip(input)
  assert.ok(!has(bytes, 'MRK_STSD') && !has(bytes, 'MRK_PASP'))
  assert.ok(has(bytes, bx('pasp', u32(1, 1))), 'pasp kept, cut to its fixed size')
  assert.ok(removed.includes("sample description 'uuid' box"))
})

test('gap: dref url entry with a local path is rebuilt as a bare self-reference', () => {
  const tracks = cleanTracks()
  const url = bx('url ', full(0, 1), 'file:///Users/MRK_DREF_username/Movies/clip.mov\0')
  tracks[0].dinf = bx('dinf', bx('dref', full(), u32(1), url))
  const input = movie({ tracks })
  assert.ok(scanMetadata(input).includes('file path reference (dref)'))
  const { bytes } = strip(input)
  assert.ok(!has(bytes, 'MRK_DREF') && !has(bytes, '/Users/'))
  // A reference to media in another file (flags without the self-contained bit) is refused.
  tracks[0].dinf = bx('dinf', bx('dref', full(), u32(1), bx('url ', full(0, 0), 'file:///elsewhere.mov\0')))
  assert.throws(() => stripMp4(movie({ tracks })), /another file/)
})

test('gap: bytes of a second mdat that no track references are not copied', () => {
  const input = movie({ tracks: cleanTracks(), tail: [bx('mdat', 'MRK_ORPHAN_MDAT_Exif GPS 50.0880N 14.4208E')] })
  const { bytes, removed } = strip(input)
  assert.ok(!has(bytes, 'MRK_ORPHAN'))
  assert.ok(removed.includes('media data no kept track uses'))
  assert.equal(readBoxes(bytes).filter((b) => b.type === 'mdat').length, 1)
  // Unreferenced bytes at the end of the one mdat are not copied either.
  const file = movie({ tracks: cleanTracks() })
  const gap = Buffer.from('MRK_GAP_INSIDE_MDAT')
  const grown = new Uint8Array(Buffer.concat([file, gap]))
  const mdat = readBoxes(file).find((b) => b.type === 'mdat')
  new DataView(grown.buffer).setUint32(mdat.start, mdat.end - mdat.start + gap.length)
  assert.ok(!has(strip(grown).bytes, 'MRK_GAP'))
})

function findBox(bytes, parent, type) {
  for (const b of readBoxes(bytes, parent.start + parent.header, parent.end)) {
    if (b.type === type) return b
    if (['trak', 'mdia', 'minf', 'stbl'].includes(b.type)) {
      const f = findBox(bytes, b, type)
      if (f) return f
    }
  }
  return null
}

test('gap: unknown box inside stbl', () => {
  const tracks = cleanTracks()
  tracks[0].extraStbl = [bx('MRKx', 'MRK_STBL_UNKNOWNBOX')]
  const input = movie({ tracks })
  assert.ok(scanMetadata(input).includes("unknown 'MRKx' box"))
  const { bytes } = strip(input)
  assert.ok(!has(bytes, 'MRK_STBL'))
})

test('gap: a second video track with an MJPEG still carrying EXIF is refused', () => {
  const exif = Buffer.concat([u8(0xff, 0xd8, 0xff, 0xe1), u16(60), Buffer.from('Exif\0\0MRK_THUMBEXIF_GPS50.0880N14.4208E_SERIAL998877')])
  const input = movie({ tracks: [...cleanTracks(), track('vide', visual('jpeg', []), [exif], { id: 3 })] })
  const found = scanMetadata(input)
  assert.ok(found.includes('more than one video track') && found.includes('picture track (can carry EXIF)'))
  assert.throws(() => stripMp4(input), (e) => e instanceof Mp4Error && /'jpeg'/.test(e.message) && /command-line tool/.test(e.message))
  // MPEG-4 Part 2 as the only video is refused the same way.
  assert.throws(() => stripMp4(movie({ tracks: [track('vide', visual('mp4v', []), ['x'])] })), /'mp4v'.*command-line/)
  // A second H.264 video track is dropped, not kept.
  const two = movie({ tracks: [...cleanTracks(), track('vide', visual('avc1'), [nal(0x65, 'MRK_SECOND_VIDEO')], { id: 3 })] })
  const { bytes, removed } = strip(two)
  assert.ok(!has(bytes, 'MRK_SECOND_VIDEO') && removed.includes('extra video track'))
})

test('gap: user-data SEI with a serial number inside H.264 frames is removed', () => {
  const frames = [Buffer.concat([seiNal('MRK_SEI_SERIAL12345'), nal(0x65, 'KEYFRAME-1')]), Buffer.concat([nal(0x41, 'FRAME-2'), nal(0x0c, 'FILLER')])]
  const input = movie({ tracks: cleanTracks({ videoSamples: frames }) })
  assert.ok(scanMetadata(input).includes('in-frame user data (SEI)'))
  const { bytes, removed } = strip(input)
  assert.ok(!has(bytes, 'MRK_SEI') && !has(bytes, 'FILLER'))
  assert.deepEqual(videoSamples(bytes), [nal(0x65, 'KEYFRAME-1'), nal(0x41, 'FRAME-2')])
  assert.ok(removed.includes('in-frame metadata (SEI)'))
  // x264's own settings string (its own UUID) is not flagged on a posted video.
  const x264 = movie({ tracks: cleanTracks({ videoSamples: [Buffer.concat([seiNal('x264 - core 164', 'dc45e9bde6d948b7962cd820d923eeef'), nal(0x65, 'K')])] }) })
  assert.deepEqual(scanMetadata(x264), [])
})

test('HEVC: SEI NAL units in frames and in hvcC are removed; AV1 metadata OBUs too', () => {
  const vps = Buffer.from([0x40, 0x01, 0x0c]), sps = Buffer.from([0x42, 0x01, 0x01]), pps = Buffer.from([0x44, 0x01, 0xc0])
  const sei = Buffer.from([0x4e, 0x01, 0x05, 0x14, ...Buffer.from('086f3693b7b34f2c965321492feee5b8', 'hex'), ...Buffer.from('MRK_'), 0x80])
  const arr = (type, n) => Buffer.concat([u8(0x80 | type, 0, 1), u16(n.length), n])
  const hvcC = bx('hvcC', u8(1, 1, 0x60, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 0x5d, 0xf0, 0, 0xfc, 0xfd, 0xf8, 0xf8, 0, 0, 0x0f), u8(4), arr(32, vps), arr(33, sps), arr(34, pps), arr(39, sei))
  const frame = Buffer.concat([nal([0x4e, 0x01], Buffer.from(sei.subarray(2)).toString('latin1').replace('MRK_', 'MRK2')), nal([0x26, 0x01], 'IDR')])
  const input = movie({ tracks: [track('vide', visual('hvc1', [hvcC]), [frame])] })
  assert.ok(scanMetadata(input).includes('in-frame user data (SEI)'))
  const { bytes, removed } = strip(input)
  assert.ok(!has(bytes, 'MRK_') && !has(bytes, 'MRK2'))
  assert.deepEqual(videoSamples(bytes), [nal([0x26, 0x01], 'IDR')])
  assert.ok(removed.some((r) => r.startsWith('metadata in the codec configuration')))

  // AV1: a metadata OBU (type 5) and a padding OBU (15) between frame OBUs.
  const obu = (type, payload) => Buffer.concat([u8((type << 3) | 2, payload.length), Buffer.from(payload)])
  const seq = obu(1, 'SEQ')
  const av1C = bx('av1C', u8(0x81, 0, 0, 0), seq, obu(5, 'MRK_CFG_META'))
  const av1 = movie({ tracks: [track('vide', visual('av01', [av1C]), [Buffer.concat([obu(2, ''), obu(5, 'MRK_AV1_META'), obu(6, 'FRAME'), obu(15, 'MRK_PAD')])])] })
  const out = strip(av1).bytes
  assert.ok(!has(out, 'MRK_'))
  assert.deepEqual(videoSamples(out), [Buffer.concat([obu(2, ''), obu(6, 'FRAME')])])
})

test('malformed NAL lengths, OBU sizes and codec configurations are refused', () => {
  for (const sample of [Buffer.concat([u32(99), u8(0x65)]), u8(0, 0), u32(0)]) {
    assert.throws(() => stripMp4(movie({ tracks: cleanTracks({ videoSamples: [sample] }) })), Mp4Error)
  }
  // A frame made only of SEI.
  assert.throws(() => stripMp4(movie({ tracks: cleanTracks({ videoSamples: [seiNal('only')] }) })), /only in-frame metadata/)
  // No avcC; an avcC whose SPS slot holds an SEI unit.
  assert.throws(() => stripMp4(movie({ tracks: [track('vide', visual('avc1', []), [nal(0x65)])] })), /no decoder configuration/)
  const badCfg = bx('avcC', u8(1, 0x42, 0xc0, 0x1e, 0xff, 0xe1), u16(3), u8(0x06, 5, 0), u8(0))
  assert.throws(() => stripMp4(movie({ tracks: [track('vide', visual('avc1', [badCfg]), [nal(0x65)])] })), Mp4Error)
  const av1 = movie({ tracks: [track('vide', visual('av01', [bx('av1C', u8(0x81, 0, 0, 0))]), [u8(0x32, 0x7f)])] })
  assert.throws(() => stripMp4(av1), Mp4Error)
})

test('gap: the sound track’s language is set to und; audio codecs are allowlisted', () => {
  const input = movie({ tracks: cleanTracks({ lang: 'ces' }) })
  const { bytes } = strip(input)
  const langs = _internal.tracks(bytes).map((t) => {
    const m = findBox(bytes, t, 'mdhd')
    return new DataView(bytes.buffer).getUint16(m.start + 8 + 20)
  })
  assert.deepEqual(langs, [0x55c4, 0x55c4]) // 'und'
  // An esds with a URL string is rebuilt without it.
  const tracks = cleanTracks()
  tracks[1].entry = audio('mp4a', [esds([0x12, 0x10], { url: 'MRK_ESDS_URL' })])
  assert.ok(!has(strip(movie({ tracks })).bytes, 'MRK_ESDS'))
  // PCM, and AAC with a program config element (channelConfiguration 0), are refused.
  tracks[1].entry = audio('sowt', [])
  assert.throws(() => stripMp4(movie({ tracks })), /'sowt'.*command-line/)
  tracks[1].entry = audio('mp4a', [esds([0x12, 0x00])])
  assert.throws(() => stripMp4(movie({ tracks })), /program config element/)
  // Opus is kept, with its dOps cut to size.
  tracks[1].entry = audio('Opus', [bx('dOps', u8(0, 2), u16(312), u32(48000), u16(0), u8(0), 'MRK_DOPS')])
  const opus = strip(movie({ tracks })).bytes
  assert.ok(!has(opus, 'MRK_DOPS') && has(opus, 'AAC-FRAME-1'))
})

test('gap (post check): ©mak / ©mod / ©day / ©ART / ©cmt in udta', () => {
  const qt = (type, text) => bx(Buffer.from([0xa9, ...Buffer.from(type)]), u16(text.length, 0), text)
  const udta = bx('udta', qt('mak', 'MRK_MAKE'), qt('mod', 'MRK_MODEL'), qt('day', '2021-03-04'), qt('ART', 'MRK_RealName'), qt('cmt', 'shot at home'))
  const input = movie({ tracks: cleanTracks(), moovExtra: [udta], brand: 'qt  ' })
  const found = scanMetadata(input)
  for (const l of ['device make (©mak)', 'device model (©mod)', 'recording date (©day)', 'artist or author name', 'comment']) {
    assert.ok(found.includes(l), l)
  }
  const { bytes, removed } = strip(input)
  assert.ok(!has(bytes, 'MRK_') && removed.includes("movie 'udta' box"))
  // ffmpeg's own encoder tag is the one benign entry.
  const lavf = bx('udta', bx('meta', full(), bx('hdlr', full(), u32(0), 'mdir', Buffer.alloc(13)),
    bx('ilst', bx(Buffer.from([0xa9, ...Buffer.from('too')]), bx('data', u32(1, 0), 'Lavf61.7.100')))))
  assert.deepEqual(scanMetadata(movie({ tracks: cleanTracks(), moovExtra: [lavf] })), [])
})

test('gap (post check): Android com.android.* keys', () => {
  const key = (name) => Buffer.concat([u32(8 + name.length), Buffer.from('mdta'), Buffer.from(name)])
  const names = ['com.android.manufacturer', 'com.android.model', 'com.android.version']
  const meta = bx('meta', full(), bx('hdlr', full(), u32(0), 'mdta', Buffer.alloc(13)),
    bx('keys', full(), u32(names.length), ...names.map(key)),
    bx('ilst', ...names.map((_, k) => bx(u32(k + 1), bx('data', u32(1, 0), `MRK_${k}`)))))
  const input = movie({ tracks: cleanTracks(), moovExtra: [meta] })
  const found = scanMetadata(input)
  for (const l of ['device make (Android)', 'device model (Android)', 'Android metadata (com.android.*)']) assert.ok(found.includes(l), l)
  assert.ok(!has(strip(input).bytes, 'com.android'))
})

test('gap (post check): a creation time alone is flagged, and zeroed by stripping', () => {
  const input = movie({ tracks: cleanTracks(), time: 3700000000 })
  assert.deepEqual(scanMetadata(input), ['creation time'])
  const tracks = cleanTracks()
  tracks[1].time = 3700000000
  assert.deepEqual(scanMetadata(movie({ tracks })), ['creation time'])
  const { bytes } = strip(input)
  assert.ok(!has(bytes, u32(3700000000)))
})

test('gap (post check): DJI-style telemetry in a tx3g subtitle track', () => {
  const tx3g = bx('tx3g', Buffer.alloc(6), u16(1), Buffer.alloc(30))
  const telemetry = Buffer.concat([u16(40), Buffer.from('F/2.8, GPS (14.4208, 50.0880) MRK_DJI__')])
  const input = movie({ tracks: [...cleanTracks(), track('sbtl', tx3g, [telemetry], { id: 3 })] })
  assert.ok(scanMetadata(input).includes('text or subtitle track (can hold telemetry)'))
  const { bytes, removed } = strip(input)
  assert.ok(!has(bytes, 'MRK_DJI') && !has(bytes, '50.0880'))
  assert.ok(removed.includes("'sbtl' track"))
})

test('gap (post check): cover art in ilst', () => {
  const jpeg = Buffer.concat([u8(0xff, 0xd8, 0xff, 0xe1), Buffer.from('Exif\0\0MRK_COVER_EXIF')])
  const udta = bx('udta', bx('meta', full(), bx('hdlr', full(), u32(0), 'mdir', Buffer.alloc(13)), bx('ilst', bx('covr', bx('data', u32(13, 0), jpeg)))))
  const input = movie({ tracks: cleanTracks(), moovExtra: [udta] })
  assert.ok(scanMetadata(input).includes('cover art'))
  assert.ok(!has(strip(input).bytes, 'MRK_COVER'))
})

test('post check: XMP, padding with data, top-level vendor boxes, other containers', () => {
  const xmp = bx('uuid', Buffer.from('be7acfcb97a942e89c71999491e3afac', 'hex'), '<x:xmpmeta>MRK</x:xmpmeta>')
  const found = scanMetadata(movie({ tracks: cleanTracks(), tail: [xmp, bx('free', 'MRK_STALE')] }))
  assert.ok(found.includes('XMP metadata') && found.includes('leftover data in a padding box'))
  assert.deepEqual(scanMetadata(movie({ tracks: cleanTracks(), top: [bx('free', Buffer.alloc(16))] })), [])
  assert.ok(scanMetadata(new Uint8Array(Buffer.from('\x1aE\xdf\xa3 webm'))).includes(UNKNOWN_CONTAINER))
  const file = movie({ tracks: cleanTracks() })
  const broken = file.slice()
  new DataView(broken.buffer).setUint32(readBoxes(file)[1].start + 8, 9999) // mvhd size
  assert.ok(scanMetadata(broken).includes(DAMAGED))
})

test('fragmented MP4 is refused', () => {
  const file = movie({ tracks: cleanTracks(), moovExtra: [bx('mvex', bx('trex', full(), Buffer.alloc(20)))] })
  assert.throws(() => stripMp4(file), /fragmented/)
  assert.throws(() => stripMp4(movie({ tracks: cleanTracks(), tail: [bx('moof', bx('mfhd', full(), u32(1)))] })), /fragmented/)
})

test('W-09: a ~20 KB file declaring 2^32 samples throws quickly (no out-of-memory)', () => {
  const padding = Buffer.alloc(20000, 0x41)
  for (const kept of [true, false]) {
    const evil = {
      stsc: bx('stsc', full(), u32(1), u32(1, 0xffffffff, 1)),
      stsz: bx('stsz', full(), u32(1, 0xffffffff)),
    }
    const tracks = cleanTracks()
    if (kept) Object.assign(tracks[0], evil)
    else tracks.push(track('tmcd', bx('tmcd', Buffer.alloc(30)), [padding], { id: 3, ...evil }))
    const file = movie({ tracks })
    const t0 = Date.now()
    if (kept) assert.throws(() => stripMp4(file), Mp4Error)
    else assert.ok(!has(strip(file).bytes, padding.subarray(0, 64)))
    assert.ok(Date.now() - t0 < 1000)
  }
  // Counts larger than their tables, chunks past the media data, chunks
  // shared between tracks: Mp4Error, never a RangeError.
  const tracks = cleanTracks()
  for (const [box, value] of [
    ['stco', bx('stco', full(), u32(0xffffffff))],
    ['stsz', bx('stsz', full(), u32(0, 0xffffff))],
    ['stsc', bx('stsc', full(), u32(0x7fffffff))],
    ['stco', bx('stco', full(), u32(1, 0xfffffff0))],
    ['stsz', bx('stsz', full(), u32(0, 1), u32(0xffff))],
    ['stco', bx('stco', full(), u32(1, 0))],
  ]) {
    const t = cleanTracks()
    t[0][box] = value
    assert.throws(() => stripMp4(movie({ tracks: t })), Mp4Error, box)
  }
  const shared = movie({ tracks })
  const a = _internal.tracks(shared).map((t) => findBox(shared, t, 'stco'))
  new DataView(shared.buffer).setUint32(a[1].start + 16, new DataView(shared.buffer).getUint32(a[0].start + 16))
  assert.throws(() => stripMp4(shared), /share/)
})

test('random corruption only ever gives an Mp4Error, and the scan never throws', () => {
  let seed = 7
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648
  const tracks = cleanTracks({ videoSamples: [Buffer.concat([seiNal('S'), nal(0x65, 'K')]), nal(0x41, 'P')] })
  const base = movie({ tracks, moovExtra: [bx('udta', bx('loci', 'x'))] })
  for (let k = 0; k < 400; k++) {
    const f = base.slice()
    for (let j = 0; j < 3; j++) f[Math.floor(rnd() * f.length)] = Math.floor(rnd() * 256)
    const input = k % 10 === 0 ? f.subarray(0, Math.floor(rnd() * f.length)) : f
    try {
      stripMp4(input)
    } catch (e) {
      assert.ok(e instanceof Mp4Error, `${e.constructor.name}: ${e.message}`)
    }
    assert.ok(Array.isArray(scanMetadata(input)))
  }
})

test('the output has only allowlisted boxes and a rebuilt ftyp', () => {
  const tracks = cleanTracks()
  tracks[0].trakExtra = [bx('udta', bx('name', 'MRK_TRAKNAME')), bx('tapt', bx('clef', full(), u32(0, 0)))]
  tracks[0].minfExtra = [bx('hdlr', full(), u32(0), 'alis', Buffer.alloc(12), 'MRK_DHLR\0')]
  const { bytes } = strip(movie({ tracks, top: [bx('wide', ''), bx('free', 'MRK_FREE')] }))
  assert.deepEqual([...new Set(types(bytes))].sort(), [
    'dinf', 'dref', 'ftyp', 'hdlr', 'mdat', 'mdhd', 'mdia', 'minf', 'moov', 'mvhd', 'smhd', 'stbl', 'stco', 'stsc',
    'stsd', 'stsz', 'stts', 'tkhd', 'trak', 'vmhd',
  ])
  assert.ok(!has(bytes, 'MRK_') && !has(bytes, 'acme'))
  const ftyp = readBoxes(bytes)[0]
  assert.equal(Buffer.from(bytes.subarray(ftyp.start + 8, ftyp.end)).toString('latin1'), 'isom\0\0\0\0isomiso2')
  assert.ok(check(bytes))
})
