// One test (or more) per finding of the round-3 web-app audit
// (security-audit 2026-12-04, round 3: R3W-01 … R3W-03), built from the
// auditor's proofs of concept, plus ffmpeg checks that the cleaned files
// still decode to the same pictures (skipped where ffmpeg or the encoder is
// missing).

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { _internal, Mp4Error, postedVideoProblems, readBoxes, stripMp4 } from '../src/mp4strip.js'
import { PPS, SPS, blueskyStyle, bx, has, movie, nal, seiMessagesNal, track, u16, u8, visual } from './mp4build.js'

const videoSamples = (bytes) => {
  const v = _internal.tracks(bytes).find((t) => _internal.handlerType(bytes, t) === 'vide')
  return _internal.sampleRanges(bytes, v).map(([a, z]) => Buffer.from(bytes.subarray(a, z)))
}

/** The box at `types` (from the top level; stsd and visual sample entries
 * are entered past their fixed fields), or null. */
const SKIP = { stsd: 8, avc1: 78, avc3: 78, hvc1: 78, hev1: 78, dvh1: 78, dvhe: 78 }
function find(bytes, types, start = 0, end = bytes.length, skip = 0) {
  for (const b of readBoxes(bytes, start + skip, end)) {
    if (b.type !== types[0]) continue
    if (types.length === 1) return b
    return find(bytes, types.slice(1), b.start + b.header, b.end, SKIP[b.type] || 0)
  }
  return null
}
const ENTRY = ['moov', 'trak', 'mdia', 'minf', 'stbl', 'stsd']
const entryType = (bytes) => {
  const stsd = find(bytes, ENTRY)
  return readBoxes(bytes, stsd.start + stsd.header + 8, stsd.end)[0].type
}

/** The file with the content of the box at `types` replaced by
 * edit(content); every enclosing box is resized. Offsets are not changed,
 * so the moov must come after the mdat (ffmpeg's default layout). */
function rewrite(bytes, types, edit, start = 0, end = bytes.length, skip = 0) {
  const parts = [Buffer.from(bytes.subarray(start, start + skip))]
  for (const b of readBoxes(bytes, start + skip, end)) {
    if (b.type !== types[0]) {
      parts.push(Buffer.from(bytes.subarray(b.start, b.end)))
      continue
    }
    const content =
      types.length === 1
        ? Buffer.from(edit(Buffer.from(bytes.subarray(b.start + b.header, b.end))))
        : rewrite(bytes, types.slice(1), edit, b.start + b.header, b.end, SKIP[b.type] || 0)
    parts.push(bx(b.type, content))
  }
  return Buffer.concat(parts)
}

// ------------------------------------------------------------- R3W-01 --

// The avcC of a High-profile stream with the auditor's SPS extension (NAL
// type 13) holding text.
const EXT = Buffer.concat([u8(0x0d), Buffer.from('SECRET-SPSEXT owner=Jane Doe serial=C02XK1ABCD', 'latin1')])
const avcHigh = (ext = [EXT]) =>
  bx('avcC', u8(1, 100, 0x00, 0x1e, 0xff, 0xe1), u16(SPS.length), SPS, u8(1), u16(PPS.length), PPS, u8(0xfd, 0xf8, 0xf8, ext.length),
    ...ext.flatMap((e) => [u16(e.length), e]))

test('R3W-01: the avcC SPS-extension list is dropped; the post check refuses it', () => {
  const file = blueskyStyle((x) => ({ ...x, videoChildren: [avcHigh()] }))
  assert.deepEqual(postedVideoProblems(file), ['H.264 SPS extension (auxiliary pictures)'])
  const out = stripMp4(file).bytes
  assert.ok(!has(out, 'SECRET-SPSEXT'))
  // The chroma / bit-depth fields stay, with an empty extension list.
  const avcC = find(out, [...ENTRY, 'avc1', 'avcC'])
  const content = Buffer.from(out.subarray(avcC.start + avcC.header, avcC.end))
  assert.deepEqual(content.subarray(-4), u8(0xfd, 0xf8, 0xf8, 0))
  assert.deepEqual(stripMp4(out).bytes, out)
  // Without extension entries: unchanged, and a post passes.
  assert.deepEqual(postedVideoProblems(blueskyStyle((x) => ({ ...x, videoChildren: [avcHigh([])] }))), [])
})

const frames = (first) => (x) => ({ ...x, frames: [Buffer.concat([first, x.frames[0]]), x.frames[1]] })

test('R3W-01: SPS and PPS inside the frames are cut at their stop bit; the post check refuses a tail', () => {
  for (const [ps, label] of [[SPS, 'SPS'], [PPS, 'PPS']]) {
    // The tail starts with a byte that can't be read as the PPS's optional
    // fields (see paramsets.js), so the cut is exact.
    const marker = `Z-INBAND-TAIL-${label} owner=Jane`
    const file = blueskyStyle(frames(nal([...Buffer.concat([ps, Buffer.from(marker, 'latin1')])])))
    assert.deepEqual(postedVideoProblems(file), ['data after an H.264 parameter set'], label)
    const { bytes, removed } = stripMp4(file)
    assert.ok(!has(bytes, marker), label)
    assert.ok(removed.includes('data after an H.264 parameter set'))
    // The unit is kept, cut right after its stop bit, with its length rewritten.
    assert.deepEqual(videoSamples(bytes)[0], Buffer.concat([nal([...ps]), nal(0x65, 'KEYFRAME-1')]), label)
    assert.deepEqual(stripMp4(bytes).bytes, bytes)
  }
})

test('R3W-01: SPS and PPS inside the frames without a tail pass and are copied as they are', () => {
  const file = blueskyStyle(frames(Buffer.concat([nal([...SPS]), nal([...PPS])])))
  assert.deepEqual(postedVideoProblems(file), [])
  assert.deepEqual(videoSamples(stripMp4(file).bytes)[0], Buffer.concat([nal([...SPS]), nal([...PPS]), nal(0x65, 'KEYFRAME-1')]))
})

test('R3W-01: an SPS inside a frame that cannot be parsed is refused', () => {
  const bad = blueskyStyle(frames(nal([0x67, 0x42, 0xc0])))
  assert.throws(() => stripMp4(bad), (e) => e instanceof Mp4Error && /parameter set in a frame/.test(e.message))
  assert.match(postedVideoProblems(bad)[0], /^cannot be checked in the browser: an H\.264 parameter set in a frame/)
})

// ------------------------------------------------------------- R3W-02 --

// The auditor's file: hvc1 with a Dolby Vision profile 8.4 configuration.
const hvcC = () => bx('hvcC', u8(1, 0x02, 0x20, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 0x5d, 0xf0, 0, 0xfc, 0xfd, 0xfa, 0xfa, 0, 0, 0x0f, 0))
/** A DOVIDecoderConfigurationRecord: version 1.0, profile, level 6, the
 * rpu / el / bl flags, the base-layer compatibility id. */
const dovi = (type, profile, compat, { el = 0, bl = 1, major = 1 } = {}) =>
  bx(type, u8(major, 0, (profile << 1) | 0, (6 << 3) | (1 << 2) | (el << 1) | bl, compat << 4, ...new Array(19).fill(0)))
const RPU = nal([0x7c, 0x01], 'RPU-OWNER-JANE-DOE\x80')
const dvFile = (entry = 'hvc1', config = dovi('dvvC', 8, 4)) =>
  movie({
    tracks: [track('vide', visual(entry, [hvcC(), ...(config ? [config] : [])], { compressor: '', vendor: '\0\0\0\0', quality: 0 }),
      [Buffer.concat([nal([0x26, 0x01], '\xaf'), RPU]), Buffer.concat([nal([0x02, 0x01], '\xd0'), RPU])], { id: 1, name: '' })],
  })

test('R3W-02: Dolby Vision profile 8.1, 8.2 and 8.4 are cleaned to plain HEVC; the post check refuses them', () => {
  for (const [entry, type, compat, want] of [
    ['hvc1', 'dvvC', 4, 'hvc1'], ['hvc1', 'dvvC', 1, 'hvc1'], ['hev1', 'dvvC', 2, 'hev1'], ['hvc1', 'dvcC', 4, 'hvc1'],
    ['dvh1', 'dvvC', 4, 'hvc1'], ['dvhe', 'dvvC', 1, 'hev1'],
  ]) {
    const file = dvFile(entry, dovi(type, 8, compat))
    const problems = postedVideoProblems(file)
    assert.ok(problems.includes('Dolby Vision metadata') && problems.includes('Dolby Vision metadata (in-frame RPU)'), JSON.stringify(problems))
    const { bytes, removed } = stripMp4(file)
    assert.equal(entryType(bytes), want, `${entry} ${type} 8.${compat}`)
    assert.ok(!has(bytes, 'dvvC') && !has(bytes, 'dvcC') && !has(bytes, 'RPU-OWNER'))
    assert.ok(removed.includes('Dolby Vision metadata'))
    assert.deepEqual(videoSamples(bytes), [nal([0x26, 0x01], '\xaf'), nal([0x02, 0x01], '\xd0')])
    assert.deepEqual(stripMp4(bytes).bytes, bytes)
  }
})

test('R3W-02: other Dolby Vision is still refused (profiles 5 and 7, other base layers, dvwC, unreadable)', () => {
  const refused = (file, why) => {
    assert.throws(() => stripMp4(file), (e) => e instanceof Mp4Error && /Dolby Vision/.test(e.message), why)
    assert.match(postedVideoProblems(file)[0], /^cannot be checked in the browser: .*Dolby Vision/, why)
  }
  refused(dvFile('dvh1', dovi('dvcC', 5, 0)), 'profile 5 (no standard base layer)')
  refused(dvFile('hvc1', dovi('dvcC', 7, 6, { el: 1 })), 'profile 7 (enhancement layer)')
  refused(dvFile('hvc1', dovi('dvvC', 8, 4, { el: 1 })), 'profile 8 claiming an enhancement layer')
  refused(dvFile('hvc1', dovi('dvvC', 8, 4, { bl: 0 })), 'profile 8 without a base layer')
  refused(dvFile('hvc1', dovi('dvvC', 8, 0)), 'profile 8, compatibility 0')
  refused(dvFile('hvc1', dovi('dvvC', 8, 6)), 'profile 8.6')
  refused(dvFile('hvc1', dovi('dvwC', 8, 4)), 'dvwC')
  refused(dvFile('hvc1', dovi('dvvC', 8, 4, { major: 2 })), 'unknown version')
  refused(dvFile('hvc1', bx('dvvC', u8(1, 0, 0x10))), 'truncated')
  refused(dvFile('hvc1', dovi('dvvC', 10, 4)), 'profile 10 (AV1)')
  refused(dvFile('dvh1', null), 'dvh1 without a configuration')
  // Profile 9 (H.264): refused too.
  const avc = movie({ tracks: [track('vide', visual('avc1', [avcHigh([]), dovi('dvcC', 9, 2)]), [nal(0x65, 'K')], { id: 1 })] })
  refused(avc, 'profile 9')
})

// ------------------------------------------------------------- R3W-03 --

const X264 = 'dc45e9bde6d948b7962cd820d923eeef'
const X265 = '2ca2de09b51747dbbb55a4fe7fc2fc4e'
const encoderSei = (uuid, text) => seiMessagesNal([[5, [...Buffer.from(uuid, 'hex'), ...Buffer.from(`${text}\0`, 'latin1')]]])
const withSei = (sei) => blueskyStyle(frames(sei))
const REAL_X264 =
  'x264 - core 164 r3108 31e19f9 - H.264/MPEG-4 AVC codec - Copyleft 2003-2023 - http://www.videolan.org/x264.html - options: cabac=1 ref=2 ' +
  'deblock=1:0:0 analyse=0x3:0x113 me=hex subme=4 psy=1 psy_rd=1.00:0.00 mixed_ref=0 deadzone=21,11 rc=crf crf=23.0 nal_hrd=none aq=1:1.00'
const REAL_X265 =
  'x265 (build 217) - 4.3+1-e9b8812:[Mac OS X][clang 21.0.0][64 bit] 8bit+10bit+12bit - H.265/HEVC codec - Copyright 2013-2018 (c) ' +
  'Multicoreware, Inc - http://x265.org - options: cpuid=98 frame-threads=1 no-wpp no-pmode log-level=0 fps=10/1 input-res=64x48'

/** A user-data SEI NAL whose payload size may need more than one byte
 * (seiMessagesNal writes one). */
function longSei(uuid, text) {
  const payload = [...Buffer.from(uuid, 'hex'), ...Buffer.from(text, 'latin1')]
  const size = []
  let n = payload.length
  while (n >= 255) {
    size.push(255)
    n -= 255
  }
  size.push(n)
  return nal([0x06, 5, ...size, ...payload, 0x80])
}

test('R3W-03: an x264 / x265 settings SEI passes only in the shape those encoders write', () => {
  // The auditor's planted text after the x264 prefix: refused.
  assert.deepEqual(postedVideoProblems(withSei(encoderSei(X264, 'x264 - core 164 - GPS 50.0875N 14.4213E serial C02XK1ABCD owner Jane Doe'))), [
    'in-frame metadata (SEI type 5)',
  ])
  // Real settings strings: pass.
  assert.deepEqual(postedVideoProblems(withSei(longSei(X264, REAL_X264))), [])
  assert.deepEqual(postedVideoProblems(withSei(longSei(X265, REAL_X265))), [])
  // Free text among the options, a bare flag in x264's list, a long header, or too long: refused.
  for (const text of [
    `${REAL_X264} owner Jane Doe`,
    `${REAL_X264} gps`,
    REAL_X264.replace('Copyleft', `Copyleft ${'Jane Doe '.repeat(20)}`),
    `${REAL_X264} ${'x=1 '.repeat(1100)}x=1`,
    `${REAL_X264}  crf=23`,
  ]) {
    assert.deepEqual(postedVideoProblems(withSei(longSei(X264, text))), ['in-frame metadata (SEI type 5)'], text.slice(-40))
  }
})

// ----------------------------------------------- decoded by ffmpeg ------

const ffmpeg = spawnSync('ffmpeg', ['-version']).status === 0
const ENCODERS = ffmpeg ? spawnSync('ffmpeg', ['-hide_banner', '-encoders'], { encoding: 'utf8' }).stdout : ''
const skipUnless = (encoder) => (!ffmpeg ? 'ffmpeg not installed' : !ENCODERS.includes(encoder) && `ffmpeg lacks ${encoder}`)
const run = (args) => {
  const r = spawnSync('ffmpeg', ['-v', 'error', '-y', ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r
}
const frameHashes = (f) =>
  spawnSync('ffmpeg', ['-v', 'error', '-i', f, '-map', '0:v', '-f', 'framemd5', '-'], { encoding: 'utf8' })
    .stdout.split('\n').filter((l) => l && !l.startsWith('#')).map((l) => l.split(',').at(-1).trim())

/** Each NAL unit of an Annex-B stream, start code removed. */
function annexB(b) {
  const starts = []
  for (let i = 0; i + 3 <= b.length; i++) if (b[i] === 0 && b[i + 1] === 0 && b[i + 2] === 1) starts.push((i += 2) + 1)
  return starts.map((s, k) => {
    let e = k + 1 < starts.length ? starts[k + 1] - 3 : b.length
    while (e > s && b[e - 1] === 0) e--
    return b.subarray(s, e)
  })
}
const toAnnexB = (nals) => Buffer.concat(nals.flatMap((n) => [Buffer.from([0, 0, 0, 1]), n]))

/** Strips `src`, checks it decodes without an error message to the frames
 * of `plain`, and returns the stripped bytes. */
function stripsAndDecodes(dir, src, plain) {
  const out = join(dir, 'out.mp4')
  const bytes = stripMp4(new Uint8Array(readFileSync(src))).bytes
  writeFileSync(out, bytes)
  assert.equal(run(['-i', out, '-f', 'null', '-']).stderr, '')
  const want = frameHashes(plain)
  assert.ok(want.length >= 20)
  assert.deepEqual(frameHashes(out), want)
  return bytes
}

test('R3W-01 (ffmpeg): in-frame SPS/PPS tails and an avcC SPS extension are removed; same frames', { skip: skipUnless('libx264') }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'r3w01-'))
  try {
    // High profile with scaling matrices (so the PPS has its optional
    // fields), headers repeated at every keyframe.
    const plain = join(dir, 'plain.h264')
    run(['-f', 'lavfi', '-i', 'testsrc=s=128x96:r=10:d=3', '-pix_fmt', 'yuv420p', '-c:v', 'libx264', '-profile:v', 'high',
      '-x264-params', 'keyint=5:repeat-headers=1:bframes=0:cqm=jvt', plain])
    const nals = annexB(readFileSync(plain))
    const tailed = nals.map((n) => ([7, 8].includes(n[0] & 0x1f) ? Buffer.concat([n, Buffer.from(`PSTAIL-owner=Jane-${n[0] & 0x1f}`)]) : n))
    const src = join(dir, 'tailed.h264')
    writeFileSync(src, toAnnexB(tailed))
    const mp4 = join(dir, 'tailed.mp4')
    run(['-r', '10', '-i', src, '-c', 'copy', mp4])
    // Plant the SPS extension in the avcC too (its list was empty).
    const input = new Uint8Array(rewrite(readFileSync(mp4), [...ENTRY, 'avc1', 'avcC'], (c) => {
      assert.equal(c.at(-1), 0)
      return Buffer.concat([c.subarray(0, -1), u8(1), u16(EXT.length), EXT])
    }))
    writeFileSync(mp4, input)
    assert.ok(videoSamples(input).filter((s) => has(s, 'PSTAIL')).length >= 6)
    assert.deepEqual(postedVideoProblems(input).sort(), ['H.264 SPS extension (auxiliary pictures)', 'data after an H.264 parameter set'])
    const out = stripsAndDecodes(dir, mp4, plain)
    assert.ok(!has(out, 'PSTAIL') && !has(out, 'SECRET-SPSEXT'))
    // The in-frame parameter sets are still there, as the encoder wrote them.
    assert.ok(videoSamples(out).filter((s) => s.includes(nals.find((n) => (n[0] & 0x1f) === 7))).length >= 6)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('R3W-02 (ffmpeg): Dolby Vision 8.4 (hvc1 and dvh1) is cleaned to HEVC that decodes to the same frames', { skip: skipUnless('libx265') }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'r3w02-'))
  try {
    // A 10-bit HLG base layer, as iPhones record, with an RPU unit (type 62)
    // after every picture and a profile 8.4 dvvC.
    const plain = join(dir, 'plain.hevc')
    run(['-f', 'lavfi', '-i', 'testsrc=s=128x96:r=10:d=2', '-pix_fmt', 'yuv420p10le', '-color_primaries', 'bt2020', '-color_trc', 'arib-std-b67',
      '-colorspace', 'bt2020nc', '-c:v', 'libx265', '-x265-params', 'log-level=error:keyint=5:bframes=0', plain])
    const withRpu = annexB(readFileSync(plain)).flatMap((n) =>
      ((n[0] >> 1) & 0x3f) < 32 ? [n, Buffer.concat([u8(0x7c, 0x01), Buffer.from('RPU-OWNER-JANE-DOE'), u8(0x80)])] : [n])
    const src = join(dir, 'rpu.hevc')
    writeFileSync(src, toAnnexB(withRpu))
    const mp4 = join(dir, 'dv.mp4')
    // ffmpeg may complain about the made-up RPU while probing: not checked.
    spawnSync('ffmpeg', ['-v', 'quiet', '-y', '-r', '10', '-i', src, '-c', 'copy', '-tag:v', 'hvc1', mp4])
    for (const entry of ['hvc1', 'dvh1']) {
      let input = rewrite(readFileSync(mp4), [...ENTRY, 'hvc1'], (c) => Buffer.concat([c, dovi('dvvC', 8, 4)]))
      if (entry === 'dvh1') input = Buffer.from(input.toString('latin1').replace(/hvc1(?=.{78}....hvcC)/s, 'dvh1'), 'latin1')
      const file = join(dir, `${entry}.mp4`)
      writeFileSync(file, input)
      assert.equal(entryType(new Uint8Array(input)), entry)
      assert.ok(has(input, 'dvvC') && has(input, 'RPU-OWNER'))
      const out = stripsAndDecodes(dir, file, plain)
      assert.equal(entryType(out), 'hvc1')
      assert.ok(!has(out, 'dvvC') && !has(out, 'RPU-OWNER'))
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
