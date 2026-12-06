// One test (or more) per finding of the round-2 web-app audit
// (security-audit 2026-12-04, round 2: R2W-01 … R2W-06). The page-level
// parts (rendering, locking, the guard message) are checked in a browser
// harness; the logic behind them is tested here.

import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

import { rbspOf, scanMetadata, seiWalk, UNKNOWN_CONTAINER } from '../src/gates.js'
import { _internal, Mp4Error, postedVideoProblems, readBoxes, stripMp4 } from '../src/mp4strip.js'
import { aacConfigBits, trimAacConfig, trimH264ParamSet } from '../src/paramsets.js'
import { CONSENT_NSID, VIDEO_NSID } from '../src/records.js'
import { CONSENT_V1_NSID, VIDEO_V1_NSID, indexRecords, samePlan, withdrawalPlan } from '../src/safety.js'
import {
  PPS, SPS, audio, blueskyStyle, bx, cleanTracks, esds, full, has, movie, nal, seiMessagesNal, seiNal, track, u16, u32, u8,
  visual,
} from './mp4build.js'

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const post = (rk) => `at://${DID}/app.bsky.feed.post/${rk}`
const vid = (rk, { postUri = null, hash = `bafkrei${rk}`, nsid = VIDEO_NSID } = {}) => ({
  uri: `at://${DID}/${nsid}/${rk}`,
  value: { title: `t ${rk}`, contentHash: hash, storage: postUri ? { post: { uri: postUri } } : { $type: 'x#pdsBlobRef' } },
})
const con = (rk, { subject = null, nsid = CONSENT_NSID } = {}) => ({
  uri: `at://${DID}/${nsid}/${rk}`,
  value: nsid === CONSENT_NSID ? { subject: subject ? { uri: subject } : undefined } : { videoUri: subject },
})
const keys = (plan) => plan.deletes.map((d) => `${d.collection.split('.').at(-1)} ${d.rkey}`)

// ------------------------------------------------------------- R2W-01 --

test('R2W-01: every record is indexed: deleted posts, orphan consents, videos without consent, version 1', () => {
  const idx = indexRecords(
    {
      [VIDEO_NSID]: [vid('3kaaaaaaaaaa1', { postUri: post('gone') }), vid('3kaaaaaaaaaa2', { postUri: post('gone') }), vid('3kaaaaaaaaaa3')],
      [CONSENT_NSID]: [
        con('3kaaaaaaaaaa1'),
        con('3kaaaaaaaaaa9', { subject: `at://${DID}/${VIDEO_NSID}/3kaaaaaaaaaa3` }), // linked by its subject
        con('3kaaaaaaaaab8', { subject: `at://${DID}/${VIDEO_NSID}/3kdeleteddddd` }), // video gone
      ],
      [VIDEO_V1_NSID]: [vid('3kaaaaaaaaac1', { nsid: VIDEO_V1_NSID })],
      [CONSENT_V1_NSID]: [con('3kaaaaaaaaac1', { nsid: CONSENT_V1_NSID }), con('3kaaaaaaaaac7', { nsid: CONSENT_V1_NSID, subject: 'at://x' })],
    },
    DID,
  )
  // The deleted post's two video records (one without a consent) stay listed under its URI.
  assert.deepEqual(idx.byPost.get(post('gone')).map((e) => [e.rkey, e.consents.length]), [['3kaaaaaaaaaa1', 1], ['3kaaaaaaaaaa2', 0]])
  assert.deepEqual(idx.uploads.map((e) => [e.rkey, e.consents.length]), [['3kaaaaaaaaaa3', 1]])
  assert.deepEqual(idx.legacy.map((e) => [e.rkey, e.consents.length]), [['3kaaaaaaaaac1', 1]])
  assert.deepEqual(idx.orphans.map((o) => `${o.nsid.split('.').at(-1)} ${o.rkey}`), ['consentV2 3kaaaaaaaaab8', 'consent 3kaaaaaaaaac7'])
  // Each can be withdrawn.
  assert.deepEqual(keys(withdrawalPlan(idx, { post: post('gone') })), ['consentV2 3kaaaaaaaaaa1', 'videoV2 3kaaaaaaaaaa1', 'videoV2 3kaaaaaaaaaa2'])
  const v1 = withdrawalPlan(idx, { video: `at://${DID}/${VIDEO_V1_NSID}/3kaaaaaaaaac1` })
  assert.deepEqual(keys(v1), ['consent 3kaaaaaaaaac1', 'video 3kaaaaaaaaac1'])
  assert.ok(v1.deletes.every((d) => d.version === 1))
  assert.deepEqual(keys(withdrawalPlan(idx, { consent: `at://${DID}/${CONSENT_NSID}/3kaaaaaaaaab8` })), ['consentV2 3kaaaaaaaaab8'])
  // Records of another repo, or of the wrong collection, are not ours to list.
  const other = indexRecords({ [VIDEO_NSID]: [{ ...vid('3kaaaaaaaaaa1'), uri: `at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/${VIDEO_NSID}/3kaaaaaaaaaa1` }] }, DID)
  assert.equal(other.videos.length, 0)
})

// ------------------------------------------------------------- R2W-02 --

test('R2W-02: the plan is computed from a fresh listing and covers every pair for the post; a change is detected', () => {
  const lists = { [VIDEO_NSID]: [vid('3kaaaaaaaaaa1', { postUri: post('p') })], [CONSENT_NSID]: [con('3kaaaaaaaaaa1')] }
  const before = withdrawalPlan(indexRecords(lists, DID), { post: post('p') })
  assert.equal(before.records, 2)
  // Signed again in another tab or with the CLI after the page loaded.
  lists[VIDEO_NSID].push(vid('3kbbbbbbbbbb2', { postUri: post('p'), hash: 'other' }))
  lists[CONSENT_NSID].push(con('3kbbbbbbbbbb2'))
  const after = withdrawalPlan(indexRecords(lists, DID), { post: post('p') })
  assert.equal(after.records, 4)
  assert.deepEqual(keys(after), ['consentV2 3kaaaaaaaaaa1', 'consentV2 3kbbbbbbbbbb2', 'videoV2 3kaaaaaaaaaa1', 'videoV2 3kbbbbbbbbbb2'])
  assert.equal(samePlan(before, after), false)
  assert.equal(samePlan(after, withdrawalPlan(indexRecords(lists, DID), { post: post('p') })), true)
  // Nothing left: an empty plan.
  assert.equal(withdrawalPlan(indexRecords({}, DID), { post: post('p') }).records, 0)
})

// ------------------------------------------------------------ R2W-06c --

test('R2W-06c: other records of the same bytes (contentHash, either version) are withdrawn too, and counted apart', () => {
  const lists = {
    [VIDEO_NSID]: [
      vid('3kaaaaaaaaaa1', { postUri: post('p'), hash: 'bafkreisame' }),
      vid('3kaaaaaaaaaa2', { hash: 'bafkreisame' }), // the same file uploaded
      vid('3kaaaaaaaaaa3', { hash: 'bafkreiother' }),
      vid('3kaaaaaaaaaa4', { hash: '' }),
    ],
    [CONSENT_NSID]: [con('3kaaaaaaaaaa1'), con('3kaaaaaaaaaa2'), con('3kaaaaaaaaaa3'), con('3kaaaaaaaaaa4')],
    [VIDEO_V1_NSID]: [vid('3kaaaaaaaaac1', { nsid: VIDEO_V1_NSID, hash: 'bafkreisame' })],
    [CONSENT_V1_NSID]: [con('3kaaaaaaaaac1', { nsid: CONSENT_V1_NSID })],
  }
  const plan = withdrawalPlan(indexRecords(lists, DID), { post: post('p') })
  assert.deepEqual(keys(plan), [
    'consentV2 3kaaaaaaaaaa1', 'consentV2 3kaaaaaaaaaa2', 'consent 3kaaaaaaaaac1', 'videoV2 3kaaaaaaaaaa1', 'videoV2 3kaaaaaaaaaa2', 'video 3kaaaaaaaaac1',
  ])
  assert.deepEqual([plan.records, plan.primary, plan.twins], [6, 2, 4])
  // From the upload's side, the post's pair is the twin.
  const up = withdrawalPlan(indexRecords(lists, DID), { video: `at://${DID}/${VIDEO_NSID}/3kaaaaaaaaaa2` })
  assert.deepEqual([up.records, up.primary, up.twins], [6, 2, 4])
  // An empty contentHash matches nothing.
  assert.equal(withdrawalPlan(indexRecords(lists, DID), { video: `at://${DID}/${VIDEO_NSID}/3kaaaaaaaaaa4` }).records, 2)
})

// ------------------------------------------------------------- R2W-03 --

test('R2W-03: a Bluesky-style transcode passes the posted-video check', () => {
  const file = blueskyStyle()
  assert.deepEqual(postedVideoProblems(file), [])
  const { findings } = stripMp4(file, { dryRun: true })
  assert.ok([...findings.values()].every(Boolean))
  assert.ok(findings.has('encoder tag (Lavf)') && findings.has('encoder name (Lavc)'))
  // The same file still strips, and the strip is a fixed point.
  const out = stripMp4(file).bytes
  assert.deepEqual(stripMp4(out).bytes, out)
  // Track languages are a closed list of codes: not refused (see mp4strip.js).
  assert.deepEqual(postedVideoProblems(blueskyStyle((p) => ({ ...p, videoLang: 'eng', soundLang: 'ces' }))), [])
  // x264's settings string, and filler data, are what encoders write.
  const x264 = seiNal('x264 - core 164 r3095 - H.264/MPEG-4 AVC codec - options: cabac=1', 'dc45e9bde6d948b7962cd820d923eeef')
  const filler = nal(0x0c, '\xff\xff\xff\x80')
  assert.deepEqual(postedVideoProblems(blueskyStyle((p) => ({ ...p, frames: [Buffer.concat([x264, filler, nal(0x65, 'K')])] }))), [])
})

const refused = (file, pattern) => {
  const problems = postedVideoProblems(file)
  assert.ok(problems.some((p) => pattern.test(p)), `${pattern} not in ${JSON.stringify(problems)}`)
}

test('R2W-03: anything else is refused (fragmented, prft, names, brands, unknown boxes, other SEI, AV1 metadata)', () => {
  const B = blueskyStyle
  // Fragmented MP4 (the round-2 PoC files are of this kind), and a top-level prft.
  refused(B((p) => ({ ...p, tail: [bx('moof', bx('mfhd', full(), u32(1))), bx('mdat', 'x')] })), /cannot be checked.*fragmented/)
  refused(B((p) => ({ ...p, moovExtra: [...p.moovExtra, bx('mvex', bx('trex', full(), Buffer.alloc(20)))] })), /fragmented/)
  refused(B((p) => ({ ...p, top: [bx('prft', full(1), u32(1), Buffer.alloc(16))] })), /'prft' box/)
  // Names, brands, versions.
  refused(B((p) => ({ ...p, videoName: 'GoPro AVC SN:0042' })), /^handler name$/)
  refused(B((p) => ({ ...p, videoName: 'VideoHandler\0SN0042' })), /^handler name$/)
  refused(B((p) => ({ ...p, compressor: 'DJI SN:CAM-0042' })), /compressorname/)
  refused(B((p) => ({ ...p, ftyp: bx('ftyp', 'XAVC', u32(0x200), 'XAVC', 'isom') })), /ftyp brand/)
  refused(B((p) => ({ ...p, ftyp: bx('ftyp', 'isom', u32(0x20180401), 'isom') })), /file type version/)
  refused(B((p) => ({ ...p, videoLang: '{ab' })), /language/)
  // Metadata boxes, unknown boxes anywhere, padding with data.
  const ilst = (text) => bx('udta', bx('meta', full(), bx('hdlr', full(), u32(0), 'mdir', 'appl', Buffer.alloc(9)),
    bx('ilst', bx(Buffer.from([0xa9, ...Buffer.from('too')]), bx('data', u32(1, 0), text)))))
  refused(B((p) => ({ ...p, moovExtra: [ilst('iPhone 15 Pro')] })), /movie 'udta' box/)
  refused(B((p) => ({ ...p, moovExtra: [bx('udta', bx('\xa9xyz', '+50.08+014.42/'))] })), /movie 'udta' box/)
  refused(B((p) => ({ ...p, top: [bx('free', 'stale data')] })), /padding box|'free' box/)
  refused(B((p) => ({ ...p, videoExtra: { minfExtra: [bx('gps ', 'SN0042')] } })), /track 'gps ' box/)
  refused(B((p) => ({ ...p, videoExtra: { trakExtra: [bx('edts', bx('elst', full(), u32(0)), bx('xyzw', 'SN0042'))] } })), /track 'xyzw' box/)
  refused(B((p) => ({ ...p, videoExtra: { dinf: bx('dinf', bx('dref', full(), u32(1), bx('url ', full(0, 1))), bx('alis', 'SN0042')) } })), /track 'alis' box/)
  refused(B((p) => ({ ...p, videoExtra: { dinf: bx('dinf', bx('dref', full(), u32(1), bx('url ', full(0, 1), 'file:///Users/me/a.mov\0'))) } })), /dref/)
  refused(B((p) => ({ ...p, videoChildren: [...p.videoChildren, bx('ABCD', 'SN0042')] })), /sample description 'ABCD' box/)
  refused(B((p) => ({ ...p, videoExtra: { extraStbl: [bx('MRKx', 'x')] } })), /sample table 'MRKx' box/)
  // In the frames: SEI other than the benign types, oversized benign types, AV1 metadata.
  const t35 = seiMessagesNal([[4, [0xb5, 0x00, 0x31, ...Buffer.from('SN:CAM-0042')]]])
  refused(B((p) => ({ ...p, frames: [Buffer.concat([t35, nal(0x65, 'K')])] })), /SEI type 4/)
  refused(B((p) => ({ ...p, frames: [Buffer.concat([seiNal('SN:CAM-0042'), nal(0x65, 'K')])] })), /SEI type 5/)
  refused(B((p) => ({ ...p, frames: [Buffer.concat([seiMessagesNal([[1, Array(40).fill(7)]]), nal(0x65, 'K')])] })), /SEI type 1/)
  const fakeX264 = seiNal('x264 - core \x01\x02 hidden', 'dc45e9bde6d948b7962cd820d923eeef')
  refused(B((p) => ({ ...p, frames: [Buffer.concat([fakeX264, nal(0x65, 'K')])] })), /SEI type 5/)
  refused(B((p) => ({ ...p, frames: [Buffer.concat([nal(0x0c, 'SN0042\x80'), nal(0x65, 'K')])] })), /filler data with content/)
  refused(B((p) => ({ ...p, frames: [Buffer.concat([nal(0x0e, 'prefix'), nal(0x65, 'K')])] })), /H\.264 unit type 14/)
  const obu = (type, payload) => Buffer.concat([u8((type << 3) | 2, payload.length), Buffer.from(payload)])
  const av1 = movie({ tracks: [track('vide', visual('av01', [bx('av1C', u8(0x81, 0, 0, 0), obu(1, 'SEQ'))], { compressor: '', vendor: '\0\0\0\0', quality: 0 }), [Buffer.concat([obu(2, ''), obu(5, 'GPS'), obu(6, 'FRAME')])], { name: 'VideoHandler', lang: 'und' })], ftyp: bx('ftyp', 'isom', u32(0x200), 'isom', 'av01') })
  refused(av1, /AV1 metadata unit/)
  // Times, and every tag the scan knows about, still count.
  refused(movie({ tracks: cleanTracks(), time: 3700000000 }), /creation or modification time/)
  // Not MP4 at all, or damaged.
  assert.deepEqual(postedVideoProblems(new Uint8Array(Buffer.from('\x1aE\xdf\xa3 webm'))), [UNKNOWN_CONTAINER])
  const broken = blueskyStyle().slice()
  new DataView(broken.buffer).setUint32(readBoxes(broken)[1].start, 0xffffff)
  assert.ok(postedVideoProblems(broken)[0].startsWith('cannot be checked in the browser'))
})

// Real Bluesky blobs (2-4 MB) are not in the repo. Set CONSENTVID_REAL_BLOBS
// to a folder of .mp4 files downloaded from a PDS to check them too.
const realDir = process.env.CONSENTVID_REAL_BLOBS
test('R2W-03: real Bluesky blobs pass (CONSENTVID_REAL_BLOBS)', { skip: !(realDir && existsSync(realDir)) && 'no CONSENTVID_REAL_BLOBS folder' }, () => {
  const files = readdirSync(realDir).filter((f) => f.endsWith('.mp4'))
  assert.ok(files.length > 0)
  for (const f of files) assert.deepEqual(postedVideoProblems(new Uint8Array(readFileSync(join(realDir, f)))), [], f)
})

// ------------------------------------------------------------- R2W-04 --

test('R2W-04: a multi-MB frame of SEI messages is scanned in linear time', () => {
  const N = 2_000_000 // 4 MB of empty user-data messages in one SEI NAL
  const payload = Buffer.alloc(2 * N + 1)
  for (let i = 0; i < N; i++) payload[2 * i] = 5
  payload[2 * N] = 0x80
  const file = movie({ tracks: [track('vide', visual('avc1'), [nal(0x06, payload.toString('latin1')), nal(0x65, 'K')], { id: 1 })] })
  assert.ok(file.length > 4_000_000)
  let t = performance.now()
  assert.ok(scanMetadata(file).includes('in-frame user data (SEI)'))
  assert.ok(performance.now() - t < 1500, `scan took ${performance.now() - t} ms`)
  t = performance.now()
  assert.ok(postedVideoProblems(file).length > 0)
  assert.ok(performance.now() - t < 1500, `post check took ${performance.now() - t} ms`)
  // The building blocks: emulation prevention removed in one pass; the walk
  // stops at the cap.
  assert.deepEqual([...rbspOf(Uint8Array.of(0, 0, 3, 1, 0, 0, 3))], [0, 0, 1, 0, 0])
  assert.equal(seiWalk(rbspOf(payload), () => false), 'capped')
  assert.equal(seiWalk(Uint8Array.of(1, 2, 0xaa, 0xbb, 0x80), () => false), 'ok')
  assert.equal(seiWalk(Uint8Array.of(1, 9, 0xaa), () => false), 'malformed')
})

// ------------------------------------------------------------- R2W-05 --

test('R2W-05: reserved and pre_defined header fields are zeroed', () => {
  const file = Buffer.from(movie({ tracks: cleanTracks() }))
  const mvhd = file.indexOf('mvhd')
  Buffer.from('MVHD-SN0042-JDOE').copy(file, mvhd + 4 + 4 + 16 + 4 + 2 + 10 + 36) // pre_defined
  Buffer.from('RSVD').copy(file, mvhd + 4 + 4 + 16 + 4 + 2) // reserved
  const tkhd = file.indexOf('tkhd')
  Buffer.from('TKR1').copy(file, tkhd + 4 + 16) // reserved after track_ID
  const { bytes, removed } = stripMp4(new Uint8Array(file))
  for (const m of ['MVHD-SN', 'RSVD', 'TKR1']) assert.ok(!has(bytes, m), m)
  assert.ok(removed.includes('data in reserved header fields'))
  // The sample entries' reserved fields too.
  const tracks = cleanTracks()
  const entry = Buffer.from(visual('avc1'))
  Buffer.from('ENT1').copy(entry, 8 + 36) // reserved (QuickTime data size)
  entry.writeUInt16BE(0x1234, 8 + 76) // pre_defined, must be -1
  tracks[0].entry = entry
  const out = stripMp4(movie({ tracks })).bytes
  assert.ok(!has(out, 'ENT1') && !has(out, u16(0x1234)))
})

test('R2W-05: SPS, PPS, AAC configuration and codec-configuration tails are cut', () => {
  // SPS / PPS with bytes after the stop bit.
  const sps2 = Buffer.concat([SPS, Buffer.from('SPS-TAIL-SN0042')])
  const pps2 = Buffer.concat([PPS, Buffer.from('PPS-TAIL')])
  const cfg = bx('avcC', u8(1, 0x42, 0xc0, 0x0a, 0xff, 0xe1), u16(sps2.length), sps2, u8(1), u16(pps2.length), pps2, 'AVCC-TAIL')
  const f2 = movie({ tracks: [track('vide', visual('avc1', [cfg]), [nal(0x65, 'K')], { id: 1 })] })
  const { bytes, removed } = stripMp4(f2)
  for (const m of ['SPS-TAIL', 'PPS-TAIL', 'AVCC-TAIL']) assert.ok(!has(bytes, m), m)
  assert.ok(has(bytes, Buffer.concat([u16(SPS.length), SPS])) && has(bytes, Buffer.concat([u16(PPS.length), PPS])))
  assert.ok(removed.includes('data after an H.264 parameter set') && removed.includes('bytes after the H.264 configuration'))
  assert.equal(trimH264ParamSet(SPS, 'sps').cut, 0)
  assert.equal(trimH264ParamSet(sps2, 'sps').cut, 15)
  // An SPS that does not parse is refused, not copied whole.
  const junk = bx('avcC', u8(1, 0x42, 0xc0, 0x0a, 0xff, 0xe1), u16(4), u8(0x67, 0x42, 0xc0, 0x00), u8(1), u16(PPS.length), PPS)
  assert.throws(() => stripMp4(movie({ tracks: [track('vide', visual('avc1', [junk]), [nal(0x65, 'K')], { id: 1 })] })), (e) => e instanceof Mp4Error && /parameter set/.test(e.message))
  // AAC AudioSpecificConfig with a tail; HE-AAC signalling is kept.
  const f3 = movie({ tracks: [track('vide', visual('avc1'), [nal(0x65, 'K')], { id: 1 }), track('soun', audio('mp4a', [esds([0x12, 0x10, ...Buffer.from('AAC-DSI-SN0042')])]), ['A1'], { id: 2 })] })
  const out3 = stripMp4(f3)
  assert.ok(!has(out3.bytes, 'AAC-DSI') && out3.removed.includes('bytes after the AAC configuration'))
  assert.equal(aacConfigBits(Uint8Array.of(0x12, 0x10)), 16)
  assert.deepEqual([...trimAacConfig(Uint8Array.of(0x12, 0x08, 0x56, 0xe5, 0x00)).asc], [0x12, 0x08, 0x56, 0xe5, 0x00]) // ffmpeg's, sync 0x2b7
  assert.deepEqual([...trimAacConfig(Uint8Array.of(0x13, 0x88, 0x56, 0xe5, 0xa0)).asc], [0x13, 0x88, 0x56, 0xe5, 0xa0]) // HE-AAC
  // hvcC and av1C: bytes after the arrays / reserved bits.
  const arr = (type, n) => Buffer.concat([u8(0x80 | type, 0, 1), u16(n.length), n])
  const hv = bx('hvcC', u8(1, 1, 0x60, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 0x5d, 0xf0, 0, 0xfc, 0xfd, 0xf8, 0xf8, 0, 0, 0x0f), u8(1), arr(32, Buffer.from([0x40, 0x01, 0x0c])), 'HVCC-TAIL')
  const hevc = stripMp4(movie({ tracks: [track('vide', visual('hvc1', [hv]), [nal([0x26, 0x01], 'IDR')])] }))
  assert.ok(!has(hevc.bytes, 'HVCC-TAIL') && hevc.removed.includes('bytes after the HEVC configuration'))
  const obu = (type, payload) => Buffer.concat([u8((type << 3) | 2, payload.length), Buffer.from(payload)])
  const av1 = stripMp4(movie({ tracks: [track('vide', visual('av01', [bx('av1C', u8(0x81, 0, 0, 0xe0), obu(1, 'SEQ'))]), [Buffer.concat([obu(2, ''), obu(6, 'F')])])] }))
  const a = Buffer.from(av1.bytes).indexOf('av1C')
  assert.equal(av1.bytes[a + 4 + 3], 0)
})

// ------------------------------------------------------------------ misc --

test('stripped frames are unchanged by the new analysis (SEI removed, slices kept)', () => {
  const file = blueskyStyle()
  const out = stripMp4(file).bytes
  const t = _internal.tracks(out).find((x) => _internal.handlerType(out, x) === 'vide')
  const frames = _internal.sampleRanges(out, t).map(([s, e]) => Buffer.from(out.subarray(s, e)))
  assert.deepEqual(frames, [nal(0x65, 'KEYFRAME-1'), nal(0x41, 'FRAME-2')])
})
