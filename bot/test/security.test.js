// Regression tests for the security audit of 2026-12-04 (findings B-01 to B-17),
// each written from the auditor's proof-of-concept scenario.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { runOnce } from '../src/bot.js'
import worker from '../src/index.js'
import { tid } from '../src/post.js'
import { sealer } from '../src/seal.js'
import { Store } from '../src/store.js'
import { MAX_BODY_BYTES, pdsFromDidDoc, rateLimitReset, readBody, resolvePds } from '../src/xrpc.js'
import { ALICE, BOB, BOT, didDoc, ENV, json, makeD1, makeFetch, NOW, postView, quiet, tagged, TEST_SESSION_KEY, videoEmbed, world } from './helpers.js'

const MAL = 'did:plc:malmalmalmalmalmalmalmal' // the attacker, on a PDS they run
const EVIL_PDS = 'https://pds.evil.example'
const MIN = 60_000
const plc = (name) => `did:plc:${name.padEnd(24, 'a')}` // name in [a-z2-7]
const mention = (did, rkey, record, indexedAt) => ({ ...postView(did, rkey, record, { indexedAt }), reason: 'mention' })
const repliesTo = (w, uri) => w.state.created.filter((c) => c.record.reply.parent.uri === uri).length

async function run(db, w, { env = {}, now = NOW, log = quiet, fetchFn = makeFetch(w.routes) } = {}) {
  const summary = await runOnce(ENV(db, env), { fetchFn, now, log })
  return { summary, fetchFn }
}

// Logs in and sets the cursors, as an earlier run would have.
const warm = (db, w) => run(db, w, { now: NOW - 2 * MIN })

// The author MAL's DID document names the attacker's PDS, whose listRecords is `evil`.
function evilWorld(evil) {
  const w = world()
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL, EVIL_PDS))
  const honest = w.routes['com.atproto.repo.listRecords']
  w.routes['com.atproto.repo.listRecords'] = (url, init) => (url.origin === EVIL_PDS ? evil(url, init) : honest(url, init))
  return w
}

// Workers Free: 50 subrequests per run, fetches and D1 queries alike (a D1 batch
// counted once). Past the limit every call throws, as the platform does.
function budgeted(db, w, limit = 50) {
  let used = 0
  const spend = () => {
    if (++used > limit) throw new Error('Too many subrequests.')
  }
  db.meter = spend
  const inner = makeFetch(w.routes)
  const fetchFn = async (url, init) => {
    spend()
    return inner(url, init)
  }
  Object.assign(fetchFn, { calls: inner.calls, count: inner.count })
  return { fetchFn, used: () => used, stop: () => (db.meter = null) }
}

function insertRow(db, r) {
  db.raw
    .prepare(
      `INSERT INTO videos (video_uri, target_uri, author_did, status, attempts, last_error, reply_uri, queued_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(r.video, r.target ?? r.video, r.author, r.status, r.attempts ?? 0, r.error ?? null, r.replyUri ?? null, r.queuedAt ?? r.at, r.at)
}

// A run that never finishes, as when the platform kills the invocation.
const killed = (p) => Promise.race([p.then(() => 'finished'), new Promise((res) => setTimeout(() => res('killed'), 50))])

// ---------------------------------------------------------------- B-01, B-16

test('B-01: a 429 from an author’s PDS fails that video only; the bot does not pause', async () => {
  const db = makeD1()
  const far = Math.floor(Date.parse('2099-01-01T00:00:00Z') / 1000)
  const w = evilWorld(() => json(429, { error: 'RateLimitExceeded' }, { 'ratelimit-reset': String(far) }))
  const evil = postView(MAL, 'evil', tagged())
  const legit = postView(ALICE, 'legit', tagged())
  w.state.search = [evil, legit] // the attacker's post comes first
  const { summary } = await run(db, w)
  const s = new Store(db)
  assert.equal(summary.paused, false)
  assert.equal(await s.getState('paused_until'), null)
  assert.equal(repliesTo(w, legit.uri), 1, 'the legit post in the same run is answered')
  const row = await s.getVideo(evil.uri)
  assert.deepEqual([row.status, row.attempts, row.last_error], ['failed', 1, 'HTTP 429'])
  // It spends its attempts like any failure and is then dropped.
  for (let i = 1; i <= 3; i++) await run(db, w, { now: NOW + i * MIN })
  assert.equal((await s.getVideo(evil.uri)).attempts, 3)
  const later = await run(db, w, { now: NOW + 5 * MIN })
  assert.equal(later.summary.paused, false)
  assert.equal(later.fetchFn.count('com.atproto.repo.listRecords'), 0)
})

test('B-01, B-16: a pause asked for by the bot’s own server lasts between a minute and an hour, and never throws', async () => {
  const cases = [
    [{ 'retry-after': '3e9' }, NOW + 60 * MIN],
    [{ 'ratelimit-reset': String(Math.floor(Date.parse('2099-01-01T00:00:00Z') / 1000)) }, NOW + 60 * MIN],
    [{ 'ratelimit-reset': '1e15' }, NOW + 60 * MIN], // used to be a RangeError
    [{ 'ratelimit-reset': '30', 'retry-after': '30' }, NOW + MIN], // seconds from now, not 1970
    [{ 'ratelimit-reset': '600' }, NOW + 10 * MIN],
    [{ 'ratelimit-reset': String(Math.floor((NOW + 20 * MIN) / 1000)) }, NOW + 20 * MIN],
    [{}, NOW + MIN],
  ]
  for (const [headers, expected] of cases) {
    assert.equal(rateLimitReset(new Headers(headers), NOW), expected, JSON.stringify(headers))
    const db = makeD1()
    const w = world()
    const p = postView(ALICE, 'v1', tagged())
    w.state.search = [p]
    w.routes['com.atproto.repo.createRecord'] = () => json(429, {}, headers)
    const { summary } = await run(db, w)
    assert.equal(summary.paused, true, JSON.stringify(headers))
    assert.equal(summary.error, undefined)
    const s = new Store(db)
    assert.equal(Number(await s.getState('paused_until')), expected, JSON.stringify(headers))
    assert.equal((await s.getVideo(p.uri)).attempts, 0)
  }
})

// ---------------------------------------------------------------------- B-02

test('B-02: mentions whose reply refs carry over-long record keys are ignored, and nothing else is held up', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const real = w.routes['app.bsky.feed.getPosts']
  // api.bsky.app answers 414 above about 8 KB of URL (measured by the auditor)
  w.routes['app.bsky.feed.getPosts'] = (url, init) =>
    url.toString().length > 8192 ? new Response('<html>414 Request-URI Too Large</html>', { status: 414 }) : real(url, init)
  const junk = Array.from({ length: 14 }, (_, i) => {
    const ref = { uri: `at://${MAL}/app.bsky.feed.post/${'a'.repeat(510)}${String(i).padStart(2, '0')}`, cid: 'bafyreiaaaa' }
    return mention(MAL, `m${i}`, { text: '@bot', reply: { root: ref, parent: ref }, createdAt: 'x' }, `2026-11-08T10:04:${10 + i}.000Z`)
  })
  const legitMention = mention(BOB, 'lm', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:04:00.000Z')
  const legitTagged = postView(ALICE, 'legit', tagged())
  w.state.notifications = [...junk.reverse(), legitMention]
  w.state.search = [legitTagged]
  const { summary, fetchFn } = await run(db, w)
  assert.equal(summary.error, undefined)
  assert.equal(repliesTo(w, legitMention.uri), 1)
  assert.equal(repliesTo(w, legitTagged.uri), 1)
  assert.equal(await new Store(db).getState('notif_seen'), '2026-11-08T10:04:23.000Z')
  for (const c of fetchFn.calls) assert.ok(c.url.toString().length < 8192, c.key)
})

test('B-02: parent posts are looked up 10 at a time, and a failing lookup drops only its own mentions', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const videos = Array.from({ length: 25 }, (_, i) => postView(ALICE, `vid${i}`, { text: 'v', embed: videoEmbed(), createdAt: 'x' }))
  w.state.getPosts = videos
  w.state.notifications = videos.map((v, i) => {
    const ref = { uri: v.uri, cid: v.cid }
    return mention(ALICE, `m${i}`, { text: '@bot', reply: { root: ref, parent: ref }, createdAt: 'x' }, `2026-11-08T10:04:${String(59 - i).padStart(2, '0')}.000Z`)
  })
  const real = w.routes['app.bsky.feed.getPosts']
  w.routes['app.bsky.feed.getPosts'] = (url, init) =>
    url.searchParams.getAll('uris').includes(videos[0].uri) ? json(502, { error: 'UpstreamFailure' }) : real(url, init)
  const { summary, fetchFn } = await run(db, w)
  assert.equal(summary.error, undefined)
  assert.equal(summary.queued, 15, 'the 10 behind the failed lookup are dropped, the 15 others queued')
  for (const c of fetchFn.calls.filter((c) => c.key === 'app.bsky.feed.getPosts')) assert.ok(c.url.searchParams.getAll('uris').length <= 10)
})

// ---------------------------------------------------------------------- B-03

test('B-03: a body over the cap from an author’s PDS skips that video only (it is not answered unchecked)', async () => {
  const db = makeD1()
  const w = evilWorld(() => new Response(`{"records":[],"pad":"${'A'.repeat(2 * MAX_BODY_BYTES)}"}`, { status: 200 }))
  const evil = postView(MAL, 'evil', tagged())
  const legit = postView(ALICE, 'legit', tagged())
  w.state.search = [evil, legit]
  const { summary } = await run(db, w)
  assert.equal(summary.error, undefined)
  const row = await new Store(db).getVideo(evil.uri)
  assert.deepEqual([row.status, row.attempts], ['skipped-unchecked', 1])
  assert.equal(repliesTo(w, evil.uri), 0)
  assert.equal(repliesTo(w, legit.uri), 1)
})

test('B-03: readBody refuses a declared or streamed body over the cap without reading it all', async () => {
  const declared = new Response('{}', { headers: { 'content-length': String(MAX_BODY_BYTES + 1) } })
  await assert.rejects(readBody(declared), /response too large/)
  let pulled = 0
  const endless = new ReadableStream({
    pull(c) {
      pulled++
      c.enqueue(new Uint8Array(64 * 1024))
    },
  })
  await assert.rejects(readBody(new Response(endless)), /response too large/)
  assert.ok(pulled <= 20, `stopped after ${pulled} chunks`)
  assert.equal(await readBody(new Response('{"ok":true}')), '{"ok":true}')
})

test('B-03: a run that dies on a video has spent that video’s attempt, and no other', async () => {
  const db = makeD1()
  const w = evilWorld(() => new Promise(() => {})) // the attacker's PDS holds the run until it is killed
  await warm(db, w)
  const pill = postView(MAL, 'pill', tagged())
  const legit = postView(ALICE, 'legit', tagged())
  w.state.search = [pill, legit]
  // A killed run keeps its lease (14 min), so the next runs come 15 minutes apart.
  for (let i = 0; i < 3; i++) await killed(run(db, w, { now: NOW + i * 15 * MIN }))
  const s = new Store(db)
  assert.equal((await s.getVideo(pill.uri)).attempts, 3)
  assert.equal(await killed(run(db, w, { now: NOW + 45 * MIN })), 'finished', 'the pill is not tried a 4th time')
  assert.equal(repliesTo(w, legit.uri), 1)
  assert.ok((await s.getVideo(legit.uri)).attempts <= 1)
})

// ---------------------------------------------------------------------- B-04

test('B-04: busy minutes stay inside the Free plan’s 50 subrequests; every post gets exactly one reply and the counters agree', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const authors = 'bcdefghijk'.split('').map((c) => plc(`user${c}`))
  for (const d of authors) w.routes[`plc.directory/${d}`] = () => json(200, didDoc(d))
  // tagged videos by an account labelled bot: each costs the bot a little and gets no reply
  const pads = Array.from({ length: 6 }, (_, i) => postView(plc('padbot'), `pad${i}`, tagged(), { labels: [{ val: 'bot' }] }))
  const posts = authors.map((d, i) => postView(d, `p${i}`, tagged()))
  w.state.search = [...pads, ...posts]
  const mentions = [BOB, ALICE].map((d, i) => mention(d, `mm${i}`, { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, `2026-11-08T10:04:3${i}.000Z`))
  w.state.notifications = mentions
  for (let i = 0; i < 8; i++) {
    const b = budgeted(db, w)
    const { summary } = await run(db, w, { now: NOW + i * MIN, fetchFn: b.fetchFn })
    b.stop()
    assert.equal(summary.error, undefined, `run ${i}`)
    assert.equal(summary.subrequests, b.used(), 'the bot counts its subrequests as the platform does')
    assert.ok(b.used() <= 45, `run ${i} used ${b.used()}`)
  }
  for (const p of [...posts, ...mentions]) assert.equal(repliesTo(w, p.uri), 1, p.uri)
  assert.equal(w.state.created.length, 12)
  const s = new Store(db)
  assert.equal(Number(await s.getState('day:2026-11-08')), 12)
  assert.equal(db.raw.prepare('SELECT SUM(n) AS n FROM author_day').get().n, 12)
})

test('B-04, B-09: an author at the daily cap cannot starve an older post, fresh or in the retry queue', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const s = new Store(db)
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL))
  for (let i = 0; i < 5; i++) await s.done({ videoUri: `x${i}`, replyUri: 'r', author: MAL, day: '2026-11-08', now: 'x' })
  // 12 of MAL's rows already wait in the retry queue, ahead of an older legit one
  for (let i = 0; i < 12; i++) {
    const p = postView(MAL, `d${i}`, tagged())
    insertRow(db, { video: p.uri, author: MAL, status: 'failed', at: '2026-11-08T10:01:00.000Z' })
  }
  const waiting = postView(BOB, 'waiting', tagged())
  insertRow(db, { video: waiting.uri, author: BOB, status: 'failed', at: '2026-11-08T10:02:00.000Z' })
  // and 25 fresh tagged videos of MAL, newer than a legit one, fill the first search page
  const legit = { ...postView(ALICE, 'legit', tagged()), indexedAt: '2026-11-08T10:04:00.000Z' }
  const junk = Array.from({ length: 25 }, (_, i) => ({ ...postView(MAL, `j${i}`, tagged()), indexedAt: '2026-11-08T10:04:59.000Z' }))
  w.state.getPosts = [waiting, ...junk]
  w.routes['app.bsky.feed.searchPosts'] = (url) => {
    const start = Number(url.searchParams.get('cursor') || 0)
    const all = [...junk, legit]
    return json(200, { posts: all.slice(start, start + 25), cursor: start + 25 < all.length ? String(start + 25) : undefined })
  }
  w.state.search = [legit] // for getPosts
  const b = budgeted(db, w)
  const { summary } = await run(db, w, { fetchFn: b.fetchFn })
  b.stop()
  assert.equal(summary.error, undefined)
  assert.equal(repliesTo(w, legit.uri), 1)
  assert.equal(repliesTo(w, waiting.uri), 1)
  assert.equal(w.state.created.filter((c) => c.record.reply.parent.uri.includes(MAL)).length, 0)
})

test('B-04: authors take turns in the queue, so one account’s flood of failing posts does not delay another’s', async () => {
  const db = makeD1()
  // The attacker's PDS pages 4 times, then fails: each of its posts costs the most and gets nowhere.
  const w = evilWorld((url) => {
    const page = Number((url.searchParams.get('cursor') || 'c0').slice(1))
    return page === 3 ? json(500, {}) : json(200, { records: Array.from({ length: 100 }, () => ({})), cursor: `c${page + 1}` })
  })
  await warm(db, w)
  const legit = postView(ALICE, 'legit', tagged())
  w.state.search = [...Array.from({ length: 12 }, (_, j) => postView(MAL, `m${j}`, tagged())), legit]
  const b = budgeted(db, w)
  const { summary } = await run(db, w, { fetchFn: b.fetchFn })
  b.stop()
  assert.equal(summary.error, undefined)
  assert.equal(repliesTo(w, legit.uri), 1)
})

// ---------------------------------------------------------------------- B-05

test('B-05: overlapping runs: the later ones find the lease taken and do nothing; counters stay exact', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const p = postView(ALICE, 'v1', tagged())
  w.state.search = [p]
  let entered
  let release
  const inside = new Promise((res) => (entered = res))
  const gate = new Promise((res) => (release = res))
  w.routes['com.atproto.repo.listRecords'] = async () => {
    entered()
    await gate
    return json(200, { records: [] })
  }
  const first = run(db, w, { now: NOW })
  await inside
  const others = await Promise.all(Array.from({ length: 7 }, (_, i) => run(db, w, { now: NOW + (i + 1) * MIN })))
  for (const o of others) {
    assert.equal(o.summary.overlap, true)
    assert.equal(o.fetchFn.calls.length, 0)
  }
  release()
  assert.equal((await first).summary.replied, 1)
  assert.equal(w.state.created.length, 1)
  assert.equal(db.raw.prepare('SELECT n FROM author_day').get().n, 1)
  assert.equal(await new Store(db).getState('day:2026-11-08'), '1')
  const next = await run(db, w, { now: NOW + 9 * MIN })
  assert.equal(next.summary.overlap, undefined, 'the lease was released')
})

test('B-05: a claimed video is not taken by another run, even one that got past the lease', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  w.state.search = [postView(ALICE, 'v1', tagged())]
  let entered
  let release
  const inside = new Promise((res) => (entered = res))
  const gate = new Promise((res) => (release = res))
  w.routes['com.atproto.repo.listRecords'] = async () => {
    entered()
    await gate
    return json(200, { records: [] })
  }
  const first = run(db, w, { now: NOW })
  await inside
  db.raw.exec("DELETE FROM state WHERE key = 'run_lock'") // as if the lease had run out
  const second = await run(db, w, { now: NOW + MIN })
  assert.equal(second.summary.candidates, 0)
  release()
  await first
  assert.equal(w.state.created.length, 1)
})

// ---------------------------------------------------------------------- B-06

test('B-06: a reply whose createRecord answer was lost (timeout or 5xx) is not posted again', async () => {
  for (const lose of [() => { throw new DOMException('The operation was aborted due to timeout', 'TimeoutError') }, () => json(502, { error: 'UpstreamFailure' })]) {
    const db = makeD1()
    const w = world()
    const p = postView(ALICE, 'v1', tagged())
    w.state.search = [p]
    const real = w.routes['com.atproto.repo.createRecord']
    let n = 0
    w.routes['com.atproto.repo.createRecord'] = async (url, init) => {
      const res = await real(url, init) // the PDS commits the record...
      return ++n <= 2 ? lose() : res // ...but the bot never hears so, twice
    }
    for (let i = 0; i < 3; i++) await run(db, w, { now: NOW + i * MIN })
    assert.equal(w.state.created.length, 1)
    const row = await new Store(db).getVideo(p.uri)
    assert.equal(row.status, 'done')
    assert.equal(row.reply_uri, `at://${BOT}/app.bsky.feed.post/${w.state.created[0].rkey}`)
    assert.equal(await new Store(db).getState('day:2026-11-08'), '1')
  }
})

// ---------------------------------------------------------------------- B-07

test('B-07: a mention is queued before the cursor moves: a failing search or a run that dies later loses nothing', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const m1 = mention(BOB, 'm1', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:04:30.000Z')
  w.state.notifications = [m1]
  w.routes['app.bsky.feed.searchPosts'] = () => json(502, { error: 'UpstreamFailure' })
  const r1 = await run(db, w)
  assert.match(r1.summary.error, /searchPosts: HTTP 502/)
  assert.equal(repliesTo(w, m1.uri), 1, 'the mention is answered anyway')
  const s = new Store(db)
  assert.equal(await s.getState('search_at'), String(NOW - 2 * MIN), 'the search window is read again next run')

  // The run dies after queueing (here: on the getPosts before replying).
  const m2 = mention(ALICE, 'm2', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:05:30.000Z')
  w.state.notifications = [m2, m1]
  w.routes['app.bsky.feed.searchPosts'] = () => json(200, { posts: [] })
  const realGetPosts = w.routes['app.bsky.feed.getPosts']
  w.routes['app.bsky.feed.getPosts'] = () => new Promise(() => {})
  assert.equal(await killed(run(db, w, { now: NOW + MIN })), 'killed')
  assert.equal(await s.getState('notif_seen'), '2026-11-08T10:05:30.000Z')
  w.routes['app.bsky.feed.getPosts'] = realGetPosts
  await run(db, w, { now: NOW + 16 * MIN })
  assert.equal(repliesTo(w, m2.uri), 1)
})

// ---------------------------------------------------------------------- B-08

test('B-08: a flood of newer mentions does not hide an older one; the catch-up goes on next run', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const legit = mention(BOB, 'legit', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:04:00.500Z')
  const flood = Array.from({ length: 60 }, (_, i) =>
    mention(MAL, `f${i}`, { text: '@bot hi', createdAt: 'x' }, `2026-11-08T10:04:${String(59 - Math.floor(i / 2)).padStart(2, '0')}.${i % 2 ? '000' : '900'}Z`),
  )
  let all = [...flood, legit]
  w.routes['app.bsky.notification.listNotifications'] = (url) => {
    const start = Number(url.searchParams.get('cursor') || 0)
    const limit = Number(url.searchParams.get('limit'))
    return json(200, { notifications: all.slice(start, start + limit), cursor: start + limit < all.length ? String(start + limit) : undefined })
  }
  w.state.notifications = [legit] // for getPosts
  await run(db, w)
  const s = new Store(db)
  assert.equal(await s.getState('notif_cursor'), '20', 'stopped at the page cap (2 pages of 10), keeps its place')
  // A new mention arrives during the catch-up; it is read once the catch-up is done.
  const late = mention(ALICE, 'late', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:06:00.000Z')
  w.state.notifications = [legit, late]
  for (let i = 1; i <= 3; i++) await run(db, w, { now: NOW + i * MIN })
  assert.equal(repliesTo(w, legit.uri), 1)
  assert.equal(repliesTo(w, late.uri), 0, 'not read during the catch-up')
  assert.equal(await s.getState('notif_seen'), '2026-11-08T10:04:59.900Z')
  all = [late, ...flood, legit]
  await run(db, w, { now: NOW + 4 * MIN })
  assert.equal(repliesTo(w, late.uri), 1)
})

test('B-08: more tagged posts than two search pages do not hide an older one', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const legit = postView(ALICE, 'legit', tagged())
  const junk = Array.from({ length: 200 }, (_, i) => postView(MAL, `j${i}`, tagged({ embed: undefined })))
  const all = [...junk, legit]
  w.routes['app.bsky.feed.searchPosts'] = (url) => {
    const start = Number(url.searchParams.get('cursor') || 0)
    const limit = Number(url.searchParams.get('limit'))
    return json(200, { posts: all.slice(start, start + limit), cursor: start + limit < all.length ? String(start + limit) : undefined })
  }
  w.state.search = [legit] // for getPosts
  const r1 = await run(db, w)
  assert.equal(r1.fetchFn.count('app.bsky.feed.searchPosts'), 2)
  const r2 = await run(db, w, { now: NOW + MIN })
  assert.equal(r2.fetchFn.calls.find((c) => c.key === 'app.bsky.feed.searchPosts').url.searchParams.get('cursor'), '200')
  assert.equal(repliesTo(w, legit.uri), 1)
  assert.equal(await new Store(db).getState('search_at'), String(NOW), 'the next window starts where the catch-up started')
})

test('notification times are compared as times, not strings', async () => {
  const db = makeD1()
  const w = world()
  await new Store(db).setState('notif_seen', '2026-11-08T10:01:00.500Z')
  // half a second older, but "…00Z" sorts after "…00.500Z" as text
  w.state.notifications = [mention(BOB, 'old', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:01:00Z')]
  const { summary } = await run(db, w)
  assert.equal(summary.queued, 0)
})

// ---------------------------------------------------------------------- B-10

test('B-10: session tokens are sealed in D1; a plaintext row from before is revoked and replaced', async () => {
  const db = makeD1()
  const w = world()
  await run(db, w)
  const row = db.raw.prepare('SELECT * FROM session').get()
  const dump = JSON.stringify(row)
  // (exact values: random base64 ciphertext may contain "A1" as a substring)
  assert.ok(!dump.includes('"A1"') && !dump.includes('"R1"'), dump)
  assert.ok(row.access_jwt.startsWith('v1.') && row.refresh_jwt.startsWith('v1.'))
  const again = await run(db, w, { now: NOW + MIN })
  assert.equal(again.fetchFn.count('com.atproto.server.createSession'), 0, 'round trip: the sealed session is reused')
  assert.equal(again.fetchFn.calls.find((c) => c.key === 'app.bsky.feed.searchPosts').init.headers.authorization, 'Bearer A1')
  // The sealed values are bound to their column: swapping them does not open.
  const s = await sealer(TEST_SESSION_KEY)
  assert.equal(await s.open(row.access_jwt, `refresh:${row.did}`), null)

  // A plaintext row, as stored before this change.
  const db2 = makeD1()
  db2.raw
    .prepare("INSERT INTO session VALUES (1, ?, 'consentvid.org', 'https://pds.example', 'A0', 'R0', 'x')")
    .run(BOT)
  const w2 = world()
  w2.routes['com.atproto.server.deleteSession'] = () => json(200, {})
  const r = await run(db2, w2)
  assert.equal(r.summary.error, undefined)
  const del = r.fetchFn.calls.find((c) => c.key === 'com.atproto.server.deleteSession')
  assert.equal(del.init.headers.authorization, 'Bearer R0', 'the old refresh token is revoked')
  assert.equal(r.fetchFn.count('com.atproto.server.createSession'), 1)
  assert.ok(!r.fetchFn.calls.some((c) => c.init.headers.authorization === 'Bearer A0'), 'and never used')
  assert.ok(db2.raw.prepare('SELECT access_jwt FROM session').get().access_jwt.startsWith('v1.'))

  // Sealed under another key (SESSION_KEY changed): dropped, log in again.
  const r3 = await run(db, w, { now: NOW + 30 * MIN, env: { SESSION_KEY: btoa('k'.repeat(32)) } })
  assert.equal(r3.summary.error, undefined)
  assert.equal(r3.fetchFn.count('com.atproto.server.createSession'), 1)
  assert.equal(r3.fetchFn.count('com.atproto.server.deleteSession'), 0)
})

// ---------------------------------------------------------------------- B-11

test('B-11: the bot never replies inside a stranger’s thread', async () => {
  const db = makeD1()
  const w = world()
  const victim = postView(ALICE, 'victimPost', { text: 'my unrelated post', createdAt: 'x' })
  const ref = { uri: victim.uri, cid: victim.cid }
  const inThread = Array.from({ length: 6 }, (_, i) => postView(BOB, `r${i}`, tagged({ reply: { root: ref, parent: ref } })))
  // A mention that declares the stranger's post as its root, under the author's own video.
  const ownVideo = postView(BOB, 'vid', { text: 'v', embed: videoEmbed(), createdAt: 'x' })
  const m = mention(BOB, 'm', { text: '@bot', reply: { root: ref, parent: { uri: ownVideo.uri, cid: ownVideo.cid } }, createdAt: 'x' }, '2026-11-08T10:02:00Z')
  // A tagged video in the author's own thread is still answered, with that root.
  const ownTop = postView(ALICE, 'top', { text: 'thread', createdAt: 'x' })
  const ownReply = postView(ALICE, 'own', tagged({ reply: { root: { uri: ownTop.uri, cid: ownTop.cid }, parent: { uri: ownTop.uri, cid: ownTop.cid } } }))
  w.state.search = [...inThread, ownReply]
  w.state.notifications = [m]
  w.state.getPosts = [ownVideo, ownTop]
  for (let i = 0; i < 3; i++) await run(db, w, { now: NOW + i * MIN })
  assert.equal(w.state.created.filter((c) => c.record.reply.root.uri === victim.uri).length, 0)
  assert.equal((await new Store(db).getVideo(ownVideo.uri)).status, 'skipped-thread')
  assert.equal((await new Store(db).getVideo(inThread[0].uri)).status, 'skipped-thread')
  assert.equal(w.state.created.length, 1)
  assert.deepEqual(w.state.created[0].record.reply.root, { uri: ownTop.uri, cid: ownTop.cid })
})

// ---------------------------------------------------------------------- B-12

test('B-12: DID resolution follows the atproto DID spec', async () => {
  const fetched = []
  const f = async (u) => (fetched.push(String(u)), json(200, didDoc('x', 'https://pds.example')))
  const bad = [
    'did:web:localhost', 'did:web:127.0.0.1', 'did:web:169.254.169.254', 'did:web:2130706433', 'did:web:0x7f.1',
    'did:web:internal', 'did:web:example.com.', `did:web:${'a'.repeat(300)}.example`, 'did:web:example.com%3A8443',
    'did:web:example.com:path', 'did:web:exa mple.com', 'did:web:evil.example/x', 'did:web:a@b.example', 'did:web:[::1]', 'did:web:',
    'did:plc:x/../../export?count=1000#', 'did:plc:x@evil.example', 'did:plc:short', 'did:plc:AAAAAAAAAAAAAAAAAAAAAAAA', 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaaa',
    'did:key:z6Mk',
  ]
  for (const d of bad) await assert.rejects(resolvePds(f, d), /unsupported DID/, d)
  assert.deepEqual(fetched, [])

  const doc = (ep, id = ALICE) => ({ id, service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: ep }] })
  for (const ep of [
    'https://127.0.0.1', 'https://[::1]', 'https://169.254.169.254', 'https://localhost', 'https://2130706433', 'https://0x7f.1',
    'https://user:pw@pds.example', 'https://pds.example:8443', 'https://pds.example/admin', 'https://pds.example?x=1',
    'https://pds.example#x', 'http://pds.example', 'https://pds.example.', 'not a url', 42,
  ]) {
    assert.equal(pdsFromDidDoc(doc(ep), ALICE), null, String(ep))
  }
  for (const ep of ['https://pds.example', 'https://pds.example/', 'https://pds.example:443', 'https://PDS.Example']) {
    assert.equal(pdsFromDidDoc(doc(ep), ALICE), 'https://pds.example', ep)
  }
  assert.equal(pdsFromDidDoc(doc('https://other.example', 'did:plc:somebodyelseaaaaaaaaaaaa'), ALICE), null, 'doc.id must be the DID')
  assert.equal(await resolvePds(async () => json(200, doc('https://other.example', BOB)), ALICE), null)
  assert.equal(await resolvePds(async () => json(200, doc('https://pds.example')), ALICE), 'https://pds.example')

  const webDid = 'did:web:xn--80ak6aa92e.xn--p1ai'
  const urls = []
  await resolvePds(async (u) => (urls.push(String(u)), json(200, doc('https://pds.example', webDid))), webDid)
  assert.deepEqual(urls, ['https://xn--80ak6aa92e.xn--p1ai/.well-known/did.json'])
})

// ---------------------------------------------------------------------- B-13

test('B-13: no reply to reply-gated posts, to authors who block or are blocked, or under moderation labels', async () => {
  const db = makeD1()
  const w = world()
  const [carol, dave, erin, finn] = ['carol', 'dave', 'erin', 'finn'].map(plc)
  for (const d of [carol, dave, erin, finn]) w.routes[`plc.directory/${d}`] = () => json(200, didDoc(d))
  const gated = { ...postView(ALICE, 'gated', tagged()), viewer: { replyDisabled: true } }
  const blocker = postView(BOB, 'blk', tagged())
  blocker.author.viewer = { blockedBy: true }
  const blocked = postView(finn, 'blkd', tagged())
  blocked.author.viewer = { blocking: `at://${BOT}/app.bsky.graph.block/1` }
  const porn = { ...postView(carol, 'porn', tagged()), labels: [{ src: 'did:plc:labeler', val: 'porn' }] }
  const spammer = postView(dave, 'spam', tagged(), { labels: [{ val: 'spam' }] })
  const negated = postView(erin, 'ok', tagged(), { labels: [{ val: 'porn', neg: true }] })
  w.state.search = [gated, blocker, blocked, porn, spammer, negated]
  for (let i = 0; i < 2; i++) await run(db, w, { now: NOW + i * MIN })
  assert.equal(w.state.created.length, 1)
  assert.equal(repliesTo(w, negated.uri), 1, 'a negated label does not count')
  const s = new Store(db)
  const status = async (p) => (await s.getVideo(p.uri)).status
  assert.equal(await status(gated), 'skipped-gated')
  assert.equal(await status(blocker), 'skipped-blocked')
  assert.equal(await status(blocked), 'skipped-blocked')
  assert.equal(await status(porn), 'skipped-labels')
  assert.equal(await status(spammer), 'skipped-labels')
})

test('B-13: a queued post is read again before replying, and one over 48 hours old is not answered', async () => {
  const db = makeD1()
  const w = world()
  const p = postView(ALICE, 'v1', tagged())
  w.state.search = [p]
  w.routes['com.atproto.repo.createRecord'] = () => json(500, { error: 'InternalServerError' })
  await run(db, w)
  // Since then the author gated replies: the retry sees it.
  w.state.search = [{ ...p, viewer: { replyDisabled: true } }]
  w.routes['com.atproto.repo.createRecord'] = world({ created: w.state.created }).routes['com.atproto.repo.createRecord']
  const r = await run(db, w, { now: NOW + MIN })
  assert.equal(r.fetchFn.count('app.bsky.feed.getPosts'), 1)
  assert.equal((await new Store(db).getVideo(p.uri)).status, 'skipped-gated')
  assert.equal(w.state.created.length, 0)

  // A row deferred 30 days ago is not taken up.
  const db2 = makeD1()
  const w2 = world()
  const old = postView(ALICE, 'old', tagged())
  w2.state.getPosts = [old]
  insertRow(db2, { video: old.uri, author: ALICE, status: 'failed', at: '2026-11-08T10:01:00.000Z' })
  const later = await run(db2, w2, { now: NOW + 30 * 86400_000 })
  assert.equal(later.summary.candidates, 0)
  assert.equal(w2.state.created.length, 0)
  // Nor one queued recently for a post that is itself over 48 hours old.
  insertRow(db2, { video: `${old.uri}x`, author: ALICE, status: 'queued', at: new Date(NOW + 30 * 86400_000).toISOString() })
  w2.state.getPosts = [{ ...old, uri: `${old.uri}x` }]
  const r2 = await run(db2, w2, { now: NOW + 30 * 86400_000 + MIN })
  assert.equal(r2.summary.skipped, 1)
  assert.equal((await new Store(db2).getVideo(`${old.uri}x`)).status, 'skipped-old')
})

// ---------------------------------------------------------------------- B-14

test('B-14: foreign error text never reaches logs or D1; every log line is one bounded line', async () => {
  const db = makeD1()
  const evilText = 'boom\nreplied to at://did:plc:victim/app.bsky.feed.post/1: FAKE LINE\n' + 'Z'.repeat(300_000)
  const w = evilWorld(() => json(500, { error: 'X', message: evilText }))
  const evil = postView(MAL, 'e', tagged())
  const own = postView(ALICE, 'own', tagged())
  w.state.search = [evil, own]
  w.routes['com.atproto.repo.createRecord'] = () => json(400, { error: 'InvalidRequest', message: 'bad\nFAKE LINE' + 'Y'.repeat(5000) })
  const logs = []
  await run(db, w, { log: (m) => logs.push(m) })
  for (const l of logs) {
    assert.ok(!/[\n\r\u2028]/.test(l), l.slice(0, 80))
    assert.ok(l.length <= 400, `${l.length}: ${l.slice(0, 80)}`)
    assert.ok(!l.includes('boom'), 'the author’s server text is not logged')
  }
  const s = new Store(db)
  assert.equal((await s.getVideo(evil.uri)).last_error, 'HTTP 500')
  assert.equal((await s.getVideo(own.uri)).last_error, 'HTTP 400', 'D1 keeps the class, not the message')
})

// ---------------------------------------------------------------------- B-15

test('B-15: once a day, unanswered rows go after 30 days, answered rows keep only the video URI after 90, old counters go', async () => {
  const db = makeD1()
  const w = world()
  const at = (days) => new Date(NOW - days * 86400_000).toISOString()
  insertRow(db, { video: 'failed-old', target: 't', author: ALICE, status: 'failed', error: 'HTTP 500', at: at(40) })
  insertRow(db, { video: 'skipped-old', target: 't', author: ALICE, status: 'skipped-bot', at: at(31) })
  insertRow(db, { video: 'failed-new', target: 't', author: ALICE, status: 'failed', attempts: 3, at: at(5) })
  insertRow(db, { video: 'done-old', target: 't', author: ALICE, status: 'done', replyUri: 'r', at: at(100) })
  insertRow(db, { video: 'done-new', target: 't', author: ALICE, status: 'done', replyUri: 'r', at: at(10) })
  const s = new Store(db)
  await s.setState('day:2026-10-01', 7)
  await s.setState('day:2026-11-07', 7)
  db.raw.prepare("INSERT INTO author_day (author_did, day, n) VALUES (?, '2026-10-01', 3)").run(ALICE)
  await run(db, w)
  const rows = Object.fromEntries(db.raw.prepare('SELECT * FROM videos').all().map((r) => [r.video_uri, r]))
  assert.deepEqual(Object.keys(rows).sort(), ['done-new', 'done-old', 'failed-new'])
  assert.deepEqual([rows['done-old'].target_uri, rows['done-old'].author_did, rows['done-old'].reply_uri, rows['done-old'].status], [null, null, null, 'done'])
  assert.equal(rows['done-new'].author_did, ALICE)
  assert.equal(await s.getState('day:2026-10-01'), null)
  assert.equal(await s.getState('day:2026-11-07'), '7')
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM author_day').get().n, 0)
  // Not every minute: later the same day nothing is pruned.
  insertRow(db, { video: 'failed-old-2', target: 't', author: ALICE, status: 'failed', at: at(40) })
  await run(db, w, { now: NOW + MIN })
  assert.ok(await s.getVideo('failed-old-2'))
  await run(db, w, { now: NOW + 86400_000 })
  assert.equal(await s.getVideo('failed-old-2'), null)
})

// ---------------------------------------------------------------------- B-17

test('B-17: bad settings stop the run before any request or query', async () => {
  const cases = [
    [{ APP_URL: 'consentvid.org/app/' }, /APP_URL must be an https: URL/],
    [{ APP_URL: 'http://consentvid.org/app/' }, /APP_URL must be an https: URL/],
    [{ BOT_ENTRYWAY: 'http://bsky.social' }, /BOT_ENTRYWAY must be an https: URL/],
    [{ SESSION_KEY: 'c2hvcnQ=' }, /SESSION_KEY must be 32 random bytes/],
    [{ SESSION_KEY: undefined }, /missing settings: SESSION_KEY/],
    [{ BOT_APP_PASSWORD: '' }, /missing settings: BOT_APP_PASSWORD/],
  ]
  for (const [env, error] of cases) {
    const db = makeD1()
    let queries = 0
    db.meter = () => queries++
    const w = world({ search: [postView(ALICE, 'v1', tagged())] })
    const { summary, fetchFn } = await run(db, w, { env })
    assert.match(summary.error, error)
    assert.equal(fetchFn.calls.length, 0)
    assert.equal(queries, 0)
  }
})

test('a failed run is thrown from scheduled(), so the Cron Events dashboard shows it', async () => {
  const env = ENV(makeD1(), { APP_URL: 'http://consentvid.org/app/' })
  const log = console.log
  console.log = quiet
  try {
    await assert.rejects(worker.scheduled({ scheduledTime: NOW }, env), /APP_URL/)
  } finally {
    console.log = log
  }
})

test('wrangler.toml: no preview URLs, no source maps, both secrets required, a run cap that fits the Free plan', () => {
  const toml = readFileSync(new URL('../wrangler.toml', import.meta.url), 'utf8')
  assert.match(toml, /^preview_urls = false/m)
  assert.match(toml, /^upload_source_maps = false/m)
  assert.match(toml, /^required = \["BOT_APP_PASSWORD", "SESSION_KEY"\]/m)
  assert.ok(Number(/^MAX_PER_RUN = "(\d+)"/m.exec(toml)[1]) <= 4)
})

test('tid: 13 base32-sortable characters that sort by time', () => {
  const a = tid(1_700_000_000_000_000, 5)
  const b = tid(1_700_000_000_000_001, 0)
  assert.match(a, /^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/)
  assert.ok(a < b)
})
