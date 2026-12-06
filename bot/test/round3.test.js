// Regression tests for the third security audit (2026-12-06): findings R3B-01
// to R3B-06 on the bot. Each is written from the auditor's proof of concept
// where there was one (the scenarios and post shapes are the auditor's).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { runOnce } from '../src/bot.js'
import { Store } from '../src/store.js'
import { APPVIEW_BYTES } from '../src/xrpc.js'
import { ALICE, BOB, BOT, didDoc, ENV, json, makeD1, makeFetch, NOW, postView, quiet, tagged, videoEmbed, world } from './helpers.js'

const MAL = 'did:plc:malmalmalmalmalmalmalmal'
const MIN = 60_000
const DAY = 86400_000
const RUN_KIB = (5 * APPVIEW_BYTES) / 1024 // bot.js RUN_BYTES
const mention = (did, rkey, record, indexedAt) => ({ ...postView(did, rkey, record, { indexedAt }), reason: 'mention' })
const repliesTo = (w, uri) => w.state.created.filter((c) => c.record.reply.parent.uri === uri).length
const at = (ms) => new Date(ms).toISOString()

async function run(db, w, { env = {}, now = NOW, log = quiet, fetchFn = makeFetch(w.routes) } = {}) {
  const summary = await runOnce(ENV(db, env), { fetchFn, now, log })
  return { summary, fetchFn }
}
const warm = (db, w) => run(db, w, { now: NOW - 2 * MIN })
const cpu = async (fn) => {
  const t = process.cpuUsage()
  await fn()
  const d = process.cpuUsage(t)
  return (d.user + d.system) / 1000
}

function insertRow(db, r) {
  db.raw
    .prepare(
      `INSERT INTO videos (video_uri, target_uri, author_did, status, attempts, reply_rkey, reply_uri, queued_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(r.video, r.target ?? r.video, r.author, r.status, r.attempts ?? 0, r.rkey ?? null, r.replyUri ?? null, r.queuedAt ?? r.at, r.at)
}

// The auditor's lexicon-valid tagged video post at the lexicon's bounds: text
// 3000 bytes, 8 tags of 64 characters, video alt of 1000 graphemes (9000
// bytes), which the App View returns twice (record and embed view). 22 KB.
const G = 'a' + '́'.repeat(4)
const ALT = G.repeat(1000)
const TEXT = 'x'.repeat(2985) + ' #consentvid'
const TAGS = ['consentvid', ...Array.from({ length: 7 }, (_, i) => `t${i}`.padEnd(64, 'z'))]
const tagFacet = (tag) => ({ index: { byteStart: 0, byteEnd: 1 }, features: [{ $type: 'app.bsky.richtext.facet#tag', tag }] })
function fatView(did, rkey, indexedAt, facets = 0) {
  const record = { ...tagged({ text: TEXT, tags: TAGS }), embed: { ...videoEmbed(), alt: ALT } }
  if (facets) record.facets = [...record.facets, ...Array.from({ length: facets }, () => tagFacet('q'.repeat(64)))]
  return {
    ...postView(did, rkey, record, { indexedAt }),
    embed: { $type: 'app.bsky.embed.video#view', cid: 'bafkreivideo', playlist: 'https://video.bsky.app/x/playlist.m3u8', alt: ALT },
  }
}
// One post alone over the App View cap: an array of facets has no maxLength.
const hugeView = (did, rkey, indexedAt) => fatView(did, rkey, indexedAt, 3000)
const bytes = (v) => Buffer.byteLength(JSON.stringify(v))

// searchPosts as the App View answers it: posts in [since, until) by time,
// newest first, `limit` a page, an offset as cursor.
function searchIndex(w) {
  const items = [] // { t, post }
  w.routes['app.bsky.feed.searchPosts'] = (url) => {
    const since = Date.parse(url.searchParams.get('since'))
    const until = Date.parse(url.searchParams.get('until'))
    const limit = Number(url.searchParams.get('limit'))
    const off = Number(url.searchParams.get('cursor') || 0)
    const hits = items.filter((i) => i.t >= since && i.t < until).sort((a, b) => b.t - a.t)
    const page = hits.slice(off, off + limit).map((i) => i.post)
    return json(200, { posts: page, cursor: off + limit < hits.length ? String(off + limit) : undefined })
  }
  return (post) => {
    items.push({ t: Date.parse(post.indexedAt), post })
    w.state.getPosts.push(post)
  }
}

// listNotifications: newest first, `limit` a page, an offset as cursor.
function mentionIndex(w, list) {
  w.routes['app.bsky.notification.listNotifications'] = (url) => {
    const limit = Number(url.searchParams.get('limit'))
    const off = Number(url.searchParams.get('cursor') || 0)
    const all = list()
    return json(200, { notifications: all.slice(off, off + limit), cursor: off + limit < all.length ? String(off + limit) : undefined })
  }
}

// ---------------------------------------------------------------------- R3B-01

test('R3B-01a: 70 lexicon-valid 22 KB tagged posts no longer stall the search: smaller pages read past them', async () => {
  const db = makeD1()
  const w = world()
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL))
  const add = searchIndex(w)
  await warm(db, w)
  const one = bytes(fatView(MAL, 'f', at(NOW)))
  assert.ok(one > 22000, `${one} bytes`)
  const legit = postView(ALICE, 'legit', tagged(), { indexedAt: '2026-11-08T10:00:30.000Z' })
  add(legit)
  for (let i = 0; i < 70; i++) add(fatView(MAL, `f${i}`, '2026-11-08T10:01:00.000Z'))
  const runs = []
  for (let k = 0; k < 12 && !repliesTo(w, legit.uri); k++) {
    const { summary } = await run(db, w, { now: NOW + k * MIN })
    assert.equal(summary.error, undefined, `run ${k}`)
    assert.ok(summary.appviewKiB <= RUN_KIB, `run ${k}: ${summary.appviewKiB} KiB`)
    assert.ok(summary.subrequests <= 45, `run ${k}: ${summary.subrequests} subrequests`)
    runs.push(summary.appviewKiB)
  }
  console.log(`R3B-01a: legit post answered after ${runs.length} runs; App View KiB per run ${JSON.stringify(runs)}`)
  assert.equal(repliesTo(w, legit.uri), 1)
  assert.ok(runs.length <= 10)
})

test('R3B-01b: 25 fat mentions (22 KB plus 200 facets each) no longer stall the mention path', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const fat = Array.from({ length: 25 }, (_, i) => ({ ...fatView(MAL, `m${i}`, '2026-11-08T10:04:10.000Z', 200), reason: 'mention' }))
  console.log(`R3B-01b: one fat mention is ${bytes(fat[0])} bytes`)
  assert.ok(10 * bytes(fat[0]) > APPVIEW_BYTES, 'a page of 10 is over the cap')
  const legit = mention(BOB, 'lm', { text: '@consentvid.org', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:04:00.000Z')
  mentionIndex(w, () => [...fat, legit])
  w.state.notifications = [legit]
  let k = 0
  for (; k < 12 && !repliesTo(w, legit.uri); k++) {
    const { summary } = await run(db, w, { now: NOW + k * MIN })
    assert.equal(summary.error, undefined, `run ${k}`)
    assert.ok(summary.appviewKiB <= RUN_KIB)
  }
  console.log(`R3B-01b: the legit mention behind them is answered after ${k} runs`)
  assert.equal(repliesTo(w, legit.uri), 1)
  assert.ok(k <= 8)
})

test('R3B-01b: a mention over the cap on its own ends the catch-up there: newer mentions are answered, the path goes on', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const huge = { ...hugeView(MAL, 'huge', '2026-11-08T10:04:20.000Z'), reason: 'mention' }
  assert.ok(bytes(huge) > APPVIEW_BYTES)
  const newer = mention(BOB, 'newer', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:04:30.000Z')
  const older = mention(ALICE, 'older', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:04:10.000Z')
  let list = [newer, huge, older]
  mentionIndex(w, () => list)
  w.state.notifications = [newer, older]
  const logs = []
  const r1 = await run(db, w, { log: (l) => logs.push(l) })
  assert.equal(r1.summary.error, undefined)
  assert.equal(r1.summary.oversized, 1)
  assert.ok(logs.some((l) => /over the size cap/.test(l)))
  assert.equal(repliesTo(w, newer.uri), 1)
  assert.equal(repliesTo(w, older.uri), 0, 'behind the big one: given up, as documented')
  const s = new Store(db)
  assert.equal(await s.getState('notif_seen'), newer.indexedAt)
  // The big one stays at the top of the list; later mentions still get through.
  const later = mention(ALICE, 'later', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:06:00.000Z')
  list = [later, newer, huge, older]
  w.state.notifications.push(later)
  const r2 = await run(db, w, { now: NOW + 2 * MIN })
  assert.equal(r2.summary.error, undefined)
  assert.equal(repliesTo(w, later.uri), 1)
  assert.equal(await s.getState('notif_seen'), later.indexedAt)
})

test('R3B-01a: a search post over the cap on its own is stepped past by time; the posts on both sides are answered and the window completes', async () => {
  const db = makeD1()
  const w = world()
  const add = searchIndex(w)
  await warm(db, w)
  const t1 = Date.parse('2026-11-08T10:04:00.000Z')
  const newer = postView(ALICE, 'newer', tagged(), { indexedAt: at(t1) })
  const older = postView(BOB, 'older', tagged(), { indexedAt: at(t1 - 40_000) })
  add(newer)
  add(hugeView(MAL, 'huge', at(t1 - 10_000)))
  add(older)
  // Every window that holds the big post steps past it again (windows
  // overlap by 15 minutes); once it is older than that, the search is quiet.
  let oversized = 0
  let late = 0
  for (let k = 0; k < 25; k++) {
    const { summary } = await run(db, w, { now: NOW + k * MIN })
    assert.equal(summary.error, undefined, `run ${k}`)
    oversized += summary.oversized || 0
    if (k >= 20) late += summary.oversized || 0
  }
  assert.equal(repliesTo(w, newer.uri), 1)
  assert.equal(repliesTo(w, older.uri), 1)
  assert.ok(oversized >= 1)
  assert.equal(late, 0)
  const s = new Store(db)
  assert.ok(!(await s.getState('search_until')), 'the window was read to its start')
  assert.ok(!(await s.getState('search_skip')))
  assert.equal(Number(await s.getState('search_at')), NOW + 24 * MIN)
})

test('R3B-01a: back-to-back big posts (each over the cap) still let the window finish', async () => {
  const db = makeD1()
  const w = world()
  const add = searchIndex(w)
  await warm(db, w)
  const t1 = Date.parse('2026-11-08T10:04:00.000Z')
  for (let i = 0; i < 6; i++) add(hugeView(MAL, `h${i}`, at(t1 - i * 3 * MIN)))
  const legit = postView(ALICE, 'legit', tagged(), { indexedAt: at(t1 - 30 * MIN) })
  add(legit)
  let k = 0
  for (; k < 30 && (k === 0 || (await new Store(db).getState('search_until'))); k++) {
    const { summary } = await run(db, w, { now: NOW + (k + 1) * MIN })
    assert.equal(summary.error, undefined)
  }
  assert.ok(k > 0 && k < 30, `${k} runs`)
})

test('R3B-01c: a run whose App View answers are as large as allowed parses at most 1.25 MiB and stays within 10 ms of CPU', async () => {
  // Facet-heavy posts (no video): pages of as many as fit under the cap, at
  // every page size the bot asks for, and a cursor that never ends.
  const facety = (i) => {
    const v = fatView(MAL, `f${i}`, '2026-11-08T10:04:30.000Z')
    v.record = { ...v.record, embed: undefined, text: 'x', facets: Array.from({ length: 300 }, () => tagFacet('q')) }
    delete v.embed
    return v
  }
  const per = bytes(facety(1))
  const fill = (limit) => Math.min(limit, Math.floor((APPVIEW_BYTES - 200) / (per + 1)))
  const page = (limit) => JSON.stringify({ posts: Array.from({ length: fill(limit) }, (_, i) => facety(i)), cursor: 'c' })
  const npage = (limit) =>
    JSON.stringify({ notifications: Array.from({ length: fill(limit) }, (_, i) => ({ ...facety(i), reason: 'mention' })), cursor: 'c' })
  const times = []
  let kib = 0
  for (let k = 0; k < 5; k++) {
    const db = makeD1()
    const w = world()
    await warm(db, w)
    w.routes['app.bsky.feed.searchPosts'] = (url) => new Response(page(Number(url.searchParams.get('limit'))))
    w.routes['app.bsky.notification.listNotifications'] = (url) => new Response(npage(Number(url.searchParams.get('limit'))))
    let summary
    times.push(await cpu(async () => ({ summary } = await run(db, w))))
    assert.equal(summary.error, undefined)
    kib = summary.appviewKiB
    assert.ok(kib <= RUN_KIB, `${kib} KiB`)
  }
  console.log(`R3B-01c: run CPU ${Math.min(...times).toFixed(1)} ms (min of 5; the auditor measured 11.3 ms before), ${kib} KiB of App View answers parsed`)
  assert.ok(Math.min(...times) < 10)
})

test('R3B-01: an over-cap getPosts before replying fails only the video that is too large; the others are answered', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL))
  const huge = hugeView(MAL, 'huge', at(NOW - MIN))
  const legit = [postView(ALICE, 'a', tagged(), { indexedAt: at(NOW - MIN) }), postView(BOB, 'b', tagged(), { indexedAt: at(NOW - MIN) })]
  w.state.getPosts = [huge, ...legit]
  for (const p of [huge, ...legit]) insertRow(db, { video: p.uri, author: p.author.did, status: 'queued', at: at(NOW - MIN) })
  const { summary, fetchFn } = await run(db, w)
  assert.equal(summary.error, undefined)
  for (const p of legit) assert.equal(repliesTo(w, p.uri), 1)
  const row = await new Store(db).getVideo(huge.uri)
  assert.deepEqual([row.status, row.attempts, row.last_error], ['failed', 1, 'response too large'])
  for (const p of legit) assert.equal((await new Store(db).getVideo(p.uri)).attempts, 1)
  assert.ok(fetchFn.count('app.bsky.feed.getPosts') <= 4)
})

// ---------------------------------------------------------------------- R3B-02

test('R3B-02: a forged root over the author’s own reply in a stranger’s thread: no reply (the real chain of parents is read)', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const strangerRoot = postView(BOB, 'sroot', { $type: 'app.bsky.feed.post', text: 'my post', createdAt: '2026-11-08T08:00:00Z' })
  const sref = { uri: strangerRoot.uri, cid: strangerRoot.cid }
  const p1 = postView(ALICE, 'p1', { $type: 'app.bsky.feed.post', text: 'hi', createdAt: '2026-11-08T09:00:00Z', reply: { root: sref, parent: sref } })
  const own = postView(ALICE, 'own', { $type: 'app.bsky.feed.post', text: 'mine', createdAt: '2026-11-08T07:00:00Z' })
  const v = postView(ALICE, 'v', tagged({ reply: { root: { uri: own.uri, cid: own.cid }, parent: { uri: p1.uri, cid: p1.cid } } }), { indexedAt: '2026-11-08T10:04:00Z' })
  w.state.search = [v]
  w.state.getPosts = [p1, own, strangerRoot]
  const { fetchFn } = await run(db, w)
  assert.equal(w.state.created.length, 0)
  assert.equal((await new Store(db).getVideo(v.uri)).status, 'skipped-thread')
  assert.equal(fetchFn.count('app.bsky.feed.getPostThread'), 1)
})

test('R3B-02: the author’s own self-thread is still answered, with its real root; a top-level video needs no thread lookup', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const top = postView(ALICE, 'top', { $type: 'app.bsky.feed.post', text: '1/', createdAt: 'x' })
  const ref = (p) => ({ uri: p.uri, cid: p.cid })
  const mid = postView(ALICE, 'mid', { $type: 'app.bsky.feed.post', text: '2/', createdAt: 'x', reply: { root: ref(top), parent: ref(top) } })
  const v = postView(ALICE, 'v', tagged({ reply: { root: ref(top), parent: ref(mid) } }))
  const plain = postView(BOB, 'plain', tagged())
  w.state.search = [v, plain]
  w.state.getPosts = [top, mid]
  const { fetchFn } = await run(db, w)
  assert.equal(repliesTo(w, v.uri), 1)
  assert.equal(repliesTo(w, plain.uri), 1)
  assert.deepEqual(w.state.created.find((c) => c.record.reply.parent.uri === v.uri).record.reply.root, ref(top))
  assert.equal(fetchFn.count('app.bsky.feed.getPostThread'), 1, 'only for the reply')
})

test('R3B-02: fail closed: a missing or blocked post above, a chain too long, or a root that is not the declared one: no reply', async () => {
  const ref = (p) => ({ uri: p.uri, cid: p.cid })
  const top = postView(ALICE, 'top', { $type: 'app.bsky.feed.post', text: '1/', createdAt: 'x' })
  const other = postView(ALICE, 'other', { $type: 'app.bsky.feed.post', text: 'another', createdAt: 'x' })
  const chain = [top]
  for (let i = 0; i < 12; i++) chain.push(postView(ALICE, `c${i}`, { $type: 'app.bsky.feed.post', text: 'more', createdAt: 'x', reply: { root: ref(top), parent: ref(chain.at(-1)) } }))
  const cases = {
    'parent missing': { posts: [], video: tagged({ reply: { root: ref(top), parent: ref(top) } }) },
    'chain longer than 10': { posts: chain, video: tagged({ reply: { root: ref(top), parent: ref(chain.at(-1)) } }) },
    'root is not the declared one': { posts: [top], video: tagged({ reply: { root: ref(other), parent: ref(top) } }), extra: [other] },
  }
  for (const [name, c] of Object.entries(cases)) {
    const db = makeD1()
    const w = world()
    await warm(db, w)
    const v = postView(ALICE, 'v', c.video)
    w.state.search = [v]
    w.state.getPosts = [...c.posts, ...(c.extra || [])]
    await run(db, w)
    assert.equal(w.state.created.length, 0, name)
    assert.equal((await new Store(db).getVideo(v.uri)).status, 'skipped-thread', name)
  }
  // A blocked post above, and a thread lookup that fails: no reply either.
  for (const answer of ['blocked', 502]) {
    const db = makeD1()
    const w = world()
    await warm(db, w)
    const v = postView(ALICE, 'v', tagged({ reply: { root: ref(top), parent: ref(top) } }))
    w.state.search = [v]
    w.state.getPosts = [top]
    w.routes['app.bsky.feed.getPostThread'] = () =>
      answer === 502
        ? json(502, { error: 'UpstreamFailure' })
        : json(200, { thread: { $type: 'app.bsky.feed.defs#threadViewPost', post: v, parent: { $type: 'app.bsky.feed.defs#blockedPost', uri: top.uri, blocked: true } } })
    await run(db, w)
    assert.equal(w.state.created.length, 0, String(answer))
    assert.equal((await new Store(db).getVideo(v.uri)).status, answer === 502 ? 'failed' : 'skipped-thread')
  }
})

test('R3B-02: busy minutes with replies in self-threads stay inside 45 subrequests', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const plc = (name) => `did:plc:${name.padEnd(24, 'a')}`
  const posts = []
  for (const c of 'bcdefgh') {
    const did = plc(`user${c}`)
    w.routes[`plc.directory/${did}`] = () => json(200, didDoc(did))
    const top = postView(did, 'top', { $type: 'app.bsky.feed.post', text: '1/', createdAt: 'x' })
    const ref = { uri: top.uri, cid: top.cid }
    w.state.getPosts.push(top)
    posts.push(postView(did, 'v', tagged({ reply: { root: ref, parent: ref } })))
  }
  w.state.search = posts
  for (let i = 0; i < 3; i++) {
    const { summary } = await run(db, w, { now: NOW + i * MIN })
    assert.equal(summary.error, undefined)
    assert.ok(summary.subrequests <= 45, `${summary.subrequests}`)
  }
  for (const p of posts) assert.equal(repliesTo(w, p.uri), 1)
})

// ---------------------------------------------------------------------- R3B-03

test('R3B-03: a video never answered (createRecord 502, nothing committed) is settled and deleted 30 days after the last attempt', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const p = postView(ALICE, 'v1', tagged(), { indexedAt: '2026-11-08T10:04:00Z' })
  w.state.search = [p]
  w.routes['com.atproto.repo.createRecord'] = () => json(502, {}) // nothing posted
  for (let k = 0; k < 4; k++) await run(db, w, { now: NOW + k * 16 * MIN })
  const s = new Store(db)
  let row = await s.getVideo(p.uri)
  assert.deepEqual([row.status, row.attempts], ['given-up', 3])
  assert.ok(row.reply_rkey)
  const lastAttempt = Date.parse(row.updated_at)
  w.state.search = []
  // The next day the key is looked up in the bot's own repo: no reply, so it is cleared.
  const { summary } = await run(db, w, { now: lastAttempt + DAY + MIN })
  assert.equal(summary.settled, 1)
  row = await s.getVideo(p.uri)
  assert.deepEqual([row.status, row.reply_rkey, row.updated_at], ['given-up', null, at(lastAttempt)])
  await run(db, w, { now: lastAttempt + 29 * DAY })
  assert.ok(await s.getVideo(p.uri), 'kept until 30 days after the last attempt')
  await run(db, w, { now: lastAttempt + 31 * DAY })
  assert.equal(await s.getVideo(p.uri), null)
  assert.equal(w.state.created.length, 0)
})

test('R3B-03: unconfirmed rows left from before are settled too: deleted at once when the last attempt is over 30 days ago', async () => {
  const db = makeD1()
  const w = world()
  const old = (days) => at(NOW - days * DAY)
  insertRow(db, { video: 'given-up-100d', author: null, target: null, status: 'given-up', rkey: 'k100', at: old(100) })
  insertRow(db, { video: 'expired-40d', author: ALICE, status: 'expired', rkey: 'k40', at: old(40) })
  insertRow(db, { video: 'given-up-5d', author: ALICE, status: 'given-up', rkey: 'k5', at: old(5) })
  insertRow(db, { video: 'failed-open', author: ALICE, status: 'failed', rkey: 'kopen', at: old(0.01), queuedAt: old(0.01) })
  w.state.created.push({ rkey: 'k5', record: { reply: { parent: { uri: 'x' } } } }) // this one did go out
  const { summary } = await run(db, w)
  assert.equal(summary.settled, 3)
  const s = new Store(db)
  assert.equal(await s.getVideo('given-up-100d'), null)
  assert.equal(await s.getVideo('expired-40d'), null)
  const found = await s.getVideo('given-up-5d')
  assert.deepEqual([found.status, found.reply_uri], ['done', `at://${BOT}/app.bsky.feed.post/k5`])
  assert.equal((await s.getVideo('failed-open')).reply_rkey, 'kopen', 'open rows are checked by their own retry')
  assert.equal(await s.getState('settled'), '2026-11-08', 'all settled: no further scan today')
})

test('R3B-03: the scan for unconfirmed rows runs at most hourly; a paused run makes no lookup', async () => {
  const db = makeD1()
  const w = world()
  for (let i = 0; i < 12; i++) insertRow(db, { video: `v${i}`, author: ALICE, status: 'given-up', rkey: `k${i}`, at: at(NOW - (3 + i / 100) * DAY) })
  const r1 = await run(db, w)
  assert.equal(r1.summary.settled, 10)
  const r2 = await run(db, w, { now: NOW + 30 * MIN })
  assert.equal(r2.summary.settled, undefined, 'not again within the hour')
  const paused = await run(db, w, { now: NOW + 61 * MIN, env: { PAUSED: 'true' } })
  assert.equal(paused.fetchFn.calls.length, 0)
  const r3 = await run(db, w, { now: NOW + 62 * MIN })
  assert.equal(r3.summary.settled, 2)
  assert.equal(await new Store(db).getState('settled'), '2026-11-08')
})

// ---------------------------------------------------------------------- R3B-04

test('R3B-04: npm run dev, and the README’s development step, run with DRY_RUN true', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.match(pkg.scripts.dev, /--var DRY_RUN:true/)
  const md = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  const dev = md.slice(md.indexOf('## Development'))
  assert.match(dev, /npm run dev/)
  assert.doesNotMatch(dev, /npx wrangler dev/)
})

// ---------------------------------------------------------------------- R3B-05

test('R3B-05: a far-future paused_until left by an older version pauses the bot for an hour at most', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const s = new Store(db)
  await s.setState('paused_until', Date.parse('2099-01-01T00:00:00Z'))
  const r1 = await run(db, w)
  assert.equal(r1.summary.paused, true)
  assert.equal(Number(await s.getState('paused_until')), NOW + 60 * MIN)
  w.state.search = [postView(ALICE, 'v1', tagged(), { indexedAt: at(NOW + 60 * MIN) })]
  const r2 = await run(db, w, { now: NOW + 61 * MIN })
  assert.equal(r2.summary.paused, false)
  assert.equal(w.state.created.length, 1)
})

// ---------------------------------------------------------------------- R3B-06

test('R3B-06: posts and mentions by authors labelled bot are not queued at all', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const bot = [{ val: 'bot' }]
  w.state.search = Array.from({ length: 5 }, (_, i) => postView(MAL, `s${i}`, tagged(), { labels: bot }))
  w.state.notifications = [{ ...mention(MAL, 'm', { text: '@bot', embed: videoEmbed(), createdAt: 'x' }, '2026-11-08T10:04:00Z'), author: { did: MAL, labels: bot } }]
  const { summary } = await run(db, w)
  assert.equal(summary.queued, 0)
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM videos').get().n, 0)
})

// ---------------------------------------------------------------------- claims

test('R3B-C03, R3B-C04: README states the App View caps and what an oversized page does', () => {
  const md = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  assert.doesNotMatch(md, /1 MB from the bot's own PDS and the App View/)
  assert.doesNotMatch(md, /measured in `test\/round2\.test\.js`/)
  for (const claim of ['256 KB', '1.25 MB', 'smaller pages', 'getPostThread', 'getRecord']) assert.ok(md.includes(claim), claim)
})
