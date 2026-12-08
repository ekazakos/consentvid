// Regression tests for the second security audit (2026-12-05): findings R2B-01
// to R2B-10 on the bot, and R2P-01 / R2P-06 on its logs and public claims.
// Each is written from the auditor's proof of concept where there was one.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { logError, runOnce } from '../src/bot.js'
import worker from '../src/index.js'
import { ownThreadRoot } from '../src/post.js'
import { sealer } from '../src/seal.js'
import { SCHEMA, Store } from '../src/store.js'
import { XrpcError } from '../src/xrpc.js'
import { sessionPds } from '../scripts/setup.mjs'
import { ALICE, BOB, BOT, didDoc, ENV, json, makeD1, makeFetch, NOW, postView, quiet, tagged, TEST_SESSION_KEY, videoEmbed, world } from './helpers.js'

const MAL = 'did:plc:malmalmalmalmalmalmalmal'
const EVIL_PDS = 'https://pds.evil.example'
const MIN = 60_000
const DAY = 86400_000
const CONSENT_PAGE_BYTES = 64 << 10 // bot.js
const mention = (did, rkey, record, indexedAt) => ({ ...postView(did, rkey, record, { indexedAt }), reason: 'mention' })
const repliesTo = (w, uri) => w.state.created.filter((c) => c.record.reply.parent.uri === uri).length

async function run(db, w, { env = {}, now = NOW, log = quiet, fetchFn = makeFetch(w.routes) } = {}) {
  const summary = await runOnce(ENV(db, env), { fetchFn, now, log })
  return { summary, fetchFn }
}
const warm = (db, w) => run(db, w, { now: NOW - 2 * MIN })

function insertRow(db, r) {
  db.raw
    .prepare(
      `INSERT INTO videos (video_uri, target_uri, author_did, status, attempts, reply_rkey, reply_uri, queued_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(r.video, r.target ?? r.video, r.author, r.status, r.attempts ?? 0, r.rkey ?? null, r.replyUri ?? null, r.queuedAt ?? r.at, r.at)
}

function cpuMs(fn) {
  return async () => {
    const t = process.cpuUsage()
    await fn()
    const d = process.cpuUsage(t)
    return (d.user + d.system) / 1000
  }
}

// ---------------------------------------------------------------------- R2B-01

// A listRecords page just under the cap: `tiny` packs as many small records
// as fit (the costliest shape for JSON.parse); otherwise 25 padded records
// with a cursor, so the bot reads both pages. Record keys are far in the
// future, so the "older than the post" stop never helps.
function pillPage(shape) {
  const limit = CONSENT_PAGE_BYTES - 100
  const parts = []
  let len = 40
  if (shape === 'tiny') {
    for (let i = 0; ; i++) {
      const r = `{"uri":"at://x/c/zzzzz${i}","value":{"storage":{"$type":"x","post":{"uri":"u${i}"}}}}`
      if (len + r.length + 1 > limit) break
      parts.push(r)
      len += r.length + 1
    }
  } else {
    const pad = 'A'.repeat(Math.floor(limit / 25) - 120)
    for (let i = 0; i < 25; i++) parts.push(`{"uri":"at://x/c/zzzzz${i}","value":{"pad":"${pad}","storage":{"post":{"uri":"u${i}"}}}}`)
  }
  return `{"cursor":"c","records":[${parts.join(',')}]}`
}

// Four authors on did:web hosts they run (DID documents padded to just under
// 16 KiB), each with one tagged video: a whole run's worth of pills.
function pillWorld(shape) {
  const w = world()
  const page = pillPage(shape)
  const pills = []
  for (let i = 0; i < 4; i++) {
    const did = `did:web:pill${i}.example`
    const doc = { ...didDoc(did, EVIL_PDS), pad: 'P'.repeat((16 << 10) - 400) }
    w.routes[`pill${i}.example/.well-known/did.json`] = () => new Response(JSON.stringify(doc))
    pills.push(postView(did, `pill${i}`, tagged()))
  }
  const honest = w.routes['com.atproto.repo.listRecords']
  w.routes['com.atproto.repo.listRecords'] = (url, init) => (url.origin === EVIL_PDS ? new Response(page) : honest(url, init))
  return { w, pills, page }
}

test('R2B-01: four CPU "pills" in one run cost a few ms of CPU, not 80; foreign bytes per video are capped', async () => {
  const results = {}
  for (const shape of ['tiny', 'padded']) {
    const times = []
    let bytes = 0
    for (let k = 0; k < 5; k++) {
      const { w, pills } = pillWorld(shape)
      const db = makeD1()
      await warm(db, w)
      w.state.search = pills
      const fetchFn = makeFetch(w.routes)
      let summary
      times.push(await cpuMs(async () => ({ summary } = await run(db, w, { fetchFn })))())
      assert.equal(summary.error, undefined)
      assert.equal(summary.candidates, 4, 'all four pills were worked on in this run')
      assert.equal(w.state.created.length, 0)
      for (const p of pills) assert.equal((await new Store(db).getVideo(p.uri)).status, 'skipped-unchecked')
      const lr = fetchFn.calls.filter((c) => c.url.origin === EVIL_PDS).length
      assert.ok(lr <= 4 * 2, `${lr} listRecords calls`)
      bytes = lr * pillPage(shape).length
    }
    results[shape] = { cpuMs: Math.min(...times), foreignKiB: Math.round(bytes / 1024) }
  }
  // Baseline: the same run with four honest authors and empty repositories.
  const base = []
  for (let k = 0; k < 5; k++) {
    const w = world()
    const db = makeD1()
    await warm(db, w)
    w.state.search = [postView(ALICE, 'ok', tagged())]
    base.push(await cpuMs(() => run(db, w))())
  }
  // For comparison, what the auditor measured before: one pill = 4 pages of 1 MiB.
  const old = `{"cursor":"c","records":[${Array.from({ length: 17000 }, (_, i) => `{"value":{"storage":{"$type":"x","post":{"uri":"u${i}"}}}}`).join(',')}]}`
  const oldPage = await cpuMs(async () => JSON.parse(old))()
  console.log(`R2B-01 CPU (min of 5 runs): ${JSON.stringify(results)}; honest run ${Math.min(...base).toFixed(1)} ms; one old 1 MiB page alone ${oldPage.toFixed(1)} ms`)
  // The bound is relative to this machine's speed: the old attack cost 16 such pages per run
  // (four pills of four pages); the whole four-pill run must now cost under 1.5 of them.
  for (const [shape, r] of Object.entries(results)) {
    assert.ok(r.cpuMs < 1.5 * oldPage, `${shape}: ${r.cpuMs} ms of CPU for a run of four pills; one old page ${oldPage.toFixed(1)} ms`)
    assert.ok(r.foreignKiB <= 4 * 2 * 64, `${shape}: ${r.foreignKiB} KiB`)
  }
})

test('R2B-01: a page or DID document over its cap, or more records than asked for, skips the video for good', async () => {
  for (const variant of ['big page', 'many records', 'big doc']) {
    const w = world()
    w.routes[`plc.directory/${MAL}`] = () =>
      json(200, variant === 'big doc' ? { ...didDoc(MAL, EVIL_PDS), pad: 'P'.repeat(16 << 10) } : didDoc(MAL, EVIL_PDS))
    const honest = w.routes['com.atproto.repo.listRecords']
    w.routes['com.atproto.repo.listRecords'] = (url, init) => {
      if (url.origin !== EVIL_PDS) return honest(url, init)
      if (variant === 'big page') return new Response(`{"records":[],"pad":"${'A'.repeat(CONSENT_PAGE_BYTES)}"}`)
      return json(200, { records: Array.from({ length: 26 }, (_, i) => ({ uri: `at://${MAL}/c/z${i}`, value: {} })) })
    }
    const db = makeD1()
    const pill = postView(MAL, 'pill', tagged())
    w.state.search = [pill]
    await run(db, w)
    const row = await new Store(db).getVideo(pill.uri)
    assert.deepEqual([row.status, row.attempts], ['skipped-unchecked', 1], variant)
    await run(db, w, { now: NOW + MIN })
    assert.equal((await new Store(db).getVideo(pill.uri)).attempts, 1, `${variant}: not tried again`)
    assert.equal(w.state.created.length, 0)
  }
})

test('R2B-01: the consent check reads newest first and stops at records older than the post', async () => {
  const db = makeD1()
  const w = world()
  const p = postView(ALICE, 'v1', tagged(), { indexedAt: '2026-11-08T10:00:00Z' })
  w.state.search = [p]
  // A full page of records from 2025 (TID 3l...), with a cursor: no second page is read.
  const old = Array.from({ length: 25 }, (_, i) => ({ uri: `at://${ALICE}/org.consentvid.videoV2/3laaaaaaaaa${String(i).padStart(2, '2')}`, value: {} }))
  w.routes['com.atproto.repo.listRecords'] = () => json(200, { records: old, cursor: 'next' })
  const { fetchFn } = await run(db, w)
  assert.equal(fetchFn.count('com.atproto.repo.listRecords'), 1)
  assert.equal(repliesTo(w, p.uri), 1)

  // The consent record on the second page (newer records before it) is found.
  const db2 = makeD1()
  const w2 = world()
  const q = postView(ALICE, 'v2', tagged(), { indexedAt: '2026-11-08T10:00:00Z' })
  w2.state.search = [q]
  const newer = (i) => ({ uri: `at://${ALICE}/org.consentvid.videoV2/3mzzzzzzzzz${String(i).padStart(2, '2')}`, value: {} })
  w2.routes['com.atproto.repo.listRecords'] = (url) =>
    url.searchParams.get('cursor')
      ? json(200, { records: [{ ...newer(0), value: { storage: { $type: 'org.consentvid.videoV2#bskyPostRef', post: { uri: q.uri } } } }] })
      : json(200, { records: Array.from({ length: 25 }, (_, i) => newer(i + 1)), cursor: 'p2' })
  const r2 = await run(db2, w2)
  assert.equal(r2.fetchFn.count('com.atproto.repo.listRecords'), 2)
  assert.equal(r2.fetchFn.calls.find((c) => c.key === 'com.atproto.repo.listRecords').url.searchParams.get('limit'), '25')
  assert.equal((await new Store(db2).getVideo(q.uri)).status, 'skipped-consented')
})

test('R2B-01: attempts count against the author’s daily cap when claimed, so failures and killed runs count too', async () => {
  // Killed runs: the claim's count survives the run that dies on the video.
  const db = makeD1()
  const w = world()
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL, EVIL_PDS))
  const honest = w.routes['com.atproto.repo.listRecords']
  let inside
  const hung = new Promise((res) => (inside = res))
  w.routes['com.atproto.repo.listRecords'] = (url, init) => (url.origin === EVIL_PDS ? (inside(), new Promise(() => {})) : honest(url, init))
  await warm(db, w)
  w.state.search = [postView(MAL, 'pill', tagged())]
  run(db, w) // never finishes, as when the platform kills the run
  await hung
  assert.equal(db.raw.prepare('SELECT tries, n FROM author_day WHERE author_did = ?').get(MAL).tries, 1)

  // Failing videos: one account gets at most MAX_TRIES_PER_AUTHOR_PER_DAY (10) attempts a day.
  const db2 = makeD1()
  const w2 = world()
  w2.routes[`plc.directory/${MAL}`] = () => json(500, {})
  await warm(db2, w2)
  const legit = postView(ALICE, 'legit', tagged())
  w2.state.search = [...Array.from({ length: 12 }, (_, i) => postView(MAL, `m${i}`, tagged())), legit]
  let calls = 0
  for (let i = 0; i < 10; i++) calls += (await run(db2, w2, { now: NOW + i * MIN })).fetchFn.count(`plc.directory/${MAL}`)
  assert.equal(calls, 10)
  assert.equal(db2.raw.prepare('SELECT tries FROM author_day WHERE author_did = ?').get(MAL).tries, 10)
  assert.equal(repliesTo(w2, legit.uri), 1)
  // The next day the account gets its attempts back.
  const next = await run(db2, w2, { now: NOW + DAY })
  assert.ok(next.fetchFn.count(`plc.directory/${MAL}`) > 0)
})

// ---------------------------------------------------------------------- R2B-02

// A D1 stand-in that records each statement's SQL and arguments.
function recordingD1() {
  const d1 = makeD1()
  const seen = []
  const prepare = d1.prepare
  d1.prepare = (sql) => {
    const st = prepare(sql)
    const bind = st.bind
    st.bind = (...args) => {
      seen.push({ sql, args: args.map((a) => (typeof a === 'boolean' ? Number(a) : a)) })
      return bind(...args)
    }
    return st
  }
  d1.seen = seen
  return d1
}

test('R2B-02: one account can have at most 10 open videos; expired rows become final; the queue reads only open rows', async () => {
  const db = recordingD1()
  const w = world()
  await warm(db, w)
  // 30 tagged videos reusing one blob, from one account.
  w.state.search = Array.from({ length: 30 }, (_, i) => postView(MAL, `j${i}`, tagged()))
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL))
  await run(db, w, { env: { DRY_RUN: 'true' } })
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM videos WHERE author_did = ?').get(MAL).n, 10)

  // 5,000 rows left 'queued' from 3 days ago: one run makes them final.
  const s = db.raw.prepare(`INSERT INTO videos (video_uri, target_uri, author_did, status, attempts, queued_at, updated_at) VALUES (?, ?, ?, 'queued', 0, ?, ?)`)
  const old = new Date(NOW - 3 * DAY).toISOString()
  db.raw.exec('BEGIN')
  for (let i = 0; i < 5000; i++) s.run(`at://${BOB}/app.bsky.feed.post/x${i}`, 't', BOB, old, old)
  db.raw.exec('COMMIT')
  await run(db, w, { now: NOW + MIN })
  const counts = Object.fromEntries(db.raw.prepare('SELECT status, COUNT(*) AS n FROM videos WHERE author_did = ? GROUP BY status').all(BOB).map((r) => [r.status, r.n]))
  assert.deepEqual(counts, { expired: 5000 })

  // The query plans use the partial indexes (so only open rows are visited).
  const plan = (needle) => {
    const st = db.seen.findLast((x) => x.sql.includes(needle))
    assert.ok(st, needle)
    return db.raw.prepare(`EXPLAIN QUERY PLAN ${st.sql}`).all(...st.args).map((r) => r.detail).join(' | ')
  }
  assert.match(plan('ROW_NUMBER()'), /USING INDEX videos_open \(queued_at>\?\)/)
  assert.doesNotMatch(plan('ROW_NUMBER()'), /SCAN r\b/)
  assert.match(plan("SET status = 'expired'"), /USING INDEX videos_open \(queued_at<\?\)/)
  assert.match(plan('SELECT COUNT(*) FROM videos'), /USING COVERING INDEX videos_open_author \(author_did=\?\)|USING INDEX videos_open_author/)
})

test('R2B-02: a video that fails its 3rd attempt is final at once and frees its author’s place', async () => {
  const db = makeD1()
  const w = world()
  w.routes[`plc.directory/${ALICE}`] = () => json(500, {})
  const p = postView(ALICE, 'bad', tagged())
  w.state.search = [p]
  for (let i = 0; i < 3; i++) await run(db, w, { now: NOW + i * MIN })
  const row = await new Store(db).getVideo(p.uri)
  assert.deepEqual([row.status, row.attempts, row.reply_rkey], ['given-up', 3, null])
})

// ---------------------------------------------------------------------- R2B-03

test('R2B-03: the new code does nothing on an older schema: no request, no reply, a clear error', async () => {
  for (const upTo of ['0001', '0002']) {
    const db = makeD1({ upTo })
    const w = world({ search: [postView(ALICE, 'v1', tagged())] })
    for (let i = 0; i < 3; i++) {
      const { summary, fetchFn } = await run(db, w, { now: NOW + i * MIN })
      assert.match(summary.error, /database schema is not up to date: run npm run migrate/, upTo)
      assert.equal(fetchFn.calls.length, 0, upTo)
    }
    assert.equal(w.state.created.length, 0)
    assert.equal(db.raw.prepare("SELECT value FROM state WHERE key = 'run_lock'").get(), undefined, 'the lease is released')
  }
  assert.equal(SCHEMA, '3')
  assert.equal(makeD1().raw.prepare("SELECT value FROM state WHERE key = 'schema'").get().value, SCHEMA)
})

test('R2B-03: the bot from before version 2 fails on the new schema before it can post', () => {
  // Its first queries in a run, before any reply (git show ba9568f:bot/src/store.js).
  const db = makeD1()
  for (const sql of ["SELECT * FROM replied WHERE status = 'failed' AND attempts < 3 ORDER BY updated_at LIMIT 10", 'SELECT * FROM replied WHERE video_uri = ?']) {
    assert.throws(() => db.raw.prepare(sql), /no such table: replied/)
  }
})

test('R2B-03: README: deploy first, then migrate; no "does no harm"', () => {
  const md = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  const update = md.slice(md.indexOf('### Updating a deployed bot'), md.indexOf('## Development'))
  const steps = update.slice(update.indexOf('```sh'))
  assert.ok(steps.indexOf('npm run deploy') > 0 && steps.indexOf('npm run deploy') < steps.indexOf('npm run migrate'), 'deploy comes before migrate')
  assert.ok(steps.indexOf('npm run check-lock-age') < steps.indexOf('npm ci'), 'the lock check runs before any install')
  assert.doesNotMatch(md, /does no harm/)
  for (const step of ['secret put SESSION_KEY', 'npm run check-lock-age', '0002', '0003', 'logs in once']) assert.ok(update.includes(step), step)
})

// ---------------------------------------------------------------------- R2B-04

test('R2B-04: a session row whose PDS or DID was changed in D1 is not used: the bot logs in afresh, and no token leaves', async () => {
  for (const change of ["pds = 'https://attacker.example'", "did = 'did:plc:attackeraaaaaaaaaaaaaaaa'", "pds = 'https://pds.example/x'", "pds = 'http://pds.example'"]) {
    const db = makeD1()
    const w = world()
    await warm(db, w)
    db.raw.exec(`UPDATE session SET ${change}`)
    const { summary, fetchFn } = await run(db, w, { now: NOW + 11 * MIN })
    assert.equal(summary.error, undefined, change)
    assert.ok(!fetchFn.calls.some((c) => c.url.hostname === 'attacker.example'), change)
    for (const c of fetchFn.calls) assert.ok(!['Bearer A1', 'Bearer R1'].includes(c.init.headers?.authorization) || c.url.origin === 'https://pds.example', change)
    assert.equal(fetchFn.count('com.atproto.server.createSession'), 1, change)
    assert.equal(fetchFn.count('com.atproto.server.deleteSession'), 0, change)
    const row = db.raw.prepare('SELECT did, pds FROM session').get()
    assert.deepEqual({ ...row }, { did: BOT, pds: 'https://pds.example' })
  }
})

test('R2B-04: a row sealed by the previous version (DID-only label) fails closed into one fresh login', async () => {
  const db = makeD1()
  const s = await sealer(TEST_SESSION_KEY)
  db.raw
    .prepare("INSERT INTO session VALUES (1, ?, 'consentvid.org', 'https://pds.example', ?, ?, 'x')")
    .run(BOT, await s.seal('A0', `access:${BOT}`), await s.seal('R0', `refresh:${BOT}`))
  const w = world()
  const { summary, fetchFn } = await run(db, w)
  assert.equal(summary.error, undefined)
  assert.equal(fetchFn.count('com.atproto.server.createSession'), 1)
  assert.ok(!fetchFn.calls.some((c) => ['Bearer A0', 'Bearer R0'].includes(c.init.headers?.authorization)))
  const again = await run(db, w, { now: NOW + MIN })
  assert.equal(again.fetchFn.count('com.atproto.server.createSession'), 0, 'the new row opens')
})

// ---------------------------------------------------------------------- R2B-05

// A search index with offset cursors over [since, until), newest first, kept
// sorted by time so the simulation stays fast.
function searchIndex() {
  const items = [] // { at, post }, ascending
  const lower = (t) => {
    let lo = 0
    let hi = items.length
    while (lo < hi) {
      const mid = (lo + hi) >> 1
      if (items[mid].at < t) lo = mid + 1
      else hi = mid
    }
    return lo
  }
  return {
    add(at, post) {
      items.splice(lower(at + 1e-6), 0, { at, post })
    },
    route(url) {
      const since = Date.parse(url.searchParams.get('since'))
      const until = url.searchParams.has('until') ? Date.parse(url.searchParams.get('until')) : Infinity
      const limit = Number(url.searchParams.get('limit'))
      const off = Number(url.searchParams.get('cursor') || 0)
      const lo = lower(since)
      const hi = lower(until)
      const n = hi - lo
      const page = []
      for (let i = off; i < Math.min(off + limit, n); i++) page.push(items[hi - 1 - i].post)
      return json(200, { posts: page, cursor: off + limit < n ? String(off + limit) : undefined })
    },
  }
}

async function flood(rate, minutes, legitAt) {
  const db = makeD1()
  const w = world()
  const index = searchIndex()
  w.routes['app.bsky.feed.searchPosts'] = (url) => index.route(url)
  await warm(db, w)
  const answered = {}
  let maxSub = 0
  let k = 0
  for (let m = 0; m < minutes; m++) {
    const clock = NOW + m * MIN
    for (let j = 0; j < rate; j++) {
      const at = clock - MIN + (j * MIN) / rate
      index.add(at, postView(BOB, `s${k++}`, { ...tagged(), embed: undefined }, { indexedAt: new Date(at).toISOString() }))
    }
    for (const L of legitAt) {
      if (m !== L) continue
      const lp = postView(ALICE, `legit${L}`, tagged(), { indexedAt: new Date(clock - 1000).toISOString() })
      index.add(clock - 1000, lp)
      w.state.getPosts.push(lp)
    }
    const { summary } = await run(db, w, { now: clock })
    maxSub = Math.max(maxSub, summary.subrequests)
    for (const L of legitAt) if (answered[L] === undefined && repliesTo(w, `at://${ALICE}/app.bsky.feed.post/legit${L}`)) answered[L] = m - L
  }
  return { answered, maxSub }
}

test('R2B-05: a sustained flood of tagged posts without video no longer starves the search (simulation)', async () => {
  const out = {}
  for (const rate of [60, 150]) {
    const { answered, maxSub } = await flood(rate, 660, [120, 600])
    out[rate] = answered
    assert.ok(maxSub <= 45, `${rate}/min: ${maxSub} subrequests in a run`)
    assert.ok(answered[120] !== undefined && answered[600] !== undefined, `${rate}/min: ${JSON.stringify(answered)}`)
    // It keeps up: the delay does not grow with the length of the flood.
    assert.ok(answered[600] <= answered[120] + 15, `${rate}/min: ${JSON.stringify(answered)}`)
  }
  console.log(`R2B-05 minutes until the legit post (posted at minute 120 / 600) is answered: ${JSON.stringify(out)} (before the fix: 499 min at 60/min, and growing)`)
  assert.ok(out[60][600] <= 15, JSON.stringify(out))
  assert.ok(out[150][600] <= 100, JSON.stringify(out))
})

test('R2B-05: the search asks for 100 posts in a fixed [since, until) window, and never looks back more than 48 hours', async () => {
  const db = makeD1()
  const w = world()
  await new Store(db).setState('search_at', NOW - 10 * DAY) // e.g. after a long pause
  const { fetchFn } = await run(db, w)
  const q = fetchFn.calls.find((c) => c.key === 'app.bsky.feed.searchPosts').url.searchParams
  assert.equal(q.get('limit'), '100')
  assert.equal(q.get('until'), new Date(NOW).toISOString())
  assert.equal(q.get('since'), new Date(NOW - 2 * DAY).toISOString())
})

test('R2B-05: a run with two full pages of realistic search hits stays well within 10 ms of CPU', async () => {
  const view = (i) => ({
    ...postView(plc(i), `p${i}`, { ...tagged({ text: `${'word '.repeat(55)}#consentvid`, langs: ['en'] }), embed: undefined }),
    author: { did: plc(i), handle: `someone${i}.bsky.social`, displayName: 'Some One', avatar: `https://cdn.bsky.app/img/avatar/plain/${plc(i)}/bafkrei${'a'.repeat(52)}@jpeg`, labels: [], viewer: { muted: false, blockedBy: false }, createdAt: '2024-01-01T00:00:00.000Z' },
    replyCount: 0, repostCount: 0, likeCount: 3, quoteCount: 0, viewer: { threadMuted: false, embeddingDisabled: false }, labels: [],
  })
  function plc(i) {
    return `did:plc:${String(i).replace(/[0189]/g, 'a').padEnd(24, 'b')}`
  }
  const page = JSON.stringify({ posts: Array.from({ length: 100 }, (_, i) => view(i)), cursor: 'c' })
  const times = []
  for (let k = 0; k < 5; k++) {
    const db = makeD1()
    const w = world()
    await warm(db, w)
    w.routes['app.bsky.feed.searchPosts'] = () => new Response(page)
    times.push(await cpuMs(() => run(db, w))())
  }
  console.log(`R2B-05 CPU for 2 x ${Math.round(page.length / 1024)} KiB search pages: ${Math.min(...times).toFixed(1)} ms (min of 5)`)
  assert.ok(Math.min(...times) < 10)
})

// ---------------------------------------------------------------------- R2B-06

test('R2B-06: a lost createRecord answer, then a DRY_RUN stop and a restart, gives no second reply', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  const p = postView(ALICE, 'v1', tagged(), { indexedAt: '2026-11-08T10:04:00Z' })
  w.state.search = [p]
  const real = w.routes['com.atproto.repo.createRecord']
  w.routes['com.atproto.repo.createRecord'] = (u, i) => (real(u, i), json(502, {})) // committed, answer lost
  await run(db, w)
  w.routes['com.atproto.repo.createRecord'] = real
  const dry = await run(db, w, { env: { DRY_RUN: 'true' }, now: NOW + MIN })
  assert.equal(dry.summary.candidates, 0, 'a dry run leaves a row whose reply may be out alone')
  const row = await new Store(db).getVideo(p.uri)
  assert.equal(row.status, 'failed')
  assert.ok(row.reply_rkey)
  await run(db, w, { now: NOW + 5 * MIN })
  assert.equal(repliesTo(w, p.uri), 1)
  assert.equal((await new Store(db).getVideo(p.uri)).status, 'done')
})

test('R2B-06: re-queueing a dry-run row keeps its record key', async () => {
  const db = makeD1()
  const p = postView(ALICE, 'v1', tagged())
  insertRow(db, { video: p.uri, author: ALICE, status: 'dry-run', rkey: 'k1', at: '2026-11-08T10:00:00.000Z' })
  const s = new Store(db)
  await s.batch([s.enqueueStmt({ video: p.uri, target: p.uri, author: ALICE }, '2026-11-08T10:05:00.000Z', true, 10)])
  const row = await s.getVideo(p.uri)
  assert.deepEqual([row.status, row.reply_rkey], ['queued', 'k1'])
})

test('R2B-06: PAUSED stops every request but still expires the queue and prunes', async () => {
  const db = makeD1()
  const w = world({ search: [postView(ALICE, 'v1', tagged())] })
  const at = (days) => new Date(NOW - days * DAY).toISOString()
  insertRow(db, { video: 'old-failed', author: ALICE, status: 'failed', at: at(40) })
  insertRow(db, { video: 'stale-queued', author: ALICE, status: 'queued', at: at(3) })
  await new Store(db).setState('day:2026-10-01', 7)
  const { summary, fetchFn } = await run(db, w, { env: { PAUSED: 'true' } })
  assert.equal(summary.paused, true)
  assert.equal(summary.error, undefined)
  assert.equal(fetchFn.calls.length, 0)
  const s = new Store(db)
  assert.equal(await s.getVideo('old-failed'), null)
  assert.equal((await s.getVideo('stale-queued')).status, 'expired')
  assert.equal(await s.getState('day:2026-10-01'), null)
  const toml = readFileSync(new URL('../wrangler.toml', import.meta.url), 'utf8')
  assert.match(toml, /^PAUSED = "false"/m)
})

// ---------------------------------------------------------------------- R2B-07

test('R2B-07: no reply when the post’s parent is someone else’s, whatever its declared root says', async () => {
  const db = makeD1()
  const w = world()
  await warm(db, w)
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL))
  const own = postView(MAL, 'own', { text: 'x', createdAt: 'x' })
  const stranger = postView(BOB, 'bobpost', { text: 'x', createdAt: 'x' })
  const forged = postView(MAL, 'vid', tagged({ reply: { root: { uri: own.uri, cid: own.cid }, parent: { uri: stranger.uri, cid: stranger.cid } } }))
  // and a mention whose root is the author's video but whose parent is a stranger's reply
  const video = postView(ALICE, 'avid', { text: 'v', embed: videoEmbed(), createdAt: 'x' })
  const strangerReply = postView(BOB, 'breply', { text: 'nice', reply: { root: { uri: video.uri, cid: video.cid }, parent: { uri: video.uri, cid: video.cid } }, createdAt: 'x' })
  const m = mention(ALICE, 'm', { text: '@bot', reply: { root: { uri: video.uri, cid: video.cid }, parent: { uri: strangerReply.uri, cid: strangerReply.cid } }, createdAt: 'x' }, '2026-11-08T10:04:00Z')
  w.state.search = [forged]
  w.state.notifications = [m]
  w.state.getPosts = [own, stranger, video, strangerReply]
  await run(db, w)
  assert.equal(w.state.created.length, 0)
  assert.equal((await new Store(db).getVideo(forged.uri)).status, 'skipped-thread')
  assert.equal((await new Store(db).getVideo(video.uri)).status, 'skipped-thread')
  // The author's own chain is still fine.
  const ref = { uri: own.uri, cid: own.cid }
  assert.deepEqual(ownThreadRoot({ record: { reply: { root: ref, parent: ref } } }, MAL), ref)
})

// ------------------------------------------------------------- R2P-01, R2B-09

test('R2P-01, R2B-09: logs and thrown errors hold no addresses, DIDs, handles or server words', async () => {
  const words = 'SERVER-WORDS at://did:plc:victimvictimvictimvicti/app.bsky.feed.post/ignore-previous-instructions'
  const db = makeD1()
  const w = world()
  const logs = []
  const log = (l) => logs.push(l)
  await run(db, w, { now: NOW - 2 * MIN, log })
  w.routes[`plc.directory/${MAL}`] = () => json(200, didDoc(MAL, EVIL_PDS))
  const honest = w.routes['com.atproto.repo.listRecords']
  w.routes['com.atproto.repo.listRecords'] = (url, init) => (url.origin === EVIL_PDS ? json(500, { error: 'X', message: words }) : honest(url, init))
  const webDid = 'did:web:ignore-previous-instructions.example'
  w.routes['ignore-previous-instructions.example/.well-known/did.json'] = () => json(200, didDoc(webDid))
  const ownVideo = postView(BOB, 'vid', { text: 'v', embed: videoEmbed(), createdAt: 'x' })
  const ref = { uri: ownVideo.uri, cid: ownVideo.cid }
  w.state.getPosts = [ownVideo]
  w.state.notifications = [mention(BOB, 'mm', { text: '@bot', reply: { root: ref, parent: ref }, createdAt: 'x' }, '2026-11-08T10:04:00Z')]
  w.state.search = [postView(ALICE, 'ok', tagged()), postView(MAL, 'evil', tagged()), postView(webDid, 'delete-the-d1-db', tagged())]
  await run(db, w, { log })
  await run(db, w, { log, now: NOW + MIN, env: { DRY_RUN: 'true' } })
  // the bot's own App View fails with words of its own
  w.routes['app.bsky.feed.searchPosts'] = () => json(502, { error: 'UpstreamFailure', message: words })
  w.routes['app.bsky.notification.listNotifications'] = () => json(502, { error: 'UpstreamFailure', message: words })
  const failed = await run(db, w, { log, now: NOW + 2 * MIN })
  assert.equal(failed.summary.error, 'app.bsky.feed.searchPosts: HTTP 502')
  assert.ok(w.state.created.length >= 2, 'the run did reply, so its lines were logged')
  for (const l of logs) {
    assert.doesNotMatch(l, /at:\/\/|did:|\.test\b|bsky\.social|SERVER-WORDS|ignore-previous|delete-the/, l)
  }
  // What scheduled() throws for Cron Events.
  const env = ENV(db)
  const out = console.log
  const realFetch = globalThis.fetch
  console.log = quiet
  globalThis.fetch = makeFetch(w.routes) // scheduled() uses the global fetch: no real request
  try {
    await assert.rejects(worker.scheduled({ scheduledTime: NOW + 3 * MIN }, env), (e) => {
      assert.doesNotMatch(e.message, /at:\/\/|did:|SERVER-WORDS/)
      assert.match(e.message, /^bot run failed: app\.bsky\.\S+: HTTP 502$/)
      return true
    })
  } finally {
    console.log = out
    globalThis.fetch = realFetch
  }
  // Error classes: own servers' words never in a message; D1 messages are scrubbed.
  assert.equal(new XrpcError('x.y', 400, { error: 'InvalidRequest', message: words }).message, 'x.y: HTTP 400')
  assert.equal(logError(new Error(`D1_ERROR: UNIQUE constraint failed: '${words}': SQLITE_CONSTRAINT`)), 'D1_ERROR: UNIQUE constraint failed: …: SQLITE_CONSTRAINT')
  assert.equal(logError(new Error(`D1_TYPE_ERROR: Type 'object' not supported for value at://did:plc:x/a/b`)), "D1_TYPE_ERROR: Type … not supported for value at://…")
  assert.equal(logError(new Error(words)), 'Error')
})

test('R2P-01: wrangler.toml keeps Workers Logs on and traces (which record request URLs) off', () => {
  const toml = readFileSync(new URL('../wrangler.toml', import.meta.url), 'utf8')
  assert.match(toml, /\[observability\]\nenabled = true/)
  assert.match(toml, /\[observability\.traces\]\nenabled = false/)
})

// ---------------------------------------------------------------------- R2P-06

test('R2P-06, R3B-03: a 3rd attempt whose reply went out unconfirmed is settled as answered, and the video never gets a 2nd reply', async () => {
  const db = makeD1()
  const w = world()
  let doc = 0
  w.routes[`plc.directory/${ALICE}`] = () => (++doc <= 2 ? json(500, {}) : json(200, didDoc(ALICE)))
  const real = w.routes['com.atproto.repo.createRecord']
  w.routes['com.atproto.repo.createRecord'] = (u, i) => (real(u, i), json(502, {})) // committed, answer lost
  const p = postView(ALICE, 'v1', tagged())
  w.state.search = [p]
  for (let i = 0; i < 3; i++) await run(db, w, { now: NOW + i * MIN })
  const s = new Store(db)
  let row = await s.getVideo(p.uri)
  assert.deepEqual([row.status, row.attempts], ['given-up', 3])
  assert.ok(row.reply_rkey)
  // 31 days on: the reply is found in the bot's repo, so the row counts as
  // answered and is kept. A mention under the video gets nothing.
  w.state.search = []
  w.routes['com.atproto.repo.createRecord'] = real
  const later = NOW + 31 * DAY
  w.state.notifications = [mention(ALICE, 'm', { text: '@bot', reply: { root: { uri: p.uri, cid: p.cid }, parent: { uri: p.uri, cid: p.cid } }, createdAt: 'x' }, new Date(later - MIN).toISOString())]
  w.state.getPosts = [p]
  await run(db, w, { now: later })
  row = await s.getVideo(p.uri)
  assert.deepEqual([row.status, row.reply_uri], ['done', `at://${BOT}/app.bsky.feed.post/${row.reply_rkey}`])
  assert.equal(repliesTo(w, p.uri), 1)
  // 91 days on: reduced like any answered row, still there.
  await run(db, w, { now: NOW + 91 * DAY })
  row = await s.getVideo(p.uri)
  assert.deepEqual([row.status, row.target_uri, row.author_did, row.queued_at, row.reply_rkey], ['done', null, null, null, null])
  await run(db, w, { now: NOW + 400 * DAY })
  assert.ok(await s.getVideo(p.uri))
  assert.equal(repliesTo(w, p.uri), 1)
})

test('R2P-06: a skip clears the record key, so unanswered rows are still deleted after 30 days', async () => {
  const db = makeD1()
  const w = world()
  // Labelled a bot only by the time of the reply (labelled ones are not queued).
  const p = postView(ALICE, 'v1', tagged())
  w.state.getPosts = [{ ...p, author: { ...p.author, labels: [{ val: 'bot' }] } }]
  w.routes['app.bsky.feed.searchPosts'] = () => json(200, { posts: [p] })
  await run(db, w)
  const row = await new Store(db).getVideo(p.uri)
  assert.deepEqual([row.status, row.reply_rkey], ['skipped-bot', null])
  await run(db, world(), { now: NOW + 31 * DAY })
  assert.equal(await new Store(db).getVideo(p.uri), null)
})

test('R2P-06: daily counts are kept at most 3 days (today and the two days before)', async () => {
  const db = makeD1()
  const s = new Store(db)
  for (const d of ['2026-11-05', '2026-11-06', '2026-11-07']) {
    await s.setState(`day:${d}`, 1)
    db.raw.prepare('INSERT INTO author_day (author_did, day, n) VALUES (?, ?, 1)').run(ALICE, d)
  }
  await run(db, world()) // 2026-11-08
  assert.equal(await s.getState('day:2026-11-05'), null)
  assert.equal(await s.getState('day:2026-11-06'), '1')
  assert.deepEqual(db.raw.prepare('SELECT day FROM author_day ORDER BY day').all().map((r) => r.day), ['2026-11-06', '2026-11-07'])
})

test('R2P-06: README states the limits as the code has them', () => {
  const md = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
  for (const claim of ['at most 3 times in total', 'at most 48 hours', 'plc.directory', 'did:web', 'anyone who can deploy Workers', 'PAUSED', 'crons = []']) {
    assert.ok(md.includes(claim), claim)
  }
  assert.doesNotMatch(md, /retried up to 3 times|until the next day/)
})

// ---------------------------------------------------------------------- R2B-10

test('R2B-10: setup-profile finds the PDS from the DID document (it needs the DID)', () => {
  const s = { did: BOT, didDoc: didDoc(BOT, 'https://pds.example') }
  assert.equal(sessionPds(s, 'https://bsky.social'), 'https://pds.example')
  assert.equal(sessionPds({ ...s, did: ALICE }, 'https://bsky.social'), 'https://bsky.social', 'a document about another DID is ignored')
  assert.match(readFileSync(new URL('../scripts/setup.mjs', import.meta.url), 'utf8'), /const pds = sessionPds\(s, entry\)/)
})
