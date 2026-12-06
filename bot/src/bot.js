// One bot run (called every minute by the cron trigger).
//
// 1. Mentions of the bot (listNotifications) and posts tagged #consentvid
//    (searchPosts) since the last run become candidates, but only when they
//    point at a video post by the same author. They are queued in D1 in the
//    same batch that moves the cursors, so none is lost if the run stops later.
// 2. A few queued videos are claimed and answered. Each video gets at most one
//    reply, ever, and none when the author is a labeled bot, blocks the bot or
//    carries a moderation label, the post is reply-gated, sits in someone
//    else's thread or is over 48 hours old, the author already has a
//    ConsentVid record for that post, or a cap is hit.
// 3. DRY_RUN=true logs that it would reply instead of posting. PAUSED=true
//    does only the housekeeping (expiry and the daily prune), and no request.
//
// Budget: on the Workers Free plan a run may make 50 subrequests, and D1
// queries count as well as fetches. The run counts both and takes no further
// video once a whole reply might not fit; the rest wait in the queue. CPU is
// capped at 10 ms a run, so every response from a server someone else runs is
// small and capped (see CONSENT_PAGE_BYTES and DID_DOC_BYTES).
//
// Logs hold counts and fixed error classes only: no post addresses, DIDs,
// handles or words from a server.

import { BotAgent, BotError, RateLimited, resolvePds, TooLarge, xrpc, XrpcError } from './xrpc.js'
import { buildReply, didOfPostUri, hasTag, ownThreadRoot, refusal, TAG, tid, videoOf } from './post.js'
import { sealer } from './seal.js'
import { SCHEMA, Store } from './store.js'

const SEARCH_OVERLAP_MS = 15 * 60_000 // re-search a window: the index can lag
const FIRST_RUN_LOOKBACK_MS = 24 * 3600_000
const MAX_AGE_MS = 48 * 3600_000 // older posts are not answered any more
const LEASE_MS = 14 * 60_000 // longer than any run can take with 15 s timeouts
const MAX_ATTEMPTS = 3
const MENTION_PAGE = 25
const SEARCH_PAGE = 100 // the most searchPosts allows: a flood of tagged posts is read 200 a minute
const MAX_PAGES = 2
const GET_POSTS_MAX = 10 // URIs per getPosts call, to keep the URL short
// Videos one account may have waiting (queued, failed or posting) at a time.
// Two days of its reply cap: the queue window is 48 hours.
const MAX_OPEN_PER_AUTHOR = 10
// The "already contributed?" check reads the author's own PDS: newest records
// first, at most 2 pages of 25, each at most 64 KiB, and it stops at records
// older than the post. A real record is about 1 KB.
const CONSENT_LIMIT = 25
const CONSENT_PAGES = 2
const CONSENT_PAGE_BYTES = 64 << 10
const CLOCK_SLACK_MS = 24 * 3600_000 // a record key's clock may run behind
const VIDEO_V2 = 'org.consentvid.videoV2'
const POST_REF = 'org.consentvid.videoV2#bskyPostRef'

// Subrequests (fetches + D1 queries). The Free plan allows 50 per run.
const BUDGET = 45
// Worst case for one video: the claim (one batch), DID document, consent
// pages, getRecord, createRecord and the D1 batch that records the reply.
const REPLY_COST = 1 + 1 + CONSENT_PAGES + 1 + 1 + 1
// Kept back for one token refresh (3) and the closing D1 batch (1).
const RESERVE = 4

const iso = (ms) => new Date(ms).toISOString()
const intEnv = (v, d) => (Number.isFinite(Number(v)) && Number(v) >= 0 ? Number(v) : d)
const flag = (v, d) => String(v ?? d).toLowerCase() !== 'false'
// One log-safe line: no control characters (so no forged log lines), bounded.
const clip = (s) => String(s).replace(/[\p{Cc}\u2028\u2029]/gu, ' ').slice(0, 300)

// What logs and Cron Events get about a failure: a fixed class, never an
// address, a DID or a server's words. D1's own messages (schema and quota
// errors) are kept, with anything quoted or address-like removed.
export function logError(e) {
  if (e instanceof XrpcError) return `${e.nsid}: HTTP ${e.status}`
  if (e instanceof RateLimited) return `${e.nsid}: rate limited`
  if (e instanceof BotError) return e.message
  if (e?.name && e.name !== 'Error') return e.name // TimeoutError, TypeError, ...
  const m = typeof e?.message === 'string' ? e.message : ''
  if (/^D1_[A-Z_]+:/.test(m)) {
    return clip(m)
      .replace(/'[^']*'|"[^"]*"|`[^`]*`/g, '…')
      .replace(/at:\/\/\S*/gi, 'at://…')
      .replace(/did:\S*/gi, 'did:…')
      .slice(0, 120)
  }
  return 'Error'
}

// What D1 keeps about a failure: a class, never a server's words.
function dbError(e) {
  if (e instanceof XrpcError) return `HTTP ${e.status}`
  if (e instanceof BotError) return e.message
  if (e?.name && e.name !== 'Error') return e.name
  return 'error'
}

// Settings that must be right before the run touches anything.
async function readConfig(env) {
  const missing = ['BOT_HANDLE', 'BOT_APP_PASSWORD', 'SESSION_KEY'].filter((k) => !env[k])
  if (missing.length) return { error: `missing settings: ${missing.join(', ')} (BOT_HANDLE is a var, the others secrets)` }
  const appUrl = env.APP_URL || 'https://consentvid.org/app/'
  const entryway = env.BOT_ENTRYWAY || 'https://bsky.social'
  for (const [name, value] of [['APP_URL', appUrl], ['BOT_ENTRYWAY', entryway]]) {
    if (!URL.canParse(value) || new URL(value).protocol !== 'https:') return { error: `${name} must be an https: URL` }
  }
  try {
    return { appUrl, entryway, sealer: await sealer(env.SESSION_KEY) }
  } catch (e) {
    return { error: e.message }
  }
}

export async function runOnce(env, { fetchFn = fetch, now = Date.now(), log = console.log } = {}) {
  const dryRun = flag(env.DRY_RUN, 'true')
  const halted = flag(env.PAUSED, 'false')
  const summary = { dryRun, queued: 0, candidates: 0, replied: 0, skipped: 0, failed: 0, paused: false }
  const config = await readConfig(env)
  if (config.error) {
    summary.error = config.error
    log(`run: ${JSON.stringify(summary)}`)
    return summary
  }

  const store = new Store(env.DB)
  let fetches = 0
  const counted = (url, init) => {
    fetches++
    return fetchFn(url, init)
  }
  const lease = now + LEASE_MS
  try {
    if (!(await store.takeLease(lease, now))) {
      summary.overlap = true
      log(`run: ${JSON.stringify(summary)} (the previous run is still going)`)
      return summary
    }
  } catch (e) {
    summary.error = logError(e)
    log(`run: ${JSON.stringify(summary)}`)
    return summary
  }

  const ctx = {
    store,
    fetchFn: counted,
    now,
    nowIso: iso(now),
    day: iso(now).slice(0, 10),
    since: iso(now - MAX_AGE_MS), // the queue window
    dryRun,
    appUrl: config.appUrl,
    log,
    summary,
    left: () => BUDGET - fetches - store.queries,
    closing: [], // D1 writes for the batch that ends the run
    limits: {
      run: intEnv(env.MAX_PER_RUN, 4),
      day: intEnv(env.MAX_PER_DAY, 300),
      author: intEnv(env.MAX_PER_AUTHOR_PER_DAY, 5),
      tries: intEnv(env.MAX_TRIES_PER_AUTHOR_PER_DAY, 10),
    },
  }
  try {
    ctx.state = await store.loadState([
      'schema', 'paused_until', 'notif_seen', 'notif_cursor', 'notif_top',
      'search_at', 'search_cursor', 'search_since', 'search_until', `day:${ctx.day}`, 'pruned',
    ])
    // Before anything else: on another schema this code could not record what
    // it does, so it does nothing (deploy first, then migrate).
    if (ctx.state.schema !== SCHEMA) throw new BotError('database schema is not up to date: run npm run migrate')
    // Housekeeping runs whatever else happens, also while paused.
    ctx.closing.push(store.expireStmt(ctx.since))
    if (ctx.state.pruned !== ctx.day) ctx.closing.push(...store.pruneStmts(now), store.setStateStmt('pruned', ctx.day))
    const pausedUntil = Number(ctx.state.paused_until || 0)
    if (halted) {
      summary.paused = true
      log('paused by the PAUSED setting: housekeeping only')
    } else if (pausedUntil > now) {
      summary.paused = true
      log(`paused by rate limit until ${iso(pausedUntil)}`)
    } else {
      ctx.agent = new BotAgent({ env, entryway: config.entryway, sealer: config.sealer, store, fetchFn: counted, now })
      await ctx.agent.ensure()
      await collect(ctx)
      await handle(ctx)
    }
  } catch (e) {
    if (e instanceof RateLimited) {
      ctx.closing.push(store.setStateStmt('paused_until', e.resetAt))
      summary.paused = true
      log(`rate limited (${e.nsid}) until ${iso(e.resetAt)}`)
    } else {
      summary.error = logError(e)
      log(`run failed: ${summary.error}`)
    }
  }
  try {
    await store.batch([...ctx.closing, store.releaseLeaseStmt(lease)])
  } catch (e) {
    summary.error ??= `closing writes failed: ${logError(e)}`
  }
  summary.subrequests = BUDGET - ctx.left()
  log(`run: ${JSON.stringify(summary)}`)
  return summary
}

// Find new candidates and queue them; the cursors move in the same batch.
// A failing source does not hold up the other one (a rate limit stops both).
async function collect(ctx) {
  const { store, nowIso, dryRun, summary, log } = ctx
  const found = []
  const writes = {}
  for (const source of [fromMentions, fromSearch]) {
    try {
      const r = await source(ctx)
      found.push(...r.found)
      Object.assign(writes, r.writes)
    } catch (e) {
      if (e instanceof RateLimited) throw e
      summary.error = logError(e)
      log(`${source.name} failed: ${summary.error}`)
    }
  }
  const seen = new Set()
  const fresh = found.filter((c) => !seen.has(c.video) && seen.add(c.video))
  summary.queued = fresh.length
  await store.batch([
    ...fresh.map((c) => store.enqueueStmt(c, nowIso, !dryRun, MAX_OPEN_PER_AUTHOR)),
    ...Object.entries(writes).map(([k, v]) => store.setStateStmt(k, v)),
  ])
}

const posts = (r) => (Array.isArray(r?.posts) ? r.posts : [])

// Candidate: { video: at-uri of the video post, target: at-uri of the post to answer, author: DID }
async function fromMentions(ctx) {
  const { agent, state, now, log } = ctx
  // Nothing older than 48 hours is answered, so nothing older is read (after a pause, say).
  const seenAt = Math.max(Date.parse(state.notif_seen) || now - FIRST_RUN_LOOKBACK_MS, now - MAX_AGE_MS)
  // A catch-up that did not reach notif_seen last run continues from its cursor.
  let cursor = state.notif_cursor || undefined
  let top = Number(state.notif_top) || seenAt // newest mention of this catch-up
  let caughtUp = false
  const fresh = []
  for (let page = 0; page < MAX_PAGES && !caughtUp; page++) {
    const r = await agent.call('app.bsky.notification.listNotifications', {
      params: { reasons: ['mention'], limit: MENTION_PAGE, cursor },
      appview: true,
    })
    const items = Array.isArray(r?.notifications) ? r.notifications : []
    const newer = items.filter((n) => Date.parse(n?.indexedAt) > seenAt)
    for (const n of newer) top = Math.max(top, Date.parse(n.indexedAt))
    fresh.push(...newer)
    cursor = typeof r?.cursor === 'string' ? r.cursor : undefined
    caughtUp = !cursor || newer.length < items.length || items.length === 0
  }
  // Never past now: a time in the future would hide every mention until then.
  top = Math.min(top, now)
  const writes = caughtUp
    ? { notif_seen: iso(top), notif_cursor: '', notif_top: '' }
    : { notif_cursor: cursor, notif_top: top }

  const found = []
  const parents = new Map() // video post uri -> mentions under it
  for (const n of fresh) {
    const did = n.author?.did
    if (n.reason !== 'mention' || did === agent.did || didOfPostUri(n.uri) !== did) continue
    if (videoOf(n.record)) {
      found.push({ video: n.uri, target: n.uri, author: did })
      continue
    }
    // "@bot" in a reply under the author's own video post: link that post.
    for (const ref of [n.record?.reply?.parent, n.record?.reply?.root]) {
      if (didOfPostUri(ref?.uri) === did) {
        if (!parents.has(ref.uri)) parents.set(ref.uri, [])
        parents.get(ref.uri).push(n)
        break
      }
    }
  }
  const uris = [...parents.keys()]
  for (let i = 0; i < uris.length; i += GET_POSTS_MAX) {
    let r
    try {
      r = await agent.call('app.bsky.feed.getPosts', { params: { uris: uris.slice(i, i + GET_POSTS_MAX) }, appview: true })
    } catch (e) {
      if (e instanceof RateLimited) throw e
      log(`getPosts for mentions failed: ${logError(e)}`)
      continue
    }
    for (const p of posts(r)) {
      if (!videoOf(p?.record)) continue
      for (const n of parents.get(p.uri) || []) {
        if (p.author?.did === n.author.did) found.push({ video: p.uri, target: n.uri, author: n.author.did })
      }
    }
  }
  return { found, writes }
}

// Tagged posts, newest first, in a window [since, until) that is fixed for a
// whole catch-up, so posts arriving meanwhile cannot push older ones out of
// reach. Each new window starts 15 minutes before the previous one ended (the
// index can lag), and never more than 48 hours back.
async function fromSearch(ctx) {
  const { agent, state, now } = ctx
  // A catch-up that hit the page cap last run continues from its cursor.
  const resume = state.search_cursor || undefined
  const last = Number(state.search_at) || now - FIRST_RUN_LOOKBACK_MS
  const since = resume ? state.search_since : iso(Math.max(last - SEARCH_OVERLAP_MS, now - MAX_AGE_MS))
  const until = resume ? Number(state.search_until) || now : now
  let cursor = resume
  let caughtUp = false
  const found = []
  for (let page = 0; page < MAX_PAGES && !caughtUp; page++) {
    const r = await agent.call('app.bsky.feed.searchPosts', {
      params: { q: `#${TAG}`, tag: [TAG], sort: 'latest', since, until: iso(until), limit: SEARCH_PAGE, cursor },
      appview: true,
    })
    for (const p of posts(r)) {
      const did = p?.author?.did
      if (did === agent.did || didOfPostUri(p?.uri) !== did) continue
      if (videoOf(p.record) && hasTag(p.record)) found.push({ video: p.uri, target: p.uri, author: did })
    }
    cursor = typeof r?.cursor === 'string' ? r.cursor : undefined
    // A short page is not the end: the App View drops hidden posts from a page.
    caughtUp = !cursor || posts(r).length === 0
  }
  const writes = caughtUp
    ? { search_at: until, search_cursor: '', search_since: '', search_until: '' }
    : { search_cursor: cursor, search_since: since, search_until: until }
  return { found, writes }
}

// Fresh views of these posts, by URI (labels, blocks, reply gate and thread
// may have changed since the post was queued).
async function postViews(agent, uris) {
  const views = new Map()
  for (let i = 0; i < uris.length; i += GET_POSTS_MAX) {
    const r = await agent.call('app.bsky.feed.getPosts', { params: { uris: uris.slice(i, i + GET_POSTS_MAX) }, appview: true })
    for (const p of posts(r)) if (typeof p?.uri === 'string') views.set(p.uri, p)
  }
  return views
}

// The check could not be finished within its bounds: the video is skipped
// for good rather than answered unchecked.
class Unchecked extends BotError {}

// Whether the author already contributed this video post through ConsentVid:
// an org.consentvid.videoV2 record whose #bskyPostRef points at it. Only
// records created since the post can, so the newest are read first and
// reading stops at one older than the post (record keys are times). Every
// page is small and capped; whatever does not fit is Unchecked.
async function alreadyContributed(fetchFn, did, videoUri, postedAt) {
  let pds
  try {
    pds = await resolvePds(fetchFn, did)
  } catch (e) {
    if (e instanceof TooLarge) throw new Unchecked('DID document too large')
    throw e
  }
  if (!pds) throw new BotError('no usable PDS in the DID document')
  const oldest = Number.isFinite(postedAt) ? tid(Math.max(0, postedAt - CLOCK_SLACK_MS) * 1000, 0) : ''
  let cursor
  for (let page = 0; page < CONSENT_PAGES; page++) {
    let r
    try {
      r = await xrpc(fetchFn, pds, 'com.atproto.repo.listRecords', {
        params: { repo: did, collection: VIDEO_V2, limit: CONSENT_LIMIT, cursor },
        foreign: true, // the author's server: its 429 fails this video, it does not pause the bot
        maxBytes: CONSENT_PAGE_BYTES,
      })
    } catch (e) {
      if (e instanceof TooLarge) throw new Unchecked('consent check: page too large')
      throw e
    }
    const records = Array.isArray(r?.records) ? r.records : []
    if (records.length > CONSENT_LIMIT) throw new Unchecked('consent check: too many records')
    let last = null
    for (const rec of records) {
      const s = rec?.value?.storage
      if (s?.$type === POST_REF && s.post?.uri === videoUri) return true
      if (typeof rec?.uri === 'string') last = rec.uri.slice(rec.uri.lastIndexOf('/') + 1)
    }
    cursor = typeof r?.cursor === 'string' ? r.cursor : undefined
    if (!cursor || records.length < CONSENT_LIMIT || (last !== null && last < oldest)) return false
  }
  throw new Unchecked('consent check: too many recent records')
}

// Whether the bot's reply with this record key is already in its repo.
async function replyExists(agent, rkey) {
  try {
    await agent.call('com.atproto.repo.getRecord', { params: { repo: agent.did, collection: 'app.bsky.feed.post', rkey } })
    return true
  } catch (e) {
    if (e instanceof XrpcError && (e.status === 404 || (e.status === 400 && e.error === 'RecordNotFound'))) return false
    throw e
  }
}

async function handle(ctx) {
  const { agent, store, now, nowIso, day, since, dryRun, limits, log, summary, left, closing, state } = ctx
  const room = Math.min(limits.run, limits.day - Number(state[`day:${day}`] || 0))
  // The queue read and one getPosts, then at least one whole reply.
  if (room <= 0 || left() < 2 + REPLY_COST + RESERVE) return
  const staleBefore = iso(now - LEASE_MS)
  const rows = await store.queue({
    day,
    authorCap: limits.author,
    triesCap: limits.tries,
    maxAttempts: MAX_ATTEMPTS,
    since,
    staleBefore,
    dryRun,
    limit: room * 3,
  })
  // The per-author caps also hold among this run's videos.
  const perAuthor = new Map()
  const picked = []
  for (const row of rows) {
    const k = perAuthor.get(row.author_did) ?? 0
    if (picked.length >= room || row.author_n + k >= limits.author || row.author_tries + k >= limits.tries) continue
    perAuthor.set(row.author_did, k + 1)
    picked.push(row)
  }
  if (!picked.length) return

  let views
  try {
    views = await postViews(agent, [...new Set(picked.flatMap((r) => [r.target_uri, r.video_uri]))])
  } catch (e) {
    if (e instanceof RateLimited) throw e
    for (const r of picked) {
      closing.push(store.setStatusStmt(r.video_uri, r.attempts + 1 >= MAX_ATTEMPTS ? 'given-up' : 'failed', dbError(e), nowIso, { spend: true }))
    }
    summary.failed += picked.length
    log(`getPosts failed: ${logError(e)}`)
    return
  }

  const clock = crypto.getRandomValues(new Uint16Array(1))[0]
  for (const [i, row] of picked.entries()) {
    // Out of subrequests for this run: the rest wait in the queue, untouched.
    if (left() < REPLY_COST + RESERVE) break
    row.rkey = dryRun ? null : row.reply_rkey || tid(Math.floor(now) * 1000 + i, clock)
    if (!(await store.claim(row, { rkey: row.rkey, now: nowIso, day, staleBefore, maxAttempts: MAX_ATTEMPTS }))) continue
    summary.candidates++
    // Whether this attempt knows that no reply is out under the row's record
    // key: true when no earlier attempt chose one, or once getRecord says so.
    row.noReply = !row.reply_rkey
    try {
      const status = await answer(row, views, ctx)
      if (status === 'done') summary.replied++
      else {
        closing.push(store.setStatusStmt(row.video_uri, status, null, nowIso, { noReply: row.noReply }))
        if (status === 'dry-run') summary.replied++
        else summary.skipped++
      }
    } catch (e) {
      if (e instanceof RateLimited) {
        // Not this video's fault: keep it without spending an attempt.
        closing.push(...store.rateLimitedStmts(row, day, nowIso))
        throw e
      }
      const status = row.attempts + 1 >= MAX_ATTEMPTS ? 'given-up' : 'failed'
      closing.push(store.setStatusStmt(row.video_uri, status, dbError(e), nowIso, { noReply: row.noReply }))
      summary.failed++
      log(`a video failed: ${logError(e)}`)
    }
  }
}

// One claimed video. Returns 'done' (reply posted and recorded), 'dry-run' or a
// 'skipped-…' status; throws on failure (the attempt is already spent).
async function answer(row, views, ctx) {
  const { agent, store, fetchFn, now, nowIso, day, dryRun, appUrl, log, summary } = ctx
  const author = row.author_did
  const target = views.get(row.target_uri)
  const video = views.get(row.video_uri)
  if (!target || !video) throw new BotError('post not found')

  // A retry whose reply may already be out (the answer to createRecord was
  // lost): look for it under the record key chosen before posting.
  if (!dryRun && row.reply_rkey) {
    if (await replyExists(agent, row.reply_rkey)) {
      const replyUri = `at://${agent.did}/app.bsky.feed.post/${row.reply_rkey}`
      await store.done({ videoUri: row.video_uri, replyUri, author, day, now: nowIso })
      summary.recovered = (summary.recovered || 0) + 1
      return 'done'
    }
    row.noReply = true
  }

  if (video.author?.did !== author || target.author?.did !== author || !videoOf(video.record)) return 'skipped-invalid'
  const refused = refusal(target, video)
  if (refused) return refused
  if (!(Date.parse(target.indexedAt) > now - MAX_AGE_MS)) return 'skipped-old'
  const root = ownThreadRoot(target, author)
  if (!root) return 'skipped-thread'
  const postedAt = Math.min(Date.parse(video.indexedAt), Date.parse(video.record?.createdAt) || Infinity)
  try {
    if (await alreadyContributed(fetchFn, author, row.video_uri, postedAt)) return 'skipped-consented'
  } catch (e) {
    if (e instanceof Unchecked) return 'skipped-unchecked'
    throw e
  }

  const reply = buildReply(appUrl, row.video_uri)
  if (dryRun) {
    log('DRY_RUN: would post one reply')
    return 'dry-run'
  }
  row.noReply = false // from here on, the reply may be out
  const r = await agent.call('com.atproto.repo.createRecord', {
    body: {
      repo: agent.did,
      collection: 'app.bsky.feed.post',
      rkey: row.rkey,
      record: {
        $type: 'app.bsky.feed.post',
        text: reply.text,
        facets: reply.facets,
        langs: ['en'],
        reply: { root, parent: { uri: target.uri, cid: target.cid } },
        createdAt: nowIso,
      },
    },
  })
  const replyUri = typeof r?.uri === 'string' ? r.uri : `at://${agent.did}/app.bsky.feed.post/${row.rkey}`
  await store.done({ videoUri: row.video_uri, replyUri, author, day, now: nowIso })
  return 'done'
}
