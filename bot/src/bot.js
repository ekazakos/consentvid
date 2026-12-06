// One bot run (called every minute by the cron trigger).
//
// 1. Mentions of the bot (listNotifications) and posts tagged #consentvid
//    (searchPosts) since the last run become candidates, but only when they
//    point at a video post by the same author who is not labelled a bot. They
//    are queued in D1 in the same batch that moves the cursors, so none is
//    lost if the run stops later.
// 2. A few queued videos are claimed and answered. Each video gets at most one
//    reply, ever, and none when the author is a labeled bot, blocks the bot or
//    carries a moderation label, the post is reply-gated, sits in someone
//    else's thread (every post above it, up to the thread's first, must be
//    the author's) or is over 48 hours old, the author already has a
//    ConsentVid record for that post, or a cap is hit.
// 3. DRY_RUN=true logs that it would reply instead of posting. PAUSED=true
//    does only the housekeeping (expiry and the daily prune), and no request.
// 4. Videos whose reply may be out but was never confirmed are looked up in
//    the bot's own repo, a day after the last attempt, so that the unanswered
//    ones can be deleted like any other unanswered video (settle()).
//
// Budget: on the Workers Free plan a run may make 50 subrequests, and D1
// queries count as well as fetches. The run counts both and takes no further
// video once a whole reply might not fit; the rest wait in the queue. CPU is
// capped at 10 ms a run, so every response from a server someone else runs is
// small and capped (see CONSENT_PAGE_BYTES and DID_DOC_BYTES), and so are the
// App View's answers, which carry records strangers wrote: each at most
// APPVIEW_BYTES, and RUN_BYTES in all per run.
//
// Logs hold counts and fixed error classes only: no post addresses, DIDs,
// handles or words from a server.

import { APPVIEW_BYTES, BotAgent, BotError, BudgetSpent, MAX_PAUSE_MS, RateLimited, resolvePds, TooLarge, xrpc, XrpcError } from './xrpc.js'
import { buildReply, didOfPostUri, hasTag, isBotAuthor, ownThreadRoot, refusal, TAG, tid, videoOf } from './post.js'
import { sealer } from './seal.js'
import { SCHEMA, Store } from './store.js'

const SEARCH_OVERLAP_MS = 15 * 60_000 // re-search a window: the index can lag
const FIRST_RUN_LOOKBACK_MS = 24 * 3600_000
const MAX_AGE_MS = 48 * 3600_000 // older posts are not answered any more
const LEASE_MS = 14 * 60_000 // longer than any run can take with 15 s timeouts
const MAX_ATTEMPTS = 3
// Page sizes, largest first. A page over APPVIEW_BYTES is asked for again at
// the next size, which then holds until that catch-up is done; one post alone
// over the cap is stepped past (fromMentions, fromSearch). 100 is the most
// searchPosts allows: a flood of tagged posts is read 200 a minute. Mention
// pages are 10 so that the parent posts of one page fit in one getPosts call.
const MENTION_PAGES = [10, 5, 1]
const SEARCH_PAGES = [100, 20, 5, 1]
const MAX_PAGES = 2 // pages read per source per run at full size
const SOURCE_CALLS = 4 // calls per source per run (smaller pages may use them all)
const pageIndex = (v, sizes) => Math.min(Math.max(Math.trunc(Number(v)) || 0, 0), sizes.length - 1)
const GET_POSTS_MAX = 10 // URIs per getPosts call, to keep the URL short
// App View bytes parsed per run (decoding and parsing cost about 4.5 ms per
// MiB of facet-heavy posts in Node): at most RUN_BYTES in all. Each source
// and step may start a call only while the run's total stays within its mark,
// so every one of them gets at least one call: mentions (pages and their
// parent posts) up to 2 answers, the search up to 3, the fresh views before
// replying up to 4, the threads the rest.
const RUN_BYTES = 5 * APPVIEW_BYTES
const MENTION_BYTES = 2 * APPVIEW_BYTES
const SEARCH_BYTES = 3 * APPVIEW_BYTES
const VIEWS_BYTES = 4 * APPVIEW_BYTES
// A thread above a reply, from getPostThread: posts above it read at most,
// and the size cap of that answer.
const THREAD_HEIGHT = 10
const THREAD_BYTES = 64 << 10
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
// One video: the claim (one batch), DID document, consent pages, createRecord
// and the D1 batch that records the reply; plus getRecord on a retry whose
// reply may be out, and getPostThread when the post answered is a reply
// (replyCost). REPLY_COST is the worst case.
const BASE_COST = 1 + 1 + CONSENT_PAGES + 1 + 1
const REPLY_COST = BASE_COST + 2
// Kept back for one token refresh (3) and the closing D1 batch (1).
const RESERVE = 4
// Unconfirmed replies (settle): looked up a day after the last attempt, at
// most this many per run, and the table is scanned for them at most hourly
// until a scan finds them all.
const SETTLE_AFTER_MS = 24 * 3600_000
const SETTLE_MAX = 10
const SETTLE_EVERY_MS = 3600_000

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
      'notif_page', 'search_at', 'search_cursor', 'search_since', 'search_until', 'search_upto', 'search_edge', 'search_skip', 'search_page',
      `day:${ctx.day}`, 'pruned', 'settled', 'settle_at',
    ])
    // Before anything else: on another schema this code could not record what
    // it does, so it does nothing (deploy first, then migrate).
    if (ctx.state.schema !== SCHEMA) throw new BotError('database schema is not up to date: run npm run migrate')
    // Housekeeping runs whatever else happens, also while paused.
    ctx.closing.push(store.expireStmt(ctx.since))
    if (ctx.state.pruned !== ctx.day) ctx.closing.push(...store.pruneStmts(now), store.setStateStmt('pruned', ctx.day))
    // A pause is never longer than an hour, whatever D1 holds (an older
    // version stored a server's reset time as it came): a later time is
    // written back as an hour from now, so it ends.
    let pausedUntil = Number(ctx.state.paused_until) || 0
    if (pausedUntil > now + MAX_PAUSE_MS) {
      pausedUntil = now + MAX_PAUSE_MS
      ctx.closing.push(store.setStateStmt('paused_until', pausedUntil))
    }
    if (halted) {
      summary.paused = true
      log('paused by the PAUSED setting: housekeeping only')
    } else if (pausedUntil > now) {
      summary.paused = true
      log(`paused by rate limit until ${iso(pausedUntil)}`)
    } else {
      ctx.agent = new BotAgent({ env, entryway: config.entryway, sealer: config.sealer, store, fetchFn: counted, now, budget: RUN_BYTES })
      await ctx.agent.ensure()
      await collect(ctx)
      await handle(ctx)
      await settle(ctx)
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
  if (ctx.agent) summary.appviewKiB = Math.ceil(ctx.agent.bytes / 1024)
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
  // Only the read positions that changed are written ('' and absent are the same).
  const changed = Object.entries(writes).filter(([k, v]) => String(v) !== String(ctx.state[k] ?? ''))
  await store.batch([
    ...fresh.map((c) => store.enqueueStmt(c, nowIso, !dryRun, MAX_OPEN_PER_AUTHOR)),
    ...changed.map(([k, v]) => store.setStateStmt(k, v)),
  ])
}

const posts = (r) => (Array.isArray(r?.posts) ? r.posts : [])

// Whether a source may start another App View call: the run's total stays
// within `mark` even if the answer is as large as allowed.
const fits = (agent, mark, cap = APPVIEW_BYTES) => agent.bytes + cap <= mark

// Candidate: { video: at-uri of the video post, target: at-uri of the post to answer, author: DID }
//
// Mentions come newest first, at most two pages a run. A catch-up that did not
// reach notif_seen continues from its cursor next run. The parent posts of a
// page are looked up right after it; a page whose parents no longer fit in the
// run's bytes is left for the next run, unread. A mention that is over the
// size cap on its own cannot be read or stepped over (the cursor comes only
// with a page), so the catch-up ends there: the mentions behind it, older
// ones, are given up.
async function fromMentions(ctx) {
  const { agent, state, now, log, summary } = ctx
  // Nothing older than 48 hours is answered, so nothing older is read (after a pause, say).
  const seenAt = Math.max(Date.parse(state.notif_seen) || now - FIRST_RUN_LOOKBACK_MS, now - MAX_AGE_MS)
  // Where the catch-up stands; it moves only past pages that were fully handled.
  let at = { cursor: state.notif_cursor || undefined, top: Number(state.notif_top) || seenAt, caughtUp: false }
  const found = []
  let size = at.cursor ? pageIndex(state.notif_page, MENTION_PAGES) : 0
  for (let calls = 0, pages = 0; calls < SOURCE_CALLS && (pages < MAX_PAGES || size > 0) && !at.caughtUp; calls++) {
    if (!fits(agent, MENTION_BYTES)) break
    let r
    try {
      r = await agent.call('app.bsky.notification.listNotifications', {
        params: { reasons: ['mention'], limit: MENTION_PAGES[size], cursor: at.cursor },
        appview: true,
      })
    } catch (e) {
      if (!(e instanceof TooLarge)) throw e
      if (size < MENTION_PAGES.length - 1) {
        size++
        continue
      }
      summary.oversized = (summary.oversized || 0) + 1
      log('listNotifications: a mention over the size cap ends this catch-up')
      at = { ...at, caughtUp: true }
      break
    }
    pages++
    const items = Array.isArray(r?.notifications) ? r.notifications : []
    const newer = items.filter((n) => Date.parse(n?.indexedAt) > seenAt)
    const page = await mentionCandidates(ctx, newer)
    if (!page) break // its parents did not fit: read again next run
    found.push(...page)
    let top = at.top
    for (const n of newer) top = Math.max(top, Date.parse(n.indexedAt))
    const cursor = typeof r?.cursor === 'string' ? r.cursor : undefined
    at = { cursor, top, caughtUp: !cursor || newer.length < items.length || items.length === 0 }
  }
  // Never past now: a time in the future would hide every mention until then.
  const top = Math.min(at.top, now)
  let writes = {}
  if (at.caughtUp) writes = { notif_seen: iso(top), notif_cursor: '', notif_top: '', notif_page: '' }
  else if (at.cursor) writes = { notif_cursor: at.cursor, notif_top: top, notif_page: size || '' }
  return { found, writes }
}

// The candidates in one page of mentions, or null when the parent posts it
// needs cannot be looked up within the run's App View bytes.
async function mentionCandidates(ctx, mentions) {
  const { agent, log } = ctx
  const found = []
  const parents = new Map() // video post uri -> mentions under it
  for (const n of mentions) {
    const did = n.author?.did
    if (n.reason !== 'mention' || did === agent.did || didOfPostUri(n.uri) !== did || isBotAuthor(n.author)) continue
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
    if (!fits(agent, MENTION_BYTES)) return null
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
  return found
}

// Tagged posts, newest first, in a window [since, until) that is fixed for a
// whole catch-up, so posts arriving meanwhile cannot push older ones out of
// reach. Each new window starts 15 minutes before the previous one ended (the
// index can lag), and never more than 48 hours back.
//
// A post that is over the size cap on its own is stepped past by time: it is
// the next post at or before `edge` (the oldest time read so far in this
// window), so the search goes on below edge - skip, without a cursor, and the
// skip doubles each time it does not reach far enough (1 s, 2 s, 4 s, ...).
// The upper end moves down every time, so the window always gets read to its
// start; what lies between the big post and the new upper end is lost (at
// most about as long a stretch as the bot had to step over).
async function fromSearch(ctx) {
  const { agent, state, now, log, summary } = ctx
  // A catch-up that stopped early last run continues where it was.
  const resume = Boolean(state.search_until && state.search_since)
  const last = Number(state.search_at) || now - FIRST_RUN_LOOKBACK_MS
  const since = resume ? state.search_since : iso(Math.max(last - SEARCH_OVERLAP_MS, now - MAX_AGE_MS))
  const until = resume ? Number(state.search_until) || now : now
  const start = Date.parse(since)
  let upto = (resume && Number(state.search_upto)) || until // the `until` the cursor belongs to
  let edge = (resume && Number(state.search_edge)) || upto
  let skip = (resume && Number(state.search_skip)) || 0
  let cursor = (resume && state.search_cursor) || undefined
  let size = skip ? SEARCH_PAGES.length - 1 : resume ? pageIndex(state.search_page, SEARCH_PAGES) : 0
  let caughtUp = upto <= start
  const found = []
  for (let calls = 0, pages = 0; calls < SOURCE_CALLS && (pages < MAX_PAGES || size > 0) && !caughtUp; calls++) {
    if (!fits(agent, SEARCH_BYTES)) break
    let r
    try {
      r = await agent.call('app.bsky.feed.searchPosts', {
        params: { q: `#${TAG}`, tag: [TAG], sort: 'latest', since, until: iso(upto), limit: SEARCH_PAGES[size], cursor },
        appview: true,
      })
    } catch (e) {
      if (!(e instanceof TooLarge)) throw e
      if (size < SEARCH_PAGES.length - 1) {
        size++
        continue
      }
      skip = skip ? skip * 2 : 1000
      upto = Math.min(upto, edge) - skip
      cursor = undefined
      caughtUp = upto <= start
      summary.oversized = (summary.oversized || 0) + 1
      log('searchPosts: a post over the size cap was stepped past')
      continue
    }
    pages++
    const list = posts(r)
    // Past the big post: back to full pages (a smaller size comes back if needed).
    if (skip && list.length) [skip, size] = [0, 0]
    for (const p of list) {
      // The App View's own time: posts come in that order, at or before it.
      const t = Date.parse(p?.indexedAt)
      if (t >= start && t < edge) edge = t
      const did = p?.author?.did
      if (did === agent.did || didOfPostUri(p?.uri) !== did || isBotAuthor(p.author)) continue
      if (videoOf(p.record) && hasTag(p.record)) found.push({ video: p.uri, target: p.uri, author: did })
    }
    cursor = typeof r?.cursor === 'string' ? r.cursor : undefined
    // A short page is not the end: the App View drops hidden posts from a page.
    caughtUp = !cursor || list.length === 0
  }
  const writes = caughtUp
    ? { search_at: until, search_cursor: '', search_since: '', search_until: '', search_upto: '', search_edge: '', search_skip: '', search_page: '' }
    : {
        search_cursor: cursor ?? '',
        search_since: since,
        search_until: until,
        search_upto: upto === until ? '' : upto,
        search_edge: edge === upto ? '' : edge,
        search_skip: skip || '',
        search_page: size || '',
      }
  return { found, writes }
}

// Fresh views of these posts, by URI (labels, blocks, reply gate and thread
// may have changed since the post was queued).
async function postViews(agent, uris) {
  const views = new Map()
  for (let i = 0; i < uris.length; i += GET_POSTS_MAX) {
    if (!fits(agent, VIEWS_BYTES)) throw new BudgetSpent()
    const r = await agent.call('app.bsky.feed.getPosts', { params: { uris: uris.slice(i, i + GET_POSTS_MAX) }, appview: true })
    for (const p of posts(r)) if (typeof p?.uri === 'string') views.set(p.uri, p)
  }
  return views
}

// The root of the thread `target` is in, when every post from `target` up to
// that root is by `author`; else null. A reply's own record names its root
// and parent, but the author chooses those: a video that answers the author's
// reply in a stranger's thread could name one of the author's posts as its
// root. So the real chain of parents is read from the App View, and each post
// in it must be the author's, name the next one as its parent and the same
// root, up to a first post that is the declared root itself. Anything else (a
// post missing, blocked or not shown, a chain longer than THREAD_HEIGHT, an
// answer over its cap) is null: no reply.
async function threadRoot(agent, target, author) {
  const declared = ownThreadRoot(target, author)
  if (!declared || !target.record?.reply) return declared
  let r
  try {
    r = await agent.call('app.bsky.feed.getPostThread', {
      params: { uri: target.uri, depth: 0, parentHeight: THREAD_HEIGHT },
      appview: true,
      maxBytes: THREAD_BYTES,
    })
  } catch (e) {
    if (e instanceof TooLarge) return null
    throw e
  }
  let node = r?.thread
  if (node?.post?.uri !== target.uri) return null
  for (let i = 0; i <= THREAD_HEIGHT; i++) {
    const post = node?.$type === 'app.bsky.feed.defs#threadViewPost' ? node.post : null
    if (post?.author?.did !== author || didOfPostUri(post.uri) !== author) return null
    const reply = post.record?.reply
    if (!reply) return post.uri === declared.uri && post.cid === declared.cid ? declared : null
    if (reply.root?.uri !== declared.uri || reply.parent?.uri !== node.parent?.post?.uri) return null
    node = node.parent
  }
  return null
}

// Subrequests one video may take (see BASE_COST).
function replyCost(row, target, dryRun) {
  return BASE_COST + (!dryRun && row.reply_rkey ? 1 : 0) + (target?.record?.reply ? 1 : 0)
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

  // One getPosts for all of them. If that answer is over its cap, each video
  // is looked up on its own below, so a too-large post fails only its video.
  let views = null
  try {
    views = await postViews(agent, [...new Set(picked.flatMap((r) => [r.target_uri, r.video_uri]))])
  } catch (e) {
    if (e instanceof RateLimited) throw e
    if (e instanceof BudgetSpent) return // nothing spent: they wait for the next run
    if (!(e instanceof TooLarge)) {
      for (const r of picked) {
        closing.push(store.setStatusStmt(r.video_uri, r.attempts + 1 >= MAX_ATTEMPTS ? 'given-up' : 'failed', dbError(e), nowIso, { spend: true }))
      }
      summary.failed += picked.length
      log(`getPosts failed: ${logError(e)}`)
      return
    }
    log('getPosts: answer over the size cap, one video at a time')
  }

  const clock = crypto.getRandomValues(new Uint16Array(1))[0]
  for (const [i, row] of picked.entries()) {
    let rowViews = views
    if (!rowViews) {
      // Out of subrequests or bytes for this run: the rest wait in the queue, untouched.
      if (left() < 1 + REPLY_COST + RESERVE || !fits(agent, VIEWS_BYTES)) break
      try {
        rowViews = await postViews(agent, [row.target_uri, row.video_uri])
      } catch (e) {
        if (e instanceof RateLimited) throw e
        if (e instanceof BudgetSpent) break
        closing.push(store.setStatusStmt(row.video_uri, row.attempts + 1 >= MAX_ATTEMPTS ? 'given-up' : 'failed', dbError(e), nowIso, { spend: true }))
        summary.failed++
        log(`getPosts failed: ${logError(e)}`)
        continue
      }
    }
    const target = rowViews.get(row.target_uri)
    // Out of subrequests, or of bytes for the thread check: the rest wait in the queue, untouched.
    if (left() < replyCost(row, target, dryRun) + RESERVE) break
    if (target?.record?.reply && !fits(agent, RUN_BYTES, THREAD_BYTES)) break
    row.rkey = dryRun ? null : row.reply_rkey || tid(Math.floor(now) * 1000 + i, clock)
    if (!(await store.claim(row, { rkey: row.rkey, now: nowIso, day, staleBefore, maxAttempts: MAX_ATTEMPTS }))) continue
    summary.candidates++
    // Whether this attempt knows that no reply is out under the row's record
    // key: true when no earlier attempt chose one, or once getRecord says so.
    row.noReply = !row.reply_rkey
    try {
      const status = await answer(row, rowViews, ctx)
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
  const root = await threadRoot(agent, target, author)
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

// Videos whose reply may be out but was never confirmed: a final row (it is
// never tried again) that still holds the record key of an attempt whose
// createRecord failed or whose run died. A day after the last attempt the bot
// looks that key up in its own repo. Found: the row counts as answered (and is
// reduced after 90 days like any answered one). Not found: the key is cleared,
// so the row is deleted 30 days after the last attempt like any unanswered
// one, at once if that is past. The table is scanned at most hourly, and only
// until a scan finds them all for the day.
async function settle(ctx) {
  const { agent, store, state, now, day, left, closing, summary, log } = ctx
  if (state.settled === day || now - Number(state.settle_at || 0) < SETTLE_EVERY_MS) return
  if (left() < 2 + RESERVE) return
  const rows = await store.unsettled(iso(now - SETTLE_AFTER_MS), SETTLE_MAX)
  closing.push(store.setStateStmt('settle_at', now))
  let all = rows.length < SETTLE_MAX
  const deleteBefore = iso(now - 30 * 24 * 3600_000)
  for (const row of rows) {
    if (left() < 1 + RESERVE) {
      all = false
      break
    }
    try {
      const found = await replyExists(agent, row.reply_rkey)
      const replyUri = found ? `at://${agent.did}/app.bsky.feed.post/${row.reply_rkey}` : null
      closing.push(...store.settleStmts(row.video_uri, row.reply_rkey, replyUri, deleteBefore))
      summary.settled = (summary.settled || 0) + 1
    } catch (e) {
      if (e instanceof RateLimited) throw e
      all = false
      log(`settling a reply failed: ${logError(e)}`)
    }
  }
  if (all) closing.push(store.setStateStmt('settled', day))
}
