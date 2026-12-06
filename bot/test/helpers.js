// Test doubles: a D1-compatible database on node:sqlite (so the real
// migration and SQL run), and a routing fetch stub.
import { readdirSync, readFileSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'

// `meter`, when set, is called once per query and once per batch (as the Workers
// platform is assumed to count them), so a test can hold a run to a budget.
// `upTo`: apply only the migrations up to this prefix (e.g. '0002').
export function makeD1({ upTo } = {}) {
  const db = new DatabaseSync(':memory:')
  const dir = new URL('../migrations/', import.meta.url)
  const files = readdirSync(dir).filter((f) => f.endsWith('.sql') && (!upTo || f.slice(0, 4) <= upTo)).sort()
  for (const f of files) db.exec(readFileSync(new URL(f, dir), 'utf8'))
  const norm = (args) => args.map((a) => (typeof a === 'boolean' ? Number(a) : a))
  const d1 = {
    raw: db,
    meter: null,
    prepare(sql) {
      const stmt = db.prepare(sql)
      let args = []
      const runSync = () => {
        const r = stmt.run(...args)
        return { success: true, meta: { changes: Number(r.changes) } }
      }
      const api = {
        bind(...a) {
          args = norm(a)
          return api
        },
        async first() {
          d1.meter?.()
          const row = stmt.get(...args)
          return row ? { ...row } : null
        },
        async run() {
          d1.meter?.()
          return runSync()
        },
        async all() {
          d1.meter?.()
          return { results: stmt.all(...args).map((r) => ({ ...r })) }
        },
        runSync,
      }
      return api
    },
    // Like D1: all statements in one transaction, rolled back on error.
    async batch(stmts) {
      d1.meter?.()
      db.exec('BEGIN')
      try {
        const out = stmts.map((s) => s.runSync())
        db.exec('COMMIT')
        return out
      } catch (e) {
        db.exec('ROLLBACK')
        throw e
      }
    },
  }
  return d1
}

export function json(status, body, headers = {}) {
  return new Response(body === undefined ? '' : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })
}

// routes: { 'nsid-or-host-path': (url, init) => Response }. Records calls.
export function makeFetch(routes) {
  const calls = []
  const fn = async (input, init = {}) => {
    const url = new URL(input)
    const key = url.pathname.startsWith('/xrpc/') ? url.pathname.slice(6) : `${url.host}${url.pathname}`
    calls.push({ key, url, init, body: init.body ? JSON.parse(init.body) : undefined })
    const h = routes[key]
    if (!h) return json(404, { error: 'NotFound', message: `no stub for ${key}` })
    return h(url, init)
  }
  fn.calls = calls
  fn.count = (key) => calls.filter((c) => c.key === key).length
  return fn
}

export const BOT = 'did:plc:botbotbotbotbotbotbotbot'
export const ALICE = 'did:plc:aliceaaaaaaaaaaaaaaaaaaa'
export const BOB = 'did:plc:bobbbbbbbbbbbbbbbbbbbbbb'

export const videoEmbed = (cid = 'bafkreivideo') => ({
  $type: 'app.bsky.embed.video',
  video: { $type: 'blob', ref: { $link: cid }, mimeType: 'video/mp4', size: 1000 },
})

export const tagged = (extra = {}) => ({
  $type: 'app.bsky.feed.post',
  text: 'my clip #consentvid',
  facets: [{ index: { byteStart: 8, byteEnd: 19 }, features: [{ $type: 'app.bsky.richtext.facet#tag', tag: 'consentvid' }] }],
  embed: videoEmbed(),
  createdAt: '2026-11-08T10:00:00Z',
  ...extra,
})

export function postView(did, rkey, record, { labels = [], indexedAt = '2026-11-08T10:00:00Z' } = {}) {
  return {
    uri: `at://${did}/app.bsky.feed.post/${rkey}`,
    cid: `bafyrei${rkey}`,
    author: { did, handle: `${rkey}.test`, labels },
    record,
    indexedAt,
  }
}

export const didDoc = (did, pds = 'https://pds.example') => ({
  id: did,
  service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: pds }],
})

// A world with the bot logged in and empty search/notifications/consents.
// getPosts answers from every post the world knows (search hits, mentions and
// state.getPosts); createRecord honours the record key, and getRecord finds it.
export function world(over = {}) {
  const state = { search: [], notifications: [], consents: {}, profiles: {}, getPosts: [], created: [] }
  Object.assign(state, over)
  const known = () => new Map([...state.getPosts, ...state.notifications, ...state.search].map((p) => [p.uri, p]))
  const routes = {
    'com.atproto.server.createSession': () =>
      json(200, { did: BOT, handle: 'consentvid.org', accessJwt: 'A1', refreshJwt: 'R1', didDoc: didDoc(BOT) }),
    'com.atproto.server.refreshSession': () =>
      json(200, { did: BOT, handle: 'consentvid.org', accessJwt: 'A2', refreshJwt: 'R2', didDoc: didDoc(BOT) }),
    'app.bsky.feed.searchPosts': () => json(200, { posts: state.search }),
    'app.bsky.notification.listNotifications': () => json(200, { notifications: state.notifications }),
    'app.bsky.feed.getPosts': (url) => {
      const posts = known()
      return json(200, { posts: url.searchParams.getAll('uris').map((u) => posts.get(u)).filter(Boolean) })
    },
    // The thread above a post, as the App View builds it: each post's parent
    // is the post its record names as parent, up to parentHeight levels.
    'app.bsky.feed.getPostThread': (url) => {
      const posts = known()
      const node = (uri, height) => {
        const p = posts.get(uri)
        if (!p) return { $type: 'app.bsky.feed.defs#notFoundPost', uri, notFound: true }
        const out = { $type: 'app.bsky.feed.defs#threadViewPost', post: p, replies: [] }
        const parent = p.record?.reply?.parent?.uri
        if (parent && height > 0) out.parent = node(parent, height - 1)
        return out
      }
      const uri = url.searchParams.get('uri')
      return posts.has(uri)
        ? json(200, { thread: node(uri, Number(url.searchParams.get('parentHeight') ?? 80)) })
        : json(400, { error: 'NotFound', message: 'Post not found' })
    },
    'app.bsky.actor.getProfile': (url) => json(200, { did: url.searchParams.get('actor'), labels: state.profiles[url.searchParams.get('actor')] || [] }),
    'com.atproto.repo.listRecords': (url) => json(200, { records: state.consents[url.searchParams.get('repo')] || [] }),
    'com.atproto.repo.createRecord': (url, init) => {
      const body = JSON.parse(init.body)
      const n = state.created.push(body)
      const rkey = body.rkey ?? `r${n}`
      return json(200, { uri: `at://${BOT}/app.bsky.feed.post/${rkey}`, cid: `bafyreply${n}` })
    },
    'com.atproto.repo.getRecord': (url) => {
      const rec = state.created.find((c) => c.rkey && c.rkey === url.searchParams.get('rkey'))
      return rec ? json(200, { uri: `at://${BOT}/app.bsky.feed.post/${rec.rkey}`, value: rec.record }) : json(400, { error: 'RecordNotFound', message: 'Could not locate record' })
    },
  }
  for (const d of [ALICE, BOB]) routes[`plc.directory/${d}`] = () => json(200, didDoc(d, 'https://pds.example'))
  return { state, routes }
}

export const TEST_SESSION_KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))

export const ENV = (db, extra = {}) => ({
  DB: db,
  BOT_HANDLE: 'consentvid.org',
  BOT_APP_PASSWORD: 'test-app-password',
  DRY_RUN: 'false',
  APP_URL: 'https://consentvid.org/app/',
  SESSION_KEY: TEST_SESSION_KEY,
  ...extra,
})

export const NOW = Date.parse('2026-11-08T10:05:00Z')
export const quiet = () => {}
