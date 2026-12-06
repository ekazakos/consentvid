// Minimal XRPC client: plain fetch, a cached session with refresh, and
// rate-limit awareness. No SDK, to stay small and cheap on CPU.

export const APPVIEW_PROXY = 'did:web:api.bsky.app#bsky_appview'

// An error with a fixed message written in this code: safe for logs, D1 and
// Cron Events (no addresses, DIDs or words from a server).
export class BotError extends Error {
  constructor(message) {
    super(message)
    this.name = 'BotError'
  }
}

// The message is the method and the status code only: a server's own words
// never reach logs, D1 or a thrown error. `error` keeps the error code of the
// bot's own servers (ExpiredToken, RecordNotFound, ...) for the code to act
// on; `foreign` (an author's PDS) drops even that.
export class XrpcError extends Error {
  constructor(nsid, status, data, { foreign = false } = {}) {
    super(`${nsid}: HTTP ${status}`)
    this.name = 'XrpcError'
    this.nsid = nsid
    this.status = status
    this.error = foreign || typeof data?.error !== 'string' ? undefined : data.error
  }
}

export class RateLimited extends Error {
  constructor(nsid, resetAt) {
    super(`${nsid}: rate limited until ${new Date(resetAt).toISOString()}`)
    this.name = 'RateLimited'
    this.nsid = nsid
    this.resetAt = resetAt // epoch ms
  }
}

// A stalled server must not hold a run past the next cron tick.
const FETCH_TIMEOUT_MS = 15_000
// No answer the bot needs from its own servers comes near this; a bigger one
// is refused unread.
export const MAX_BODY_BYTES = 1 << 20
// A DID document (plc.directory or an author's did:web host). Real ones are
// 1-3 KB.
export const DID_DOC_BYTES = 16 << 10
// One App View answer (a page of posts or notifications, getPosts, a thread).
// These hold records that strangers wrote, so they get a cap of their own; a
// page over it is asked for again in smaller pages (bot.js).
export const APPVIEW_BYTES = 256 << 10
const MIN_PAUSE_MS = 60_000
export const MAX_PAUSE_MS = 3_600_000

// When a 429 says to come back: RateLimit-Reset (epoch seconds, what the reference
// PDS sends; small values are read as seconds from now), else Retry-After
// (seconds), else a minute. Always between a minute and an hour from now.
export function rateLimitReset(headers, now) {
  const reset = Number(headers.get('ratelimit-reset'))
  const after = Number(headers.get('retry-after'))
  let at = now + MIN_PAUSE_MS
  if (Number.isFinite(reset) && reset > 0) at = reset < 1e9 ? now + reset * 1000 : reset * 1000
  else if (Number.isFinite(after) && after > 0) at = now + after * 1000
  return Math.min(Math.max(at, now + MIN_PAUSE_MS), now + MAX_PAUSE_MS)
}

// The body as text, refusing anything over `max` bytes (declared or streamed).
// Nothing is decoded until the whole body is in, so a refused body costs no
// decoding. `meter`, if given, is told the size of a body that was accepted.
export async function readBody(res, max = MAX_BODY_BYTES, meter) {
  if (Number(res.headers.get('content-length')) > max) {
    res.body?.cancel().catch(() => {})
    throw new TooLarge()
  }
  if (!res.body) return ''
  const reader = res.body.getReader()
  const chunks = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > max) {
      reader.cancel().catch(() => {})
      throw new TooLarge()
    }
    chunks.push(value)
  }
  meter?.(size)
  const all = new Uint8Array(size)
  let at = 0
  for (const c of chunks) {
    all.set(c, at)
    at += c.byteLength
  }
  return new TextDecoder().decode(all)
}

export class TooLarge extends BotError {
  constructor() {
    super('response too large')
  }
}

// The run has parsed as many App View bytes as it may (BotAgent's `budget`).
export class BudgetSpent extends BotError {
  constructor() {
    super('App View read budget spent')
  }
}

const parseJson = (text) => {
  try {
    return text ? JSON.parse(text) : null
  } catch {
    return null
  }
}

// redirect: 'manual' — Workers reject 'error' unless the fetch_redirect_error
// compatibility flag is on; a 3xx is then !res.ok and fails below.
// `foreign`: a 429 there is that server's business, not a reason to pause the
// bot, so it fails like any other error. `maxBytes`: the response size cap.
export async function xrpc(
  fetchFn,
  base,
  nsid,
  { params, body, post = false, token, proxy, now = Date.now(), foreign = false, maxBytes = MAX_BODY_BYTES, meter } = {},
) {
  const url = new URL(`/xrpc/${nsid}`, base)
  for (const [k, v] of Object.entries(params || {})) {
    if (v === undefined || v === null) continue
    for (const item of Array.isArray(v) ? v : [v]) url.searchParams.append(k, String(item))
  }
  const headers = { accept: 'application/json' }
  if (token) headers.authorization = `Bearer ${token}`
  if (proxy) headers['atproto-proxy'] = proxy
  const init = {
    method: body === undefined && !post ? 'GET' : 'POST',
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  }
  if (body !== undefined) {
    headers['content-type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  const res = await fetchFn(url.toString(), init)
  if (res.status === 429 && !foreign) {
    res.body?.cancel().catch(() => {})
    throw new RateLimited(nsid, rateLimitReset(res.headers, now))
  }
  if (!res.ok) {
    // Only the error code of the bot's own servers is read, from a small body.
    let data = null
    if (foreign) res.body?.cancel().catch(() => {})
    else {
      try {
        data = parseJson(await readBody(res, 16 << 10))
      } catch {
        // too large: the status code is enough
      }
    }
    throw new XrpcError(nsid, res.status, data, { foreign })
  }
  return parseJson(await readBody(res, maxBytes, meter))
}

// A public DNS name: at least two labels, a TLD that starts with a letter (so
// no IP address in any notation), no trailing dot, at most 253 characters.
const DNS_NAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i

// The account's PDS from its DID document (plc.directory or did:web), as the
// atproto DID spec restricts it.
export async function resolvePds(fetchFn, did) {
  let docUrl
  if (/^did:plc:[a-z2-7]{24}$/.test(did)) docUrl = `https://plc.directory/${did}`
  else if (did.startsWith('did:web:') && DNS_NAME.test(did.slice('did:web:'.length))) {
    docUrl = `https://${did.slice('did:web:'.length)}/.well-known/did.json`
  } else throw new BotError('unsupported DID')
  const res = await fetchFn(docUrl, {
    headers: { accept: 'application/json' },
    redirect: 'manual',
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  })
  if (!res.ok) {
    res.body?.cancel().catch(() => {})
    throw new BotError(`DID document: HTTP ${res.status}`)
  }
  return pdsFromDidDoc(parseJson(await readBody(res, DID_DOC_BYTES)), did)
}

// `value` as a bare https origin on a public DNS name (port 443, no user info,
// path, query or fragment), or null.
export function httpsOrigin(value) {
  if (typeof value !== 'string' || !URL.canParse(value)) return null
  const u = new URL(value)
  const bare = !u.username && !u.password && !u.port && !u.search && !u.hash && u.pathname === '/'
  return u.protocol === 'https:' && bare && DNS_NAME.test(u.hostname) ? u.origin : null
}

// The DIDs the bot's own session may have.
const SESSION_DID = /^did:(?:plc:[a-z2-7]{24}|web:[A-Za-z0-9.-]{1,253})$/

// The PDS origin named in `did`'s DID document: https, a DNS name, port 443,
// no user info, path or query. Null when the document is not about `did`.
export function pdsFromDidDoc(doc, did) {
  if (!did || doc?.id !== did || !Array.isArray(doc.service)) return null
  const svc = doc.service.find(
    (s) => (s?.id === '#atproto_pds' || s?.id === `${did}#atproto_pds`) && s.type === 'AtprotoPersonalDataServer',
  )
  return httpsOrigin(svc?.serviceEndpoint)
}

const CREATE_SESSION_BACKOFF_MS = 10 * 60_000

// The server says the token itself is no good (as opposed to being unreachable or failing).
function isTokenRejected(e) {
  return (
    e instanceof XrpcError &&
    (e.status === 401 || (e.status === 400 && ['ExpiredToken', 'InvalidToken'].includes(e.error)))
  )
}

// What a sealed token is bound to (AES-GCM additional data): its column, the
// account and the server it is sent to. Changing the DID or the PDS in D1
// makes the tokens fail to open, so the bot logs in afresh instead of sending
// them anywhere else.
const label = (column, did, pds) => `${column}:${did}|${pds}`

// Authenticated calls as the bot. Keeps the session in D1 so the bot logs in
// rarely: access token -> refreshSession -> (at most every 10 min) createSession.
// The tokens are sealed (AES-GCM, SESSION_KEY) before they reach D1.
// `bytes` counts the App View bytes parsed in this run; a call that could take
// it past `budget` is refused unsent (BudgetSpent), which bounds the CPU a run
// spends on parsing.
export class BotAgent {
  constructor({ env, entryway, sealer, store, fetchFn, now, budget = Infinity }) {
    this.env = env
    this.entryway = entryway
    this.sealer = sealer
    this.store = store
    this.fetch = fetchFn
    this.now = now
    this.session = null
    this.bytes = 0
    this.budget = budget
  }

  get did() {
    return this.session?.did
  }

  async ensure() {
    if (this.session) return this.session
    const row = await this.store.getSession()
    this.session = row && (await this.#open(row))
    if (!this.session) {
      if (row) await this.#discard(row)
      this.session = await this.#create()
    }
    return this.session
  }

  // The session, or null when the row is not one this code sealed for this
  // DID and PDS (or the PDS is not a bare https origin).
  async #open(row) {
    const pds = httpsOrigin(row.pds)
    if (!pds || pds !== row.pds || typeof row.did !== 'string' || !SESSION_DID.test(row.did)) return null
    const access = await this.sealer.open(row.access_jwt, label('access', row.did, pds))
    const refresh = await this.sealer.open(row.refresh_jwt, label('refresh', row.did, pds))
    return access && refresh ? { did: row.did, handle: row.handle, pds, access_jwt: access, refresh_jwt: refresh } : null
  }

  // A row that cannot be opened: plaintext from before the tokens were sealed,
  // sealed with another key or label (older versions bound only the DID), or
  // changed in D1. A plaintext refresh token is revoked first (best effort), so
  // a copy of the old row is of no use. Sealed tokens are never sent anywhere.
  async #discard(row) {
    const pds = httpsOrigin(row.pds)
    if (pds && typeof row.refresh_jwt === 'string' && !this.sealer.isSealed(row.refresh_jwt)) {
      try {
        await xrpc(this.fetch, pds, 'com.atproto.server.deleteSession', { post: true, token: row.refresh_jwt, now: this.now })
      } catch {
        // already expired or revoked
      }
    }
    await this.store.clearSession()
  }

  async #create() {
    const last = Number((await this.store.getState('last_create_session')) || 0)
    if (this.now - last < CREATE_SESSION_BACKOFF_MS) {
      throw new BotError('createSession backoff: last attempt was under 10 minutes ago')
    }
    await this.store.setState('last_create_session', this.now)
    const r = await xrpc(this.fetch, this.entryway, 'com.atproto.server.createSession', {
      body: { identifier: this.env.BOT_HANDLE, password: this.env.BOT_APP_PASSWORD },
      now: this.now,
    })
    return this.#save(r, pdsFromDidDoc(r?.didDoc, r?.did) || new URL(this.entryway).origin)
  }

  async #save(r, pds) {
    const ok = typeof r?.did === 'string' && SESSION_DID.test(r.did) && typeof r.accessJwt === 'string' && typeof r.refreshJwt === 'string'
    if (!ok || !httpsOrigin(pds)) throw new BotError('unusable session from the server')
    const s = { did: r.did, handle: String(r.handle ?? ''), pds, access_jwt: r.accessJwt, refresh_jwt: r.refreshJwt }
    const sealed = {
      ...s,
      access_jwt: await this.sealer.seal(s.access_jwt, label('access', s.did, pds)),
      refresh_jwt: await this.sealer.seal(s.refresh_jwt, label('refresh', s.did, pds)),
    }
    await this.store.putSession(sealed, new Date(this.now).toISOString())
    return s
  }

  async #refresh() {
    try {
      const r = await xrpc(this.fetch, this.session.pds, 'com.atproto.server.refreshSession', {
        post: true,
        token: this.session.refresh_jwt,
        now: this.now,
      })
      this.session = await this.#save(r, pdsFromDidDoc(r?.didDoc, r?.did) || this.session.pds)
    } catch (e) {
      // Log in again only when the refresh token was rejected. A network error or a 5xx
      // keeps the session, so the next run retries the refresh instead of spending a login.
      if (!isTokenRejected(e)) throw e
      await this.store.clearSession()
      this.session = await this.#create()
    }
  }

  // One authenticated call; on an expired/invalid token refresh once and retry.
  // App View answers are capped at `maxBytes` (APPVIEW_BYTES unless smaller).
  async call(nsid, { params, body, appview = false, maxBytes = APPVIEW_BYTES } = {}) {
    const cap = appview ? Math.min(maxBytes, APPVIEW_BYTES) : MAX_BODY_BYTES
    if (appview && this.bytes + cap > this.budget) throw new BudgetSpent()
    await this.ensure()
    const opts = () => ({
      params,
      body,
      token: this.session.access_jwt,
      proxy: appview ? APPVIEW_PROXY : undefined,
      now: this.now,
      maxBytes: cap,
      meter: appview ? (n) => (this.bytes += n) : undefined,
    })
    try {
      return await xrpc(this.fetch, this.session.pds, nsid, opts())
    } catch (e) {
      if (!isTokenRejected(e)) throw e
      await this.#refresh()
      return xrpc(this.fetch, this.session.pds, nsid, opts())
    }
  }
}
