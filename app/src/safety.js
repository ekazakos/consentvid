// Pure helpers behind the page's defensive checks, kept out of main.js so
// they can be tested without a browser.

import { CONSENT_NSID, POST_NSID, VIDEO_NSID, parseAtUri, recordCid } from './records.js'

/** A remote field as a string: records in the user's own repo can be
 * written by any app they authorised, without schema validation. */
export function str(x) {
  return typeof x === 'string' ? x : ''
}

/** The user's consentvid V2 contributions, from listRecords output.
 * `byPost`: post at-uri -> every {rkey, video, consent} pointing at it (a
 * post can have more than one, e.g. signed twice or from the CLI: all must
 * be shown and withdrawn together). `others`: contributions not tied to a
 * post (uploads, CLI). See indexRecords for every record, V1 included. */
export function groupContributions(videos, consents) {
  const { byPost, uploads } = indexRecords({ [VIDEO_NSID]: videos, [CONSENT_NSID]: consents })
  return { byPost, others: uploads }
}

// Version-1 records (written by older CLI releases).
export const VIDEO_V1_NSID = 'org.consentvid.video'
export const CONSENT_V1_NSID = 'org.consentvid.consent'
export const RECORD_COLLECTIONS = [VIDEO_NSID, CONSENT_NSID, VIDEO_V1_NSID, CONSENT_V1_NSID]
const VIDEO_OF = { [CONSENT_NSID]: VIDEO_NSID, [CONSENT_V1_NSID]: VIDEO_V1_NSID }

/** Every consentvid record in the user's repo, linked (R2W-01).
 * `lists` maps each of RECORD_COLLECTIONS to its listRecords records.
 * A consent belongs to the video with its record key (its sidecar) and to
 * the video its subject (V2) or videoUri (V1) names, as the CLI reads it.
 * Returns:
 *   videos: every video record: {uri, nsid, rkey, video, consents,
 *     consent, postUri, contentHash, version};
 *   byPost: post at-uri -> the V2 videos pointing at it;
 *   uploads: V2 videos not tied to a post;
 *   legacy: V1 videos;
 *   orphans: consents that belong to no video record (the video was
 *     deleted, or never written): {uri, nsid, rkey, record, version}. */
export function indexRecords(lists, did = null) {
  const parse = (r, nsid) => {
    const at = parseAtUri(r && r.uri)
    return at && at.collection === nsid && (!did || at.did === did) ? at : null
  }
  const videos = []
  const byUri = new Map()
  const byKey = new Map()
  for (const nsid of [VIDEO_NSID, VIDEO_V1_NSID]) {
    for (const v of lists[nsid] || []) {
      const at = parse(v, nsid)
      if (!at || byUri.has(v.uri)) continue
      const value = v.value && typeof v.value === 'object' ? v.value : {}
      const storage = value.storage && typeof value.storage === 'object' ? value.storage : null
      const postUri = nsid === VIDEO_NSID && storage && storage.post && typeof storage.post.uri === 'string' ? storage.post.uri : ''
      const entry = {
        uri: v.uri,
        nsid,
        rkey: at.rkey,
        video: v,
        consents: [],
        consent: null,
        postUri,
        contentHash: str(value.contentHash),
        version: nsid === VIDEO_NSID ? 2 : 1,
      }
      videos.push(entry)
      byUri.set(v.uri, entry)
      byKey.set(`${nsid} ${at.rkey}`, entry)
    }
  }
  const orphans = []
  for (const nsid of [CONSENT_NSID, CONSENT_V1_NSID]) {
    for (const c of lists[nsid] || []) {
      const at = parse(c, nsid)
      if (!at) continue
      const value = c.value && typeof c.value === 'object' ? c.value : {}
      const named = nsid === CONSENT_NSID ? value.subject && value.subject.uri : value.videoUri
      const owners = new Set()
      const sidecar = byKey.get(`${VIDEO_OF[nsid]} ${at.rkey}`)
      if (sidecar) owners.add(sidecar)
      const target = typeof named === 'string' ? byUri.get(named) : null
      if (target && target.nsid === VIDEO_OF[nsid]) owners.add(target)
      for (const o of owners) {
        if (!o.consents.some((x) => x.uri === c.uri)) o.consents.push(c)
        o.consent = o.consent || c
      }
      if (!owners.size) orphans.push({ uri: c.uri, nsid, rkey: at.rkey, record: c, version: nsid === CONSENT_NSID ? 2 : 1 })
    }
  }
  const byPost = new Map()
  const uploads = []
  const legacy = []
  for (const e of videos) {
    if (e.version === 1) legacy.push(e)
    else if (e.postUri) {
      if (!byPost.has(e.postUri)) byPost.set(e.postUri, [])
      byPost.get(e.postUri).push(e)
    } else uploads.push(e)
  }
  return { videos, byPost, uploads, legacy, orphans }
}

/** What withdrawing deletes (R2W-02, R2W-06c), from a fresh index:
 * `target` is {post: at-uri} (every video record for that post),
 * {video: at-uri} or {consent: at-uri} (an orphan consent). Every consent of
 * those videos is deleted with them, and so are the user's other video
 * records with the same contentHash (the same bytes) and their consents,
 * as the CLI's revoke does. Returns {deletes: [{collection, rkey, uri,
 * version}], records, twins, primary}: `records` = deletes.length, `twins`
 * = how many of them belong to other records of the same bytes,
 * `primary` = how many belong to the target itself. Consents come first. */
export function withdrawalPlan(index, target) {
  const rec = (uri, version) => {
    const at = parseAtUri(uri)
    return { collection: at.collection, rkey: at.rkey, uri, version }
  }
  if (target.consent) {
    const o = index.orphans.find((x) => x.uri === target.consent)
    const deletes = o ? [rec(o.uri, o.version)] : []
    return { deletes, records: deletes.length, twins: 0, primary: deletes.length }
  }
  const start = target.post
    ? index.byPost.get(target.post) || []
    : index.videos.filter((v) => v.uri === target.video)
  const hashes = new Set(start.map((v) => v.contentHash).filter(Boolean))
  const twins = index.videos.filter((v) => !start.includes(v) && hashes.has(v.contentHash))
  const consents = []
  const videos = []
  const seen = new Set()
  const add = (list, uri, version) => {
    if (seen.has(uri)) return 0
    seen.add(uri)
    list.push(rec(uri, version))
    return 1
  }
  let primary = 0
  let twinCount = 0
  for (const [group, isTwin] of [[start, false], [twins, true]]) {
    for (const v of group) {
      let n = 0
      for (const c of v.consents) n += add(consents, c.uri, v.version)
      n += add(videos, v.uri, v.version)
      if (isTwin) twinCount += n
      else primary += n
    }
  }
  const deletes = [...consents, ...videos]
  return { deletes, records: deletes.length, twins: twinCount, primary }
}

/** Whether two plans delete the same records. */
export function samePlan(a, b) {
  const key = (p) => p.deletes.map((d) => d.uri).sort().join('\n')
  return key(a) === key(b)
}

/** Whether a post record from the user's server is what it claims to be: a
 * post in the user's own repo whose CID is the hash of the record shown. The
 * consent pins that URI and CID, so they must describe what the user sees. */
export async function isOwnPost(record, did) {
  if (!record || typeof record !== 'object' || !record.value || typeof record.value !== 'object') return false
  const at = parseAtUri(record.uri)
  if (!at || at.did !== did || at.collection !== POST_NSID) return false
  try {
    return (await recordCid(record.value)) === record.cid
  } catch {
    return false
  }
}

/** What to show when the OAuth callback fails. Never the library's message:
 * it can quote the URL's `state`, which anyone can put in a link. */
export function callbackErrorText(e) {
  const code = e && e.params && typeof e.params.get === 'function' ? e.params.get('error') : null
  const known = typeof code === 'string' && /^[a-z_]{1,40}$/.test(code) ? ` (${code})` : ''
  return `Sign-in did not complete${known}. Please sign in again.`
}

/** The DID the user typed at sign-in, if they typed a DID rather than a
 * handle; null otherwise. */
export function typedDid(input) {
  const s = str(input).trim().replace(/^@/, '')
  return /^did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]$/.test(s) ? s : null
}

/** A guard against clickjacking by double-click (DoubleClickjacking): a
 * pointer click on a guarded button counts only once the pointer has moved
 * inside the page since the window last got focus or became visible, and not
 * within `delayMs` of that. Keyboard activation (event.detail === 0) is
 * always allowed: it cannot be aimed by another page. */
export function clickGuard(target, now = () => Date.now(), delayMs = 500) {
  let armedAt = now()
  let moved = false
  const reset = () => {
    armedAt = now()
    moved = false
  }
  target.addEventListener('focus', reset)
  target.addEventListener('visibilitychange', reset)
  target.addEventListener('pointermove', () => {
    moved = true
  })
  // A touch or pen tap may come without any pointermove; the attack needs a
  // mouse double-click switching windows, so a touch arms the guard too.
  target.addEventListener('pointerdown', (e) => {
    if (e.pointerType && e.pointerType !== 'mouse') moved = true
  })
  return {
    /** Whether `event` is a click the user meant, `since` the time an
     * earlier step of the same action was shown (e.g. "Confirm withdraw"). */
    allows(event, since = 0) {
      if (!event || event.detail === 0) return true
      const t = now()
      return moved && t - armedAt >= delayMs && t - since >= delayMs
    },
    reset,
  }
}

/** The body of a fetch Response, refused past `max` bytes (by its declared
 * length first, then while reading). */
export async function readCapped(res, max) {
  const declared = Number(res.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > max) throw new Error('the video is too large')
  if (!res.body) {
    const bytes = new Uint8Array(await res.arrayBuffer())
    if (bytes.length > max) throw new Error('the video is too large')
    return bytes
  }
  const reader = res.body.getReader()
  const parts = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.length
    if (total > max) {
      await reader.cancel()
      throw new Error('the video is too large')
    }
    parts.push(value)
  }
  const out = new Uint8Array(total)
  let i = 0
  for (const p of parts) {
    out.set(p, i)
    i += p.length
  }
  return out
}
