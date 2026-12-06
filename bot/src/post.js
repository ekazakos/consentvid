// Recognising tagged video posts and building the reply.

import { BotError } from './xrpc.js'

export const TAG = 'consentvid'
export const MAX_GRAPHEMES = 300

// The video blob of a post record: app.bsky.embed.video, directly or as the
// media of app.bsky.embed.recordWithMedia. Null when the post has no video.
export function videoOf(record) {
  const e = record?.embed
  if (!e) return null
  if (e.$type === 'app.bsky.embed.video') return e.video || null
  if (e.$type === 'app.bsky.embed.recordWithMedia' && e.media?.$type === 'app.bsky.embed.video') {
    return e.media.video || null
  }
  return null
}

const norm = (t) => String(t || '').replace(/^#/, '').toLowerCase()

// Tagged through the record's `tags` field or a rich-text tag facet.
export function hasTag(record, tag = TAG) {
  if ((record?.tags || []).some((t) => norm(t) === tag)) return true
  for (const f of record?.facets || []) {
    for (const feat of f.features || []) {
      if (feat.$type === 'app.bsky.richtext.facet#tag' && norm(feat.tag) === tag) return true
    }
  }
  return false
}

export function mentions(record, did) {
  for (const f of record?.facets || []) {
    for (const feat of f.features || []) {
      if (feat.$type === 'app.bsky.richtext.facet#mention' && feat.did === did) return true
    }
  }
  return false
}

export function didOfUri(uri) {
  const m = /^at:\/\/(did:[a-z0-9]+:[A-Za-z0-9._:%-]+)\//.exec(uri || '')
  return m ? m[1] : null
}

// The DIDs the bot can resolve, as the atproto spec writes them: did:plc is 24
// base32 characters, did:web a hostname (no port or path).
const DID = 'did:(?:plc:[a-z2-7]{24}|web:[A-Za-z0-9.-]{1,253})'
const POST_URI = new RegExp(`^at://(${DID})/app\\.bsky\\.feed\\.post/[A-Za-z0-9._:~-]{1,64}$`)

// The author DID of a well-formed post at-uri, else null. Anything stricter
// than "an at-uri" keeps junk (and very long URIs) out of D1 and getPosts.
export function didOfPostUri(uri) {
  const m = typeof uri === 'string' ? POST_URI.exec(uri) : null
  return m ? m[1] : null
}

// A self-label or labeler label `bot` (not negated) on the author.
export function isBotAuthor(author) {
  return (author?.labels || []).some((l) => l.val === 'bot' && !l.neg)
}

// Moderation labels after which the bot stays away from a post or account.
const DENY_LABELS = new Set(['!hide', '!warn', 'spam', 'porn', 'sexual', 'nudity', 'graphic-media'])
const denied = (labels) => Array.isArray(labels) && labels.some((l) => DENY_LABELS.has(l?.val) && !l.neg)

// Why the bot must not answer `target` (the post it would reply to) about
// `video` (fresh post views from getPosts), or null when it may.
export function refusal(target, video) {
  for (const p of [target, video]) {
    if (isBotAuthor(p.author)) return 'skipped-bot'
    const v = p.author?.viewer
    if (v?.blockedBy || v?.blocking || v?.blockingByList) return 'skipped-blocked'
    if (denied(p.labels) || denied(p.author?.labels)) return 'skipped-labels'
  }
  if (target.viewer?.replyDisabled) return 'skipped-gated'
  return null
}

// Thread root for a reply to `target` (a post view or {uri, cid, record}).
export function rootFor(target) {
  const r = target.record?.reply?.root
  return r?.uri && r?.cid ? { uri: r.uri, cid: r.cid } : { uri: target.uri, cid: target.cid }
}

// The thread root for a reply to `target`, but only when that thread is the
// author's own: the bot must not be pulled into a stranger's thread. When
// `target` is a reply, both the post it answers (parent) and the thread's
// first post (root) must be the author's: the root alone is chosen by the
// author and need not match the parent's real thread. This is the first check,
// from the record alone; threadRoot in bot.js then reads the real chain of
// parents, since the parent's own thread can still be a stranger's.
export function ownThreadRoot(target, did) {
  const reply = target.record?.reply
  if (reply && didOfPostUri(reply.parent?.uri) !== did) return null
  const root = reply ? reply.root : target
  if (typeof root?.uri !== 'string' || typeof root?.cid !== 'string') return null
  return didOfPostUri(root.uri) === did ? { uri: root.uri, cid: root.cid } : null
}

// A record key in the TID format (13 base32-sortable characters: microseconds,
// then a 10-bit clock id), as Bluesky's own clients use for posts.
const S32 = '234567abcdefghijklmnopqrstuvwxyz'
export function tid(micros, clockId) {
  let n = (BigInt(micros) << 10n) | BigInt(clockId & 1023)
  let s = ''
  for (let i = 0; i < 13; i++) {
    s = S32[Number(n & 31n)] + s
    n >>= 5n
  }
  return s
}

export function consentLink(appUrl, videoUri) {
  const u = new URL(appUrl)
  return `${u.origin}${u.pathname}?post=${encodeURIComponent(videoUri)}`
}

export function graphemes(text) {
  return [...new Intl.Segmenter('en', { granularity: 'grapheme' }).segment(text)].length
}

const enc = new TextEncoder()
const bytes = (s) => enc.encode(s).length

// Reply text with link facets (byte offsets are UTF-8, as atproto requires).
export function buildReply(appUrl, videoUri) {
  const app = new URL(appUrl)
  const parts = [
    { text: 'Hi! 🎬 Want to make this video available for ML research, on your own terms? You can give consent (and withdraw it from future use) here: ' },
    { text: app.host + app.pathname.replace(/\/$/, ''), link: consentLink(appUrl, videoUri) },
    { text: '\n\nYour consent is a record in your own Bluesky account. I’m a bot and only reply when tagged or mentioned. About: ' },
    { text: app.host, link: app.origin },
  ]
  let text = ''
  let offset = 0
  const facets = []
  for (const p of parts) {
    const n = bytes(p.text)
    if (p.link) {
      facets.push({
        index: { byteStart: offset, byteEnd: offset + n },
        features: [{ $type: 'app.bsky.richtext.facet#link', uri: p.link }],
      })
    }
    text += p.text
    offset += n
  }
  if (graphemes(text) > MAX_GRAPHEMES) throw new BotError('reply text is too long')
  return { text, facets }
}
