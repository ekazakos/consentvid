// The consent web app (https://consentvid.org/app/). Signs in with atproto
// OAuth, lists the user's Bluesky video posts, and writes videoV2 (pointing
// at the post: #bskyPostRef) + consentV2 records to the user's own repo in
// one applyWrites commit per video. "Upload from my computer" strips the
// file's identifying metadata in the browser (MP4/MOV), uploads it as a blob
// to the user's own PDS (no post) and writes videoV2 (#pdsBlobRef) +
// consentV2 the same way. Everything runs in the browser: no consentvid
// server sees a token or a video.

import { BrowserOAuthClient, buildAtprotoLoopbackClientMetadata } from '@atproto/oauth-client-browser'

import clientMetadata from '../../web/app/client-metadata.json' with { type: 'json' }
import { DAMAGED, decideTraining, isBotProfile, scanMetadata, UNKNOWN_CONTAINER } from './gates.js'
import { Mp4Error, isMp4, postedVideoProblems, stripMp4 } from './mp4strip.js'
import {
  AI_PREF_NSID,
  CONSENT_NSID,
  OFFERED_PROVENANCE,
  PDS_BLOB_MAX_SIZE,
  POST_NSID,
  PROFILE_NSID,
  SENSITIVE_SELF_LABELS,
  VIDEO_MIME_TYPES,
  VIDEO_NSID,
  VOCAB,
  buildContribution,
  buildUploadContribution,
  cleanLine,
  defaultTitle,
  expiryFrom,
  mimeForName,
  newTid,
  parsePostParam,
  postSelfLabels,
  rawCid,
  termsErrors,
  videoBlobOf,
  videoErrors,
  withdrawBody,
} from './records.js'
import {
  RECORD_COLLECTIONS,
  callbackErrorText,
  clickGuard,
  indexRecords,
  isOwnPost,
  readCapped,
  samePlan,
  str,
  typedDid,
  withdrawalPlan,
} from './safety.js'
import { LABELS } from './labels.js'
import { FALLBACK_SCOPE, SCOPE } from './scopes.js'
import { summaryLines } from './summary.js'

const HANDLE_RESOLVER = 'https://public.api.bsky.app'
const POST_PAGES_FIRST = 3 // listRecords pages read before showing the list
const MAX_BLOB_BYTES = 1024 * 1024 * 1024

// ------------------------------------------------------------- helpers ----

const $ = (id) => document.getElementById(id)

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag)
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v === null || v === undefined) continue
    if (k === 'class') node.className = v
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v)
    else node.setAttribute(k, v === true ? '' : v)
  }
  for (const c of children.flat()) if (c !== null && c !== undefined) node.append(c)
  return node
}

function notice(text, kind = '') {
  const n = $('notice')
  n.textContent = text
  n.className = `notice ${kind}`
  // On phones the box is capped in height; when its text scrolls, it must be reachable by keyboard.
  n.tabIndex = n.scrollHeight > n.clientHeight ? 0 : -1
}

// An 'ok' notice is cleared by the user's next action (it never hides an error).
function clearOkNotice() {
  if ($('notice').classList.contains('ok')) notice('')
}
for (const type of ['click', 'input', 'keydown']) document.addEventListener(type, clearOkNotice, { capture: true })

function log(text, kind = '') {
  $('log').append(el('li', { class: kind }, text))
}

class XrpcError extends Error {
  constructor(status, error, message) {
    super(`${error || `HTTP ${status}`}${message ? `: ${message}` : ''}`)
    this.status = status
    this.error = error
  }
}

// ---------------------------------------------------------------- state ----

const state = {
  client: null,
  session: null,
  did: null,
  posts: [], // {uri, cid, value, blob}
  postCursor: null,
  postsDone: false,
  index: null, // every consentvid record in the account (safety.indexRecords)
  contributions: new Map(), // post at-uri -> [{rkey, video, consent, ...}, ...] (normally one): index.byPost
  others: [], // V2 contributions not tied to a post (uploads, CLI): index.uploads
  files: [], // queued uploads: {id, file, title, status}
  selected: new Set(),
  signed: 0, // videos signed by the last run, confirmed in the summary until the next choice
  trainingDenied: null,
  deepLink: null,
  postTitles: new Map(), // post at-uri -> the title to publish (shown and editable)
  keepMetadata: new Set(), // post URIs / file ids the user chose to publish unchanged, for the next run only
  deepLinkNote: '',
  signing: false,
  signingOut: false,
}

// Pointer clicks on Sign and Confirm-withdraw count only after the pointer
// has moved in this page since it got focus (against DoubleClickjacking).
const guard = clickGuard(window)

async function xrpc(nsid, { params, body } = {}) {
  const qs = params ? `?${new URLSearchParams(params)}` : ''
  const init = body
    ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }
    : { method: 'GET' }
  const res = await state.session.fetchHandler(`/xrpc/${nsid}${qs}`, init)
  if (!res.ok) {
    let err = {}
    try {
      err = await res.json()
    } catch {
      /* not JSON */
    }
    throw new XrpcError(res.status, err.error, err.message)
  }
  return res
}

async function getRecord(collection, rkey) {
  try {
    const res = await xrpc('com.atproto.repo.getRecord', { params: { repo: state.did, collection, rkey } })
    return await res.json()
  } catch (e) {
    if (e instanceof XrpcError && (e.error === 'RecordNotFound' || e.status === 404)) return null
    throw e
  }
}

async function listPage(collection, cursor, limit = 100) {
  const params = { repo: state.did, collection, limit: String(limit) }
  if (cursor) params.cursor = cursor
  const res = await xrpc('com.atproto.repo.listRecords', { params })
  return await res.json()
}

async function listAll(collection, maxPages = 20) {
  const out = []
  const seen = new Set()
  let cursor
  for (let i = 0; i < maxPages; i++) {
    const page = await listPage(collection, cursor)
    out.push(...(page.records || []))
    cursor = page.cursor
    if (!cursor || !(page.records || []).length || seen.has(cursor)) return out
    seen.add(cursor)
  }
  throw new Error(`your account has more ${collection} records than this page reads (${maxPages * 100})`)
}

// ---------------------------------------------------------------- OAuth ----

function isLoopback() {
  return ['127.0.0.1', '[::1]'].includes(location.hostname)
}

async function makeClient() {
  if (location.hostname === 'localhost') {
    // Loopback OAuth clients must use an IP origin (atproto OAuth spec).
    location.replace(location.href.replace('//localhost', '//127.0.0.1'))
    return null
  }
  const metadata = isLoopback()
    ? buildAtprotoLoopbackClientMetadata({
        scope: `${SCOPE} transition:generic`,
        redirect_uris: [`${location.origin}${location.pathname}`],
      })
    : clientMetadata
  return new BrowserOAuthClient({
    clientMetadata: metadata,
    handleResolver: HANDLE_RESOLVER,
    responseMode: 'fragment',
    // Called when a session is revoked or its refresh fails (not on our own sign-out).
    onSessionDeleted: (sub) => {
      if (!state.signingOut && sub === state.did) notice('Your session has ended. Reload the page and sign in again.', 'error')
    },
  })
}

// The DID a handle resolves to, through the same resolver the OAuth library
// uses, so the account that comes back from sign-in can be checked against it.
async function resolveTyped(handle) {
  const did = typedDid(handle)
  if (did) return did
  const url = `${HANDLE_RESOLVER}/xrpc/com.atproto.identity.resolveHandle?handle=${encodeURIComponent(handle)}`
  const res = await fetch(url, { credentials: 'omit', referrerPolicy: 'no-referrer' })
  if (!res.ok) throw new Error(`the handle ${handle} could not be found`)
  const out = await res.json()
  if (!out || !typedDid(out.did)) throw new Error(`the handle ${handle} could not be found`)
  return out.did
}

async function signIn(handle, scope = SCOPE) {
  const expect = await resolveTyped(handle)
  const st = JSON.stringify({ post: state.deepLink ? state.deepLink.uri : null, did: expect })
  try {
    await state.client.signIn(handle, { scope, state: st })
  } catch (e) {
    if (scope === SCOPE && /invalid_scope/i.test(String(e && e.message))) {
      // The user decides: never widen the permission silently.
      notice(
        'Your server does not support fine-grained permissions yet. You can sign in with its broader permission ' +
          '(atproto transition:generic) instead. It covers more than this page needs, including posting, following ' +
          'and deleting. This page only adds and removes its own org.consentvid.* records.',
      )
      $('notice').append(
        ' ',
        el(
          'button',
          {
            class: 'btn ghost small',
            type: 'button',
            onclick: () =>
              signIn(handle, FALLBACK_SCOPE).catch((err) => notice(`Could not start sign-in: ${err.message}`, 'error')),
          },
          'Continue with the broader permission',
        ),
      )
      return
    }
    throw e
  }
}

// ---------------------------------------------------------------- load ----

async function loadAccount() {
  // Gates first (signals.py): a bot can't consent; a public "no training"
  // preference rules out the training purpose. A failed lookup fails closed.
  const profile = await getRecord(PROFILE_NSID, 'self')
  if (profile && isBotProfile(profile.value)) {
    $('blocked-why').textContent =
      "Your profile carries the 'bot' self-label. Bots can't give consent: only a person who recorded a video " +
      'can. If this is a person’s account, remove the bot label in your profile settings and reload.'
    $('blocked').hidden = false
    return false
  }
  const prefSelf = await getRecord(AI_PREF_NSID, 'self')
  const overrides = (await listAll(AI_PREF_NSID, 5))
    .filter((r) => !r.uri.endsWith('/self'))
    .map((r) => r.value)
  const decision = decideTraining(prefSelf ? prefSelf.value : null, overrides)
  state.trainingDenied = decision.denied ? decision.detail : null

  await loadContributions()
  return true
}

// Every consentvid record in the account, both record versions, so that
// every one can be shown and withdrawn (R2W-01). Read again right before
// signing and before withdrawing (R2W-02).
async function loadContributions() {
  const lists = await Promise.all(RECORD_COLLECTIONS.map((nsid) => listAll(nsid)))
  state.index = indexRecords(Object.fromEntries(RECORD_COLLECTIONS.map((nsid, i) => [nsid, lists[i]])), state.did)
  state.contributions = state.index.byPost
  state.others = state.index.uploads
}

async function loadPosts(pages) {
  for (let i = 0; i < pages && !state.postsDone; i++) {
    const page = await listPage(POST_NSID, state.postCursor)
    for (const r of page.records || []) {
      const blob = videoBlobOf(r && r.value)
      if (!blob || state.posts.some((p) => p.uri === r.uri) || !(await isOwnPost(r, state.did))) continue
      state.posts.push({ uri: r.uri, cid: r.cid, value: r.value, blob })
    }
    state.postCursor = page.cursor
    if (!page.cursor || !(page.records || []).length) state.postsDone = true
  }
}

async function loadDeepLinkedPost() {
  const at = state.deepLink
  if (!at) return
  if (at.did !== state.did) {
    notice('The link you followed is for a post by another account. Sign in as its author to contribute it.', 'error')
    return
  }
  const rec = await getRecord(POST_NSID, at.rkey)
  if (rec && !(await isOwnPost(rec, state.did))) {
    notice('Your server returned a post that does not match the link.', 'error')
    return
  }
  if (!rec) {
    notice('The linked post no longer exists.', 'error')
    return
  }
  const blob = videoBlobOf(rec.value)
  if (!blob) {
    notice('The linked post has no video.', 'error')
    return
  }
  // The linked post always goes first, and the page says which one it is: a
  // link must not tick a post the user does not see.
  state.posts = state.posts.filter((p) => p.uri !== rec.uri)
  state.posts.unshift({ uri: rec.uri, cid: rec.cid, value: rec.value, blob })
  if (!state.contributions.has(rec.uri)) {
    state.selected.add(rec.uri)
    state.deepLinkNote = `The link you followed selected one video: “${postLabel(state.posts[0])}”. Check it before signing.`
  }
}

function postLabel(post) {
  return str(post.value.text).trim().slice(0, 60) || '(no text)'
}

function postTitle(post) {
  return state.postTitles.has(post.uri) ? state.postTitles.get(post.uri) : defaultTitle(post.value)
}

// --------------------------------------------------------------- render ----

function renderChoices() {
  for (const box of document.querySelectorAll('.choices')) {
    const field = box.dataset.field
    const single = box.hasAttribute('data-single')
    const values = field === 'labels' ? SENSITIVE_SELF_LABELS : VOCAB[field]
    box.replaceChildren(
      ...values.map((value) => {
        const disabled = field === 'purposes' && value === 'training' && state.trainingDenied
        return el(
          'label',
          { title: disabled ? 'Your AI-usage preference denies training' : null },
          el('input', {
            type: single ? 'radio' : 'checkbox',
            name: field,
            value,
            disabled: Boolean(disabled),
            onchange: update,
          }),
          (LABELS[field] && LABELS[field][value]) || value,
        )
      }),
    )
    if (field === 'purposes' && state.trainingDenied) {
      box.append(
        el(
          'span',
          { class: 'hint' },
          `Training is unavailable: your public AI-usage preference (community.lexicon.preference.ai, ${state.trainingDenied}) denies it.`,
        ),
      )
    }
  }
  for (const [id, field, dflt] of [
    ['compensation', 'compensation', 'none'],
    ['rightsBasis', 'rightsBasis', 'own-recording'],
  ]) {
    $(id).replaceChildren(
      ...VOCAB[field].map((v) => el('option', { value: v, selected: v === dflt }, LABELS[field][v] || v)),
    )
  }
}

function thumbFor(post) {
  const img = el('img', {
    alt: '',
    loading: 'lazy',
    src: `https://video.bsky.app/watch/${encodeURIComponent(state.did)}/${encodeURIComponent(post.blob.cid)}/thumbnail.jpg`,
  })
  img.addEventListener('error', () => img.replaceWith(el('div', { class: 'thumb', 'aria-hidden': 'true' })))
  return img
}

function renderPosts() {
  const list = $('posts')
  list.replaceChildren(
    ...state.posts.map((post) => {
      const contribution = state.contributions.get(post.uri)
      const text = str(post.value.text).trim() || '(no text)'
      const date = str(post.value.createdAt).slice(0, 10)
      let withdrawBtn = null
      let consentState = null
      if (contribution) {
        const signed = contribution.filter((c) => c.consent).length
        consentState =
          contribution.length > 1
            ? `${contribution.length} consents for this post; withdrawing removes all of them`
            : signed
              ? 'in consentvid'
              : 'no consent attached'
        withdrawBtn = withdrawControl({ post: post.uri }, `Withdraw: ${text.slice(0, 80)}`)
      }
      const meta = el(
        'div',
        { class: 'meta' },
        el('span', { class: 'text' }, text),
        el('span', { class: 'date' }, date),
        consentState ? el('span', { class: 'state' }, consentState) : null,
      )
      // The title that will be published, shown and editable when the post is selected.
      const titleField = contribution
        ? null
        : el('label', { class: 'ptitle' }, 'Title (published) ',
            el('input', {
              type: 'text',
              value: postTitle(post),
              maxlength: '300',
              required: true,
              disabled: state.signing,
              oninput: (e) => {
                state.postTitles.set(post.uri, e.target.value)
                update()
              },
            }))
      // A selectable post is one <label>: checkbox, thumbnail and text are a single target.
      const body = contribution
        ? el('div', { class: 'pick' }, thumbFor(post), meta)
        : el(
            'label',
            { class: 'pick' },
            el('input', {
              type: 'checkbox',
              'aria-label': `Contribute: ${text.slice(0, 80)}`,
              checked: state.selected.has(post.uri),
              disabled: state.signing,
              onchange: (e) => {
                if (e.target.checked) state.selected.add(post.uri)
                else state.selected.delete(post.uri)
                e.target.closest('li').classList.toggle('selected', e.target.checked)
                update()
              },
            }),
            thumbFor(post),
            meta,
          )
      return el('li', { class: `post${state.selected.has(post.uri) ? ' selected' : ''}` }, body, withdrawBtn, titleField)
    }),
  )
  $('posts-empty').hidden = state.posts.length > 0
  $('more').hidden = state.postsDone
  renderRecords()
}

/** A Withdraw button with its own status line (role=status), which says
 * what will be deleted and why a click was not counted. */
function withdrawControl(target, label) {
  const status = el('span', { class: 'wstatus', role: 'status' })
  const button = el(
    'button',
    {
      class: 'btn danger small',
      type: 'button',
      'aria-label': label,
      disabled: state.signing,
      onclick: (e) => withdrawClick(target, e.currentTarget, status, e),
    },
    'Withdraw',
  )
  return [button, status]
}

function recordRow(title, date, status, target) {
  return el(
    'li',
    { class: 'post' },
    el(
      'div',
      { class: 'pick' },
      el('div', { class: 'thumb', 'aria-hidden': 'true' }),
      el(
        'div',
        { class: 'meta' },
        el('span', { class: 'text' }, title),
        el('span', { class: 'date' }, date),
        el('span', { class: 'state' }, status),
      ),
    ),
    withdrawControl(target, `Withdraw: ${title.slice(0, 80)}`),
  )
}

function videoTitle(entry) {
  const v = (entry.video && entry.video.value) || {}
  return str(v.title).trim() || '(untitled)'
}

function videoDate(entry) {
  const v = (entry.video && entry.video.value) || {}
  return str(v.createdAt).slice(0, 10)
}

function renderOthers() {
  const list = $('others')
  list.replaceChildren(
    ...state.others.map((entry) => {
      const v = entry.video.value || {}
      const kind = (v.storage && str(v.storage.$type).split('#')[1]) || ''
      const status = `${kind === 'pdsBlobRef' ? 'uploaded, ' : ''}${entry.consent ? 'in consentvid' : 'no consent attached'}`
      return recordRow(videoTitle(entry), videoDate(entry), status, { video: entry.uri })
    }),
  )
  $('others-card').hidden = state.others.length === 0
}

// Every other record in the account that this page can withdraw (R2W-01):
// contributions whose post is gone or not loaded, consents whose video
// record is missing, and version-1 records. Record text is untrusted: it
// goes in as text only.
function renderRecords() {
  const rows = []
  const shown = new Set(state.posts.map((p) => p.uri))
  for (const [postUri, entries] of state.contributions) {
    if (shown.has(postUri)) continue
    const consents = entries.reduce((n, e) => n + e.consents.length, 0)
    const where = state.postsDone
      ? 'its Bluesky post is gone'
      : 'its post is not in the list above (deleted, or older: “Load older posts”)'
    const what = consents ? `in consentvid${entries.length > 1 ? ` (${entries.length} records)` : ''}` : 'no consent attached'
    rows.push(recordRow(videoTitle(entries[0]), videoDate(entries[0]), `${what}; ${where}`, { post: postUri }))
  }
  for (const entry of state.index ? state.index.legacy : []) {
    const status = `older record format (version 1); ${entry.consents.length ? 'in consentvid' : 'no consent attached'}`
    rows.push(recordRow(videoTitle(entry), videoDate(entry), status, { video: entry.uri }))
  }
  for (const o of state.index ? state.index.orphans : []) {
    const v = (o.record && o.record.value) || {}
    const status = `a consent whose video record is missing${o.version === 1 ? ' (version 1)' : ''}`
    rows.push(recordRow('(consent without a video record)', str(v.createdAt).slice(0, 10), status, { consent: o.uri }))
  }
  $('records').replaceChildren(...rows)
  $('records-card').hidden = rows.length === 0
}

function mb(n) {
  return `${(n / 1e6).toFixed(n < 1e7 ? 1 : 0)} MB`
}

function fileProblem(file) {
  if (file.size > PDS_BLOB_MAX_SIZE) return `larger than ${mb(PDS_BLOB_MAX_SIZE)}`
  if (!uploadMime(file)) return 'not a video file this page can upload (MP4, MOV, WebM, MKV, AVI, MPEG)'
  return null
}

function uploadMime(file) {
  const byName = mimeForName(file.name)
  if (byName) return byName
  return VIDEO_MIME_TYPES.includes(file.type) ? file.type : null
}

let fileIds = 0
function addFiles(files) {
  // Nothing changes what is being signed while a run is in flight (R2W-06b).
  if (state.signing) return
  for (const file of files) {
    const problem = fileProblem(file)
    state.files.push({ id: ++fileIds, file, title: '', status: problem ? `Can't upload: ${problem}.` : '', bad: Boolean(problem) })
  }
  renderFiles()
  update()
}

function removeFile(f) {
  const i = state.files.indexOf(f)
  state.files = state.files.filter((x) => x !== f)
  renderFiles()
  update()
  // Focus goes to the next row's Remove button (or the previous one), else to the file picker.
  const buttons = [...$('files').querySelectorAll('.file > .btn')]
  const next = buttons[Math.min(i, buttons.length - 1)]
  if (next) next.focus()
  else $('file').focus()
}

function fileStatus(f) {
  return el('span', { class: 'status', role: 'status' }, f.status)
}

function renderFiles() {
  const list = $('files')
  list.replaceChildren(
    ...state.files.map((f) => {
      f.row = el(
        'li',
        { class: `file${f.bad ? ' bad' : ''}` },
        el('div', { class: 'meta' },
          // The file name is shown here only: it is never published (camera
          // file names leak the capture time and device).
          el('span', { class: 'text' }, `${f.file.name} · ${mb(f.file.size)}`),
          f.bad
            ? null
            : el('label', {}, 'Title (published) ',
                el('input', {
                  type: 'text',
                  value: f.title,
                  maxlength: '300',
                  required: true,
                  placeholder: 'e.g. Making pasta at home',
                  disabled: state.signing,
                  oninput: (e) => {
                    f.title = e.target.value
                    update()
                  },
                })),
          f.status ? fileStatus(f) : null,
          f.busy ? el('progress', { 'aria-label': `Working on ${f.file.name}` }) : null,
        ),
        el('button', { class: 'btn ghost small', type: 'button', hidden: f.busy, disabled: state.signing, onclick: () => removeFile(f) }, 'Remove'),
      )
      return f.row
    }),
  )
}

// Updates one row in place, so a title being typed elsewhere is never destroyed.
function setFile(f, status, busy = false) {
  f.status = status
  f.busy = busy
  const row = f.row
  if (!row || !row.isConnected) return renderFiles()
  const meta = row.querySelector('.meta')
  const old = meta.querySelector('.status')
  if (status && old) old.textContent = status
  else if (status) meta.querySelector('progress') ? meta.querySelector('progress').before(fileStatus(f)) : meta.append(fileStatus(f))
  else if (old) old.remove()
  const bar = meta.querySelector('progress')
  if (busy && !bar) meta.append(el('progress', { 'aria-label': `Working on ${f.file.name}` }))
  if (!busy && bar) bar.remove()
  row.querySelector(':scope > .btn').hidden = busy
}

function signedLine(count) {
  return `Consent signed for ${count} video${count === 1 ? '' : 's'}: ${count === 1 ? 'it is' : 'they are'} listed above as “in consentvid”.`
}

// The title of a video already in the account with these exact bytes, or null.
// (Withdrawing one such record deletes every record of the same bytes, so a
// second one only ever duplicates the first.)
function alreadyContributed(cid) {
  const twin = state.index.videos.find((v) => v.contentHash === cid)
  return twin ? cleanLine(videoTitle(twin)) || 'untitled' : null
}

function readyFiles() {
  return state.files.filter((f) => !f.bad && !f.done)
}

function readTerms() {
  const checked = (field) => [...document.querySelectorAll(`input[name="${field}"]:checked`)].map((i) => i.value)
  return {
    modalities: checked('modalities'),
    purposes: checked('purposes'),
    modelClasses: checked('modelClasses'),
    peoplePresent: checked('peoplePresent')[0],
    compensation: $('compensation').value,
    rightsBasis: $('rightsBasis').value,
    captureProvenance: OFFERED_PROVENANCE.includes('self-attested') ? 'self-attested' : undefined,
    expiresAt: expiryFrom($('expiry').value),
    authorshipAttested: $('attest-authorship').checked,
    adultAttested: $('attest-adult').checked,
  }
}

function readVideoDetails() {
  return {
    tags: $('tags')
      .value.split(',')
      .map((t) => t.trim())
      .filter(Boolean),
    labels: [...document.querySelectorAll('input[name="labels"]:checked')].map((i) => i.value),
  }
}

function update() {
  const terms = readTerms()
  const details = readVideoDetails()
  const errors = [...termsErrors(terms), ...videoErrors(details)]
  if (state.trainingDenied && terms.purposes.includes('training'))
    errors.push('Your AI-usage preference denies training.')
  const files = readyFiles()
  if (files.some((f) => !cleanLine(f.title))) errors.push('Give every uploaded video a title.')
  const posts = state.posts.filter((p) => state.selected.has(p.uri))
  if (posts.some((p) => !cleanLine(postTitle(p)))) errors.push('Give every chosen post a title.')
  // No video chosen is the form's resting state (also right after signing): the
  // summary says so and the button stays off, but it is not listed as an error.
  const n = state.selected.size + files.length
  if (n) state.signed = 0
  const summary = $('summary')
  if (n && terms.modalities.length && terms.purposes.length && terms.modelClasses.length && terms.peoplePresent) {
    // Name the videos: what is signed must be visible here, not only in the list above.
    const names = [...posts.map((p) => cleanLine(postTitle(p))), ...files.map((f) => cleanLine(f.title))]
    const shown = names.slice(0, 5).map((t) => `“${t || 'untitled'}”`).join(', ')
    const more = names.length > 5 ? ` and ${names.length - 5} more` : ''
    // Each chosen post's own adult-content labels go into its record too.
    const postLabels = posts
      .map((p) => ({
        title: cleanLine(postTitle(p)) || 'untitled',
        labels: [...new Set(postSelfLabels(p.value))].filter((l) => SENSITIVE_SELF_LABELS.includes(l) && !details.labels.includes(l)),
      }))
      .filter((p) => p.labels.length)
    summary.replaceChildren(
      el('p', {}, `Videos: ${shown}${more}.`),
      ...summaryLines(terms, n, details, postLabels).map((line) => el('p', {}, line)),
    )
  } else if (!n && state.signed) {
    summary.textContent = `${signedLine(state.signed)} To add more, choose another video.`
  } else {
    summary.textContent = n ? 'Choose your terms.' : 'Choose at least one video and your terms.'
  }
  const list = $('errors')
  list.replaceChildren(...errors.map((e) => el('li', {}, e)))
  list.hidden = errors.length === 0
  // Never re-enabled while a run is in flight: a second click would sign twice.
  $('sign').disabled = errors.length > 0 || !n || state.signing
  const step = !n ? 2 : errors.length === 0 ? 4 : 3
  for (const li of document.querySelectorAll('.rail li')) {
    if (li.classList.contains(`r${step}`)) li.setAttribute('aria-current', 'step')
    else li.removeAttribute('aria-current')
  }
}

// -------------------------------------------------------------- actions ----

async function probe(bytes, mimeType) {
  return await new Promise((resolve) => {
    const url = URL.createObjectURL(new Blob([bytes], { type: mimeType || 'video/mp4' }))
    const video = document.createElement('video')
    const done = (value) => {
      URL.revokeObjectURL(url)
      resolve(value)
    }
    const timer = setTimeout(() => done({}), 10000)
    video.preload = 'metadata'
    video.muted = true
    video.addEventListener('loadedmetadata', () => {
      clearTimeout(timer)
      const durationMs = Number.isFinite(video.duration) ? Math.round(video.duration * 1000) : undefined
      done({ width: video.videoWidth || undefined, height: video.videoHeight || undefined, durationMs })
    })
    video.addEventListener('error', () => {
      clearTimeout(timer)
      done({})
    })
    video.src = url
  })
}

async function contributeOne(post, title, terms, details) {
  const label = postLabel(post).slice(0, 40)
  if (state.contributions.has(post.uri)) throw new Error('this post already has a consent; withdraw it first to sign again')
  log(`“${label}”: checking the video…`)
  if (Number.isFinite(post.blob.size) && post.blob.size > MAX_BLOB_BYTES) throw new Error('the video is too large')
  const res = await xrpc('com.atproto.sync.getBlob', { params: { did: state.did, cid: post.blob.cid } })
  const bytes = await readCapped(res, MAX_BLOB_BYTES)
  if ((await rawCid(bytes)) !== post.blob.cid) throw new Error("your server returned bytes that don't match the post")
  const twin = alreadyContributed(post.blob.cid)
  if (twin) throw new Error(`this exact video is already in consentvid as “${twin}”; withdraw that one first to sign it again`)
  // The stripper's own analysis, as a dry run (R2W-03): the post passes
  // only if all it would remove is what Bluesky's transcodes carry.
  const problems = postedVideoProblems(bytes)
  if (problems.length && !state.keepMetadata.has(post.uri)) {
    const named = scanMetadata(bytes).filter((l) => l !== UNKNOWN_CONTAINER && l !== DAMAGED)
    throw new MetadataError(
      `the video carries metadata or data this page can't confirm is harmless (${[...new Set([...named, ...problems])].join(', ')}). ` +
        "A post can't be changed: delete the post and post a cleaned copy, or use “Upload from my computer” instead (it cleans the file)",
      post.uri,
    )
  }
  const measured = await probe(bytes, post.blob.mimeType)
  const rkey = newTid()
  const createdAt = new Date().toISOString()
  const labels = [...new Set([...details.labels, ...postSelfLabels(post.value).filter((l) => SENSITIVE_SELF_LABELS.includes(l))])]
  const c = await buildContribution({
    did: state.did,
    rkey,
    postUri: post.uri,
    postCid: post.cid,
    post: post.value,
    video: { title, tags: details.tags, labels, probe: { size: bytes.length, ...measured } },
    terms,
    createdAt,
  })
  const out = await (await xrpc('com.atproto.repo.applyWrites', { body: c.body })).json()
  const stored = out && out.results && out.results[0] && out.results[0].cid
  if (stored && stored !== c.videoCid) {
    // The consent pins the video CID we computed; if the server stored the
    // record differently, the pair would be invalid: take both back.
    await xrpc('com.atproto.repo.applyWrites', { body: withdrawBody(state.did, rkey) })
    throw new Error('your server stored the record differently than expected; nothing was kept')
  }
  rememberSigned(c, rkey)
  state.selected.delete(post.uri)
  log(`“${label}”: consent signed.`, 'ok')
}

/** Adds a pair just written to the index (the account is read again after
 * the run; this covers a failed read). */
function rememberSigned(c, rkey) {
  const video = { uri: c.videoUri, value: c.video }
  const consent = { uri: `at://${state.did}/${CONSENT_NSID}/${rkey}`, value: c.consent }
  const entry = indexRecords({ [VIDEO_NSID]: [video], [CONSENT_NSID]: [consent] }, state.did).videos[0]
  state.index.videos.push(entry)
  if (entry.postUri) state.contributions.set(entry.postUri, [...(state.contributions.get(entry.postUri) || []), entry])
  else state.others.unshift(entry)
}

async function uploadBlob(bytes, mimeType) {
  const res = await state.session.fetchHandler('/xrpc/com.atproto.repo.uploadBlob', {
    method: 'POST',
    headers: { 'content-type': mimeType },
    body: bytes,
  })
  if (!res.ok) {
    let err = {}
    try {
      err = await res.json()
    } catch {
      /* not JSON */
    }
    if (res.status === 413 || /too ?large/i.test(`${err.error} ${err.message}`)) {
      throw new Error('your server refused the file as too large (some servers accept only a few MB)')
    }
    throw new XrpcError(res.status, err.error, err.message)
  }
  const out = await res.json()
  const b = out && out.blob
  const cid = b && b.ref && b.ref.$link
  if (!cid || !Number.isInteger(b.size)) throw new Error('your server accepted the upload but did not confirm the stored file')
  return { cid, mimeType: b.mimeType, size: b.size }
}

async function contributeFile(f, title, terms, details) {
  const mime = uploadMime(f.file)
  setFile(f, 'Reading the file…', true)
  let bytes = new Uint8Array(await f.file.arrayBuffer())
  const original = await probe(bytes, mime)
  if (isMp4(bytes)) {
    setFile(f, 'Removing identifying metadata (no re-encoding)…', true)
    try {
      const stripped = stripMp4(bytes)
      bytes = stripped.bytes
      log(`“${title}”: removed ${stripped.removed.join(', ')}.`)
    } catch (e) {
      if (!(e instanceof Mp4Error)) throw e
      if (!state.keepMetadata.has(f.id)) {
        throw new MetadataError(
          `its metadata can't be removed in the browser (${e.message}); use the consentvid command-line tool`,
          f.id,
        )
      }
    }
  } else if (!state.keepMetadata.has(f.id)) {
    // WebM, Matroska, AVI, MPEG: the browser can't rewrite these containers.
    throw new MetadataError(
      'only MP4 and MOV files can be cleaned of identifying metadata in the browser. Convert it to MP4 or use the ' +
        'consentvid command-line tool',
      f.id,
    )
  }
  const found = scanMetadata(bytes)
  if (found.length && !state.keepMetadata.has(f.id)) {
    throw new MetadataError(`the file still carries identifying metadata (${found.join(', ')})`, f.id)
  }
  const measured = await probe(bytes, mime)
  if (original.width && !measured.width) throw new Error("the browser can no longer read the cleaned file's video dimensions; nothing was uploaded")
  const cid = await rawCid(bytes)
  const twin = alreadyContributed(cid)
  if (twin) {
    throw new Error(
      `this exact file is already in consentvid as “${twin}”, so nothing was uploaded. To change its terms, withdraw that one first`,
    )
  }
  setFile(f, `Uploading ${mb(bytes.length)} to your server…`, true)
  const blob = await uploadBlob(bytes, mime)
  if (blob.cid !== cid || blob.size !== bytes.length) throw new Error('your server stored different bytes than were sent')
  setFile(f, 'Signing…', true)
  const rkey = newTid()
  const createdAt = new Date().toISOString()
  const c = await buildUploadContribution({
    did: state.did,
    rkey,
    video: { title, mimeType: mime, blob, tags: details.tags, labels: details.labels, probe: measured },
    terms,
    createdAt,
  })
  // The blob is referenced from here on; an unreferenced blob is deleted by
  // the server after a while, so a failure below leaves nothing behind.
  const out = await (await xrpc('com.atproto.repo.applyWrites', { body: c.body })).json()
  const stored = out && out.results && out.results[0] && out.results[0].cid
  if (stored && stored !== c.videoCid) {
    await xrpc('com.atproto.repo.applyWrites', { body: withdrawBody(state.did, rkey) })
    throw new Error('your server stored the record differently than expected; nothing was kept')
  }
  rememberSigned(c, rkey)
  f.done = true
  setFile(f, 'Uploaded and consent signed.')
  log(`“${c.video.title}”: uploaded and consent signed.`, 'ok')
}

// Shown when the double-click guard does not count a click (R2W-06d), so a
// keyboard, switch or screen-reader user whose click arrives like a mouse
// click is not left wondering.
const GUARD_TEXT =
  'That click was not counted: this button accepts only a deliberate click (a protection against hidden ' +
  'double-click tricks). Move the pointer onto the button and click again, or use the Enter key.'

const plans = new WeakMap() // Confirm-withdraw button -> the plan it shows

function planText(plan, target) {
  const what = target.post ? 'this post' : target.consent ? 'this consent' : 'this video'
  const n = (k) => `${k} record${k === 1 ? '' : 's'}`
  let text = plan.twins
    ? `Withdrawing deletes ${n(plan.records)} from your account: ${n(plan.primary)} for ${what}, and ` +
      `${n(plan.twins)} of your other contribution${plan.twins > 2 ? 's' : ''} of the same video file ` +
      '(the same bytes: withdrawn together, as the command-line tool does).'
    : `Withdrawing deletes ${n(plan.records)} for ${what} from your account.`
  if (plan.deletes.some((d) => d.version === 1)) {
    text += ' Some are in the older record format: if your sign-in does not allow deleting them, this page says so and they stay.'
  }
  return `${text} Click “Confirm withdraw” to delete them.`
}

function showPlan(button, status, plan, target, prefix = '') {
  plans.set(button, plan)
  button.dataset.confirm = 'yes'
  button.dataset.shownAt = String(Date.now())
  button.textContent = `Confirm withdraw (${plan.records} record${plan.records === 1 ? '' : 's'})`
  button.setAttribute('aria-label', button.getAttribute('aria-label').replace(/^(Confirm withdraw[^:]*|Withdraw)/, button.textContent))
  status.textContent = prefix + planText(plan, target)
}

async function deleteRecords(plan) {
  const writes = (list) => ({
    repo: state.did,
    writes: list.map((d) => ({ $type: 'com.atproto.repo.applyWrites#delete', collection: d.collection, rkey: d.rkey })),
  })
  // Current records in one commit: all or none. Version-1 records need a
  // permission the fine-grained sign-in does not hold, so they go in a
  // second commit whose failure leaves the first intact.
  const current = plan.deletes.filter((d) => d.version !== 1)
  const legacy = plan.deletes.filter((d) => d.version === 1)
  if (current.length) await xrpc('com.atproto.repo.applyWrites', { body: writes(current) })
  if (legacy.length) {
    try {
      await xrpc('com.atproto.repo.applyWrites', { body: writes(legacy) })
    } catch (e) {
      return { legacyError: e, legacy }
    }
  }
  return { legacyError: null, legacy }
}

/** Withdraw (R2W-01, R2W-02, R2W-06c). The first click reads the account
 * again and shows what will be deleted, with the real number of records;
 * the second, a deliberate click, reads it again and deletes exactly that,
 * or shows the new plan if it changed in between. Then it reads the account
 * once more to confirm that nothing for the target is left. */
async function withdrawClick(target, button, status, event) {
  if (state.signing) return
  if (button.dataset.confirm === 'yes' && !guard.allows(event, Number(button.dataset.shownAt))) {
    status.textContent = GUARD_TEXT
    return
  }
  button.disabled = true
  status.textContent = 'Checking your records…'
  let plan
  try {
    await loadContributions()
    plan = withdrawalPlan(state.index, target)
  } catch (e) {
    status.textContent = `Couldn’t read your records (${e.message}). Nothing was deleted; try again.`
    button.disabled = false
    return
  }
  if (!plan.records) {
    notice('Nothing to withdraw: those records are no longer in your account.', 'ok')
    renderAll()
    return
  }
  const shown = plans.get(button)
  if (button.dataset.confirm !== 'yes' || !shown || !samePlan(plan, shown)) {
    const prefix = button.dataset.confirm === 'yes' ? 'What would be deleted changed since you clicked. ' : ''
    showPlan(button, status, plan, target, prefix)
    button.disabled = false
    return
  }
  let msg
  let kind = 'ok'
  try {
    const { legacyError, legacy } = await deleteRecords(plan)
    let left = null
    try {
      await loadContributions()
      left = withdrawalPlan(state.index, target).records
    } catch {
      /* the deletion went through; the check below is best effort */
    }
    const deleted = plan.records - (legacyError ? legacy.length : 0)
    msg =
      `Consent withdrawn: ${deleted} consentvid record${deleted === 1 ? ' was' : 's were'} deleted` +
      `${target.post ? '; your Bluesky post is unchanged' : ''}. Datasets that re-check consent drop the video; ` +
      'copies made before may persist. Your server deletes an uploaded file unless another record in your account uses it.'
    if (legacyError) {
      kind = 'error'
      const why =
        `${legacy.length} record${legacy.length === 1 ? '' : 's'} in the older format could not be deleted ` +
        `(${legacyError.message}); they stay public. Sign out and in again (the page now asks for ` +
        'permission to delete them), or delete them with the command-line tool ' +
        `(consentvid revoke <uri>): ${legacy.map((d) => d.uri).join(', ')}`
      msg = deleted ? `${msg} ${why}` : `Withdrawing failed — ${why}`
    } else if (left) {
      kind = 'error'
      msg += ` But ${left} record${left === 1 ? ' is' : 's are'} still listed for it in your account; withdraw again.`
    }
  } catch (e) {
    msg = `Withdrawing failed — ${e.message}. Nothing was deleted.`
    kind = 'error'
  }
  state.signed = 0
  notice(msg, kind)
  log(msg, kind === 'ok' ? 'ok' : 'bad')
  renderAll()
}

function renderAll() {
  renderPosts()
  renderOthers()
  renderFiles()
  update()
}

// A video refused for metadata the page cannot remove. The user may publish
// that one video unchanged, by asking for it explicitly, for the next run only.
class MetadataError extends Error {
  constructor(message, key) {
    super(message)
    this.key = key
  }
}

function overrideButton(key, name) {
  return el(
    'button',
    {
      class: 'btn ghost small',
      type: 'button',
      onclick: (e) => {
        state.keepMetadata.add(key)
        e.currentTarget.replaceWith(el('span', { class: 'muted' }, ' Will be published unchanged when you sign again.'))
      },
    },
    `Publish “${name}” unchanged anyway (its metadata becomes public and is copied into datasets; not recommended)`,
  )
}

function logFailure(text, e, key, name) {
  log(text, 'bad')
  if (e instanceof MetadataError) $('log').lastElementChild.append(' ', overrideButton(key, name))
}

// While a run is in flight, nothing that is signed can change (R2W-06b):
// the terms, titles, selection, files and every Withdraw button are
// disabled. (Rows rendered meanwhile are created disabled.)
function lockInputs(on) {
  const controls = document.querySelectorAll(
    '#terms input, #terms select, #posts input, #files input, #files button, #file, #more, #others button, #records button',
  )
  for (const c of controls) {
    if (on && !c.disabled) {
      c.disabled = true
      c.dataset.locked = '1'
    } else if (!on && c.dataset.locked) {
      c.disabled = false
      delete c.dataset.locked
    }
  }
  $('drop').classList.toggle('locked', on)
}

async function signSelected(event) {
  if (state.signing) return
  if (!guard.allows(event)) {
    $('sign-note').textContent = GUARD_TEXT
    return
  }
  $('sign-note').textContent = ''
  // What is signed is what the summary shows now: terms, selection and
  // titles are read once, here, and the inputs are locked until the end.
  const terms = readTerms()
  const details = readVideoDetails()
  const posts = state.posts.filter((p) => state.selected.has(p.uri)).map((post) => ({ post, title: cleanLine(postTitle(post)) }))
  const files = readyFiles().map((f) => ({ f, title: cleanLine(f.title) }))
  state.signing = true
  lockInputs(true)
  update()
  $('log').replaceChildren()
  let signed = 0
  try {
    // Another tab or the CLI may have signed since the page loaded.
    await loadContributions()
    for (const { post, title } of posts) {
      try {
        await contributeOne(post, title, terms, details)
        signed++
      } catch (e) {
        const name = postLabel(post).slice(0, 40)
        logFailure(`“${name}”: not signed — ${e.message}.`, e, post.uri, name)
      }
    }
    for (const { f, title } of files) {
      try {
        await contributeFile(f, title, terms, details)
        signed++
      } catch (e) {
        setFile(f, `Not uploaded: ${e.message}.`)
        const name = title || 'upload'
        logFailure(`“${name}”: not uploaded — ${e.message}.`, e, f.id, name)
      }
    }
    await loadContributions().catch(() => {})
  } catch (e) {
    log(`Nothing was signed: ${e.message}.`, 'bad')
  } finally {
    // An "unchanged anyway" choice covers one run only.
    state.keepMetadata.clear()
    state.signing = false
    lockInputs(false)
  }
  state.files = state.files.filter((f) => !f.done)
  state.signed = signed
  renderAll()
  const failed = posts.length + files.length - signed
  const notSigned = `${failed} video${failed === 1 ? ' was' : 's were'} not signed: the reasons are under “Review and sign”.`
  if (failed) notice(signed ? `${signedLine(signed)} ${notSigned}` : notSigned, 'error')
  else if (signed) notice(`${signedLine(signed)} You can withdraw at any time.`, 'ok')
}

// ----------------------------------------------------------------- main ----

async function main() {
  const params = new URLSearchParams(location.search)
  const postParam = params.get('post')
  state.deepLink = postParam ? parsePostParam(postParam) : null
  if (postParam && !state.deepLink) notice('The post link is not valid.', 'error')

  state.client = await makeClient()
  if (!state.client) return
  let result
  try {
    result = await state.client.init()
  } catch (e) {
    notice(callbackErrorText(e), 'error')
  }
  let expectedDid = null
  if (result && result.state) {
    try {
      const saved = JSON.parse(result.state)
      if (saved && saved.post && !state.deepLink) state.deepLink = parsePostParam(saved.post)
      if (saved && typeof saved.did === 'string') expectedDid = saved.did
    } catch {
      /* not ours */
    }
  }
  // The account that signed in must be the one whose handle was typed.
  if (result && result.state && expectedDid !== result.session.did) {
    state.signingOut = true
    await result.session.signOut().catch(() => {})
    state.signingOut = false
    result = null
    notice('You approved a different account than the handle you typed, so you were signed out. Sign in again.', 'error')
  }
  if (state.deepLink && !postParam) {
    history.replaceState(null, '', `${location.pathname}?post=${encodeURIComponent(state.deepLink.uri)}`)
  }

  if (!result) {
    $('signin').hidden = false
    if (state.deepLink) {
      $('deeplink-note').textContent = 'Sign in as the author of the linked post to contribute it.'
      $('deeplink-note').hidden = false
    }
    $('signin-form').addEventListener('submit', async (e) => {
      e.preventDefault()
      const handle = str($('handle').value).trim().replace(/^@/, '')
      if (!handle) return
      notice('Redirecting to your server…')
      try {
        await signIn(handle)
      } catch (err) {
        notice(`Could not start sign-in: ${err.message}`, 'error')
      }
    })
    return
  }

  state.session = result.session
  state.did = result.session.did
  // The header shows the handle; the DID is the fallback until the lookup answers, and stays as the tooltip.
  $('who').textContent = state.did
  $('who').title = state.did
  $('who').hidden = false
  xrpc('com.atproto.repo.describeRepo', { params: { repo: state.did } })
    .then((res) => res.json())
    .then((repo) => {
      if (repo && typeof repo.handle === 'string' && repo.handle && repo.handle !== 'handle.invalid') {
        $('who').textContent = `@${repo.handle}`
        $('who').classList.remove('mono')
      }
    })
    .catch(() => {})
  $('signout').hidden = false
  $('signout').title = 'You stay signed in on this browser until you sign out.'
  $('signout').addEventListener('click', async () => {
    state.signingOut = true
    try {
      await state.session.signOut()
    } finally {
      location.assign(location.pathname)
    }
  })

  // Say so when the session holds the broad permission (the user agreed to it).
  state.session
    .getTokenInfo(false)
    .then((info) => {
      if (str(info && info.scope).split(' ').includes('transition:generic')) {
        $('scope-note').textContent =
          'You signed in with the broader permission (transition:generic). This page still writes only ' +
          'org.consentvid.* records; sign out when you are done.'
        $('scope-note').hidden = false
      }
    })
    .catch(() => {})

  try {
    notice('Loading your account…')
    if (!(await loadAccount())) {
      notice('')
      return
    }
    await loadPosts(POST_PAGES_FIRST)
    await loadDeepLinkedPost()
    if (!$('notice').classList.contains('error')) notice(state.deepLinkNote || '')
  } catch (e) {
    notice(
      `Couldn't read your account (${e.message}). Nothing can be signed until it can be checked; reload to retry.`,
      'error',
    )
    return
  }
  renderChoices()
  renderPosts()
  renderOthers()
  renderFiles()
  $('contribute').hidden = false
  for (const tab of [$('tab-posts'), $('tab-upload')]) {
    tab.addEventListener('click', () => {
      for (const t of [$('tab-posts'), $('tab-upload')]) {
        const on = t === tab
        t.setAttribute('aria-pressed', String(on))
        $(t.getAttribute('aria-controls')).hidden = !on
      }
    })
  }
  // Below 900px the per-video record cards fold away under the summary.
  if (matchMedia('(max-width: 899px)').matches) $('sum-side').open = false
  $('file').addEventListener('change', (e) => {
    addFiles([...e.target.files])
    e.target.value = ''
  })
  const drop = $('drop')
  drop.addEventListener('dragover', (e) => {
    e.preventDefault()
    drop.classList.add('over')
  })
  drop.addEventListener('dragleave', () => drop.classList.remove('over'))
  drop.addEventListener('drop', (e) => {
    e.preventDefault()
    drop.classList.remove('over')
    addFiles([...(e.dataTransfer?.files || [])])
  })
  $('terms').addEventListener('input', update)
  $('more').addEventListener('click', async () => {
    $('more').disabled = true
    try {
      await loadPosts(POST_PAGES_FIRST)
    } catch (e) {
      notice(`Couldn't load more posts: ${e.message}`, 'error')
    }
    $('more').disabled = false
    renderPosts()
  })
  $('sign').addEventListener('click', signSelected)
  update()
}

main().catch((e) => notice(`This page could not start (${e.message}). Reload to try again.`, 'error'))
