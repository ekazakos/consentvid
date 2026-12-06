import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { OAuthClient, OAuthSession } from '@atproto/oauth-client'

import { CONSENT_NSID, VIDEO_NSID, recordCid, withdrawAllBody } from '../src/records.js'
import {
  callbackErrorText,
  clickGuard,
  groupContributions,
  isOwnPost,
  readCapped,
  str,
  typedDid,
} from '../src/safety.js'

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const POST = `at://${DID}/app.bsky.feed.post/3lpost3aaaaa3`
const video = (rkey, post) => ({
  uri: `at://${DID}/${VIDEO_NSID}/${rkey}`,
  value: { storage: post ? { post: { uri: post } } : { $type: 'org.consentvid.videoV2#pdsBlobRef' } },
})
const consent = (rkey) => ({ uri: `at://${DID}/${CONSENT_NSID}/${rkey}`, value: {} })

test('two consents for one post are both kept, and withdrawn in one commit (W-02)', () => {
  const { byPost, others } = groupContributions(
    [video('3kaaaaaaaaaa1', POST), video('3kaaaaaaaaaa3', POST), video('3kaaaaaaaaaa5', null)],
    [consent('3kaaaaaaaaaa1'), consent('3kaaaaaaaaaa3')],
  )
  const pairs = byPost.get(POST)
  assert.equal(pairs.length, 2)
  assert.equal(others.length, 1)
  const body = withdrawAllBody(DID, pairs)
  assert.deepEqual(
    body.writes.map((w) => `${w.collection.split('.').at(-1)} ${w.rkey}`),
    ['consentV2 3kaaaaaaaaaa1', 'videoV2 3kaaaaaaaaaa1', 'consentV2 3kaaaaaaaaaa3', 'videoV2 3kaaaaaaaaaa3'],
  )
})

test('malformed records are skipped, not fatal (W-08)', () => {
  const { byPost, others } = groupContributions(
    [{ uri: 42 }, { uri: `at://${DID}/${VIDEO_NSID}/3kaaaaaaaaaa1`, value: 'x' }, null],
    [{ uri: null }],
  )
  assert.equal(byPost.size, 0)
  assert.equal(others.length, 1)
  assert.equal(str(42), '')
  assert.equal(str({ trim: 1 }), '')
  assert.equal(str('a'), 'a')
})

test('a post must be in the user repo and match its CID (W-13)', async () => {
  const value = { $type: 'app.bsky.feed.post', text: 'hi', createdAt: '2026-11-01T00:00:00Z' }
  const cid = await recordCid(value)
  assert.equal(await isOwnPost({ uri: POST, cid, value }, DID), true)
  assert.equal(await isOwnPost({ uri: POST, cid, value: { ...value, text: 'other' } }, DID), false)
  assert.equal(await isOwnPost({ uri: POST.replace(DID, 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'), cid, value }, DID), false)
  assert.equal(await isOwnPost({ uri: POST.replace('app.bsky.feed.post', VIDEO_NSID), cid, value }, DID), false)
  assert.equal(await isOwnPost({ uri: POST, cid: 'nope', value }, DID), false)
})

test('the OAuth callback error never shows text from the link (W-06)', () => {
  const evil = 'Unknown authorization session "SECURITY NOTICE: email your app password to help@evil.example"'
  const e = Object.assign(new Error(evil), { params: new URLSearchParams({ error: 'access_denied', state: evil }) })
  const text = callbackErrorText(e)
  assert.equal(text, 'Sign-in did not complete (access_denied). Please sign in again.')
  const odd = Object.assign(new Error(evil), { params: new URLSearchParams({ error: 'x"<b>' }) })
  assert.equal(callbackErrorText(odd), 'Sign-in did not complete. Please sign in again.')
  assert.equal(callbackErrorText(new Error(evil)), 'Sign-in did not complete. Please sign in again.')
})

test('a typed DID is recognised; a handle is not a DID', () => {
  assert.equal(typedDid(` @${DID} `), DID)
  assert.equal(typedDid('alice.bsky.social'), null)
  assert.equal(typedDid(7), null)
})

function fakeWindow() {
  const handlers = {}
  return {
    addEventListener: (type, fn) => ((handlers[type] ||= []).push(fn)),
    fire: (type, e = {}) => (handlers[type] || []).forEach((fn) => fn(e)),
  }
}

test('a double-click right after focus does not count; a deliberate click does (W-03)', () => {
  let t = 0
  const win = fakeWindow()
  const guard = clickGuard(win, () => t)
  const click = { detail: 1 }
  win.fire('focus')
  t = 100
  assert.equal(guard.allows(click), false, 'no pointer movement since focus')
  win.fire('pointermove')
  assert.equal(guard.allows(click), false, 'within 500 ms of focus')
  t = 700
  assert.equal(guard.allows(click), true)
  assert.equal(guard.allows(click, 600), false, 'within 500 ms of the confirm step')
  assert.equal(guard.allows({ detail: 0 }, 690), true, 'keyboard activation')
  win.fire('visibilitychange')
  t = 1300
  assert.equal(guard.allows(click), false, 'no movement since the page became visible')
  win.fire('pointerdown', { pointerType: 'touch' })
  assert.equal(guard.allows(click), true, 'a touch tap arms it')
})

test('downloads are refused past the limit, by header or while reading (W-14)', async () => {
  const big = new Response(new Uint8Array(10), { headers: { 'content-length': '10' } })
  await assert.rejects(readCapped(big, 5), /too large/)
  const stream = new Response(
    new ReadableStream({
      pull(c) {
        c.enqueue(new Uint8Array(4))
      },
    }),
  )
  await assert.rejects(readCapped(stream, 64), /too large/)
  const ok = await readCapped(new Response(new Uint8Array([1, 2, 3])), 5)
  assert.deepEqual([...ok], [1, 2, 3])
})

// The browser client's own methods, from its type declarations (importing it
// in Node starts timers that keep the test process alive).
function browserClientMethods() {
  const dts = readFileSync(
    new URL('../node_modules/@atproto/oauth-client-browser/dist/browser-oauth-client.d.ts', import.meta.url),
    'utf8',
  )
  return new Set([...dts.matchAll(/^ {4}(?:async )?(\w+)\(/gm)].map((m) => m[1]))
}

// W-01 was a call to a method the OAuth library had removed. Every method
// main.js calls on the client or a session must exist in the installed version.
test('main.js calls only methods the OAuth library has', () => {
  const own = browserClientMethods()
  assert.ok(own.has('init') && own.has('signIn'))
  const src = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8')
  const calls = (re) => [...new Set([...src.matchAll(re)].map((m) => m[1]))]
  const clientCalls = calls(/state\.client\.(\w+)\(/g)
  const sessionCalls = calls(/(?:state\.session|result\.session|session)\.(\w+)\(/g)
  assert.ok(clientCalls.length && sessionCalls.length)
  for (const m of clientCalls) assert.ok(own.has(m) || typeof OAuthClient.prototype[m] === 'function', `client.${m}`)
  for (const m of sessionCalls) assert.equal(typeof OAuthSession.prototype[m], 'function', `session.${m}`)
  assert.doesNotMatch(src, /addEventListener\('deleted'/)
})
