# ConsentVid hashtag bot

A Cloudflare Worker that replies, once, to Bluesky video posts that ask for it.
The reply links to the consent page for that exact video:
`https://consentvid.org/app/?post=<at-uri>`.

**Status: deployed** as @consentvid.org. `wrangler.toml` ships with `DRY_RUN = "false"`, so a plain deploy posts real replies; see step 8 for a dry run. To update the deployed bot, follow [Updating a deployed bot](#updating-a-deployed-bot) exactly: the order matters.

## What it does

A cron trigger runs it every minute. Each run:

1. **Finds candidates** and queues them in D1, in the same write that moves its read positions, so a run that fails later loses none:
   - **Mentions** of the bot, from `app.bsky.notification.listNotifications`:
     - A mention in a video post links that post.
     - A mention in a reply under the author's **own** video post links the video post. The reply goes under the mention, and the thread root is kept.
     - A mention under someone else's video is ignored. Only the author can consent to their video.
     - Mentions are read 10 a page, so that the posts they reply under can be looked up in one `getPosts` call.
   - **Posts tagged `#consentvid`** that carry a video, from `app.bsky.feed.searchPosts`:
     - The query is `q=#consentvid`, `tag=consentvid`, `sort=latest`, 100 posts a page, in a time window (`since`, `until`) that stays fixed until the bot has read all of it. Each new window starts 15 minutes before the previous one ended (the search index can lag), and never more than 48 hours back.
     - The tag counts whether it is a rich-text facet or in the record's `tags` field, in any case.
     - The video counts as `app.bsky.embed.video` or as the media of `recordWithMedia`.
   - If there are more new mentions or tagged posts than two pages, the next run carries on from where this one stopped. A flood of ordinary tagged posts is read at up to 200 a minute, so it delays new videos by minutes, not hours.
   - **Large posts:** the App View returns the records strangers wrote, and a page of them can be over the 256 KB cap on one App View answer (below). Such a page is asked for again in smaller pages (100, 20, 5, then 1 tagged post; 10, 5, then 1 mention), and the smaller size holds until that catch-up is done, with up to 4 calls per source in a run. Large posts therefore slow the reading down but do not stop it: 70 tagged posts at the post format's size limits (22 KB each) delay a post behind them by about 5 minutes. A single post over 256 KB on its own is stepped past: the search moves the upper end of its window below it, in steps of 1, 2, 4, … seconds, so the posts between it and the new upper end are missed; for mentions, that catch-up ends there, so unread mentions older than it are missed. A run logs `oversized` when this happens.
   - Authors carrying a `bot` label are not queued.
   - One account can have at most 10 videos waiting at a time; further ones are not queued.
2. **Takes a few queued videos** and reads each post again just before replying. It skips:
   - its own posts;
   - videos it already handled (D1 `videos`, keyed by the video post, so each video gets at most one reply however it was found);
   - authors carrying a `bot` label (checked again, in case the label came later);
   - authors who block the bot or whom it blocks, posts whose author turned replies off, and posts or authors with a moderation label (`!hide`, `!warn`, `spam`, `porn`, `sexual`, `nudity`, `graphic-media`);
   - posts in someone else's thread. When the post is a reply, the bot reads the thread above it from the App View (`app.bsky.feed.getPostThread`, at most 10 posts up) and replies only if every post from it up to the thread's first post is the author's own, each names the next as its parent and the same first post as its root, and that first post is the root the reply names. A post above that is missing, blocked or not shown, a longer chain, or an answer over 64 KB means no reply; a failed lookup fails that attempt, so the bot never replies unchecked;
   - posts over 48 hours old;
   - videos that already have an `org.consentvid.videoV2` record whose `#bskyPostRef` points at that post. This is read from the author's own PDS, found through `plc.directory` (for `did:plc` accounts) or the account's own domain (`did:web`). The bot reads the newest records first, at most 2 pages of 25 records of at most 64 KB each, and stops at records older than the post. If the check does not fit in that (a DID document over 16 KB, a bigger page, or more than 50 records created since the post), the video is skipped rather than answered unchecked;
   - authors over the per-author daily limits (their videos wait in the queue, for at most 48 hours).
3. **Replies:**
   - posts a proper reply, with UTF-8 byte-offset link facets, `langs: ["en"]`, under 300 graphemes;
   - or, with `DRY_RUN`, only counts the reply it would post (the run summary's `replied`).

**Limits** (all in `wrangler.toml` `[vars]`, except the waiting limit):

| Limit | Default |
|---|---|
| Replies per run | 4 |
| Replies per UTC day | 300 |
| Replies per author per UTC day | 5 |
| Videos worked on per author per UTC day (answered, skipped or failed) | 10 |
| Videos waiting per author | 10 (in `src/bot.js`) |

**Failure handling:**
- A video is tried at most 3 times in total. The attempt is counted, against the video and against its author's daily limit, before the work starts, so a run that dies on a video has still counted it.
- Videos not reached because of a cap, a rate limit or the run's budget stay queued for a later run, for at most 48 hours after they were queued; then they expire.
- On HTTP 429 from the bot's own PDS or the App View, the bot pauses until `ratelimit-reset` (or `Retry-After`), at least a minute and at most an hour, and the pause costs no attempt. A 429 from an author's PDS only fails that post.
- Each reply's record key is chosen and stored before posting. If the answer to the post is lost (a timeout or a 5xx), the retry first looks for the reply under that key, so it is never posted twice. A row whose reply may be out is never re-queued, and a dry run leaves it alone. Once such a row is final (no more attempts), the bot looks the key up in its own repo (`com.atproto.repo.getRecord`) a day after the last attempt: if the reply is there, the row counts as answered; if not, the key is cleared and the row is deleted like any unanswered one (see below).
- Runs never overlap: each holds a lease in D1, and each video is claimed before it is worked on.
- Responses are size-capped before they are parsed: 1 MB from the bot's own PDS (its session, posting and record lookups), 256 KB for each App View answer (a page of posts or notifications, `getPosts`) and 64 KB for a thread, 64 KB per page from an author's PDS, 16 KB for a DID document. A body over its cap is dropped unread and undecoded.
- A run parses at most 1.25 MB of App View answers in all, because parsing is what costs CPU (the Free plan allows 10 ms a run). Each step may start an App View call only while that total stays within its share even if the answer is as large as allowed: mentions and the posts they reply under up to 512 KB, the search up to 768 KB, the fresh views before replying up to 1 MB, the thread checks the rest. Work that does not fit waits for the next run, without spending an attempt. In Node on a laptop, decoding and parsing the full 1.25 MB of facet-heavy posts takes about 5.5 ms, so a worst-case run costs about 6 to 7 ms of CPU; the test run in `test/round3.test.js`, whose answers are each as large as allowed, costs about 6 ms (before this bound, the auditor measured 11 ms for such a run).
- A failed run is reported as an error in the Worker's Cron Events.

**Logs:** Workers Logs are on (for operations). A run logs a one-line summary of counts (queued, worked on, replied, skipped, failed, unconfirmed replies settled, oversized posts stepped past, subrequests, KB of App View answers parsed) and, on failure, a fixed error class such as `app.bsky.feed.searchPosts: HTTP 502` or `TimeoutError`. Logs and the errors shown in Cron Events never hold post addresses, DIDs, handles or text from a server. Traces, which would record request URLs, are off.

**Login:**
- The session is cached in D1, its tokens encrypted (AES-GCM) with the `SESSION_KEY` secret and bound to the bot's DID and PDS address. The bot calls `refreshSession` when the access token expires.
- It falls back to `createSession` at most once every 10 minutes, because createSession is tightly rate-limited.
- Calls go to the account's own PDS, and App View reads are proxied with `atproto-proxy`.

**Network contacts:** `bsky.social` (login), the bot account's own PDS (posting, looking up its own replies, and App View reads through it), `plc.directory` or an author's own domain (`did:web`) to find the author's PDS, and the author's PDS (the "already contributed?" check). Nothing else.

**Why polling instead of the firehose:** it is free and has no server to keep alive. Missed time is caught up automatically: if the Worker is down for an hour, the next run searches that hour.

## What it stores, and for how long

In its D1 database, per video post it handles: the video post's address and the address of the post it answers (both contain the author's DID), the author's DID, the status, the number of attempts, an error class, the record key and address of its reply, and timestamps. Once a day (in a normal run):

- rows of videos it did not answer are deleted 30 days after the last attempt. When an attempt's outcome is unknown (posting failed, or the run died, after the reply's record key was stored), the bot first looks that key up in its own repo, a day after the last attempt: the row then counts as answered if the reply is there, and as unanswered if not. This lookup is a request to Bluesky, so it happens only while the bot is not paused;
- after 90 days, answered rows (and any whose lookup has not succeeded yet) are reduced to the video's address, status, attempts and date, kept indefinitely so the bot never replies twice;
- daily reply and attempt counts per account (author DID and day) are kept at most 3 days.

Also in D1: its read positions, the run lease, the daily total, and its own session.

These deletions happen only while the cron runs. To stop the bot, use `PAUSED` (below), which keeps them going; removing the cron schedule (`crons = []`) stops the retention promises too. Deleted rows can still be restored with D1 Time Travel for its retention window (7 days on the Free plan, per Cloudflare's docs).

## Cost

It runs on Cloudflare's **free plan**:

| Resource | Bot usage | Free-plan allowance |
|---|---|---|
| Worker requests | ~1,440 cron runs/day | 100,000 per day |
| Subrequests (fetches and D1 queries) | At most 45 per run: about 10 for the run itself (up to about 20 while catching up or reading large posts in smaller pages), 6 per reply (at most 9: one more each for a retry, a reply inside the author's own thread, or a post looked up on its own after an answer over its cap) | 50 per run |
| D1 storage | One row per video; see above | 5 GB |
| D1 reads/writes | A few rows per reply; each run reads only the videos still waiting (at most 10 per account, for at most 48 hours). Once a day (hourly while unconfirmed replies remain) one scan of the whole table for unconfirmed replies | 5M reads, 100k writes per day |
| CPU time | Mostly waiting on the network, which doesn't count; parsing is bounded by the size caps and the 1.25 MB of App View answers a run may parse (about 6 to 7 ms in the worst case in Node; see "Failure handling" above) | 10 ms per run |

Bluesky's API is free. Posting is limited to about 1,666 records an hour, far above the daily cap.

The subrequest budget assumes that a D1 batch counts as one subrequest; Cloudflare does not document this, so the bot keeps 5 in hand. The CPU figure is from Node on a laptop, not from workerd on Cloudflare; `npx wrangler tail` shows the real CPU time of each run. On the Workers Paid plan, where D1 allows 1,000 queries per run, `MAX_PER_RUN` can go higher.

## Wiring it up later

You need Node 22.13 or later and the Cloudflare account that already holds R2.

1. **Create the bot account** on bsky.app, for example with an email alias. Set a profile picture if you like.
2. **Use the domain as its handle:** in Bluesky, go to Settings → Handle → "I have my own domain" and enter `consentvid.org`.
   - Bluesky shows a TXT value.
   - In Namecheap, go to Domain List → consentvid.org → Advanced DNS, and add a TXT record:
     - Host: `_atproto`
     - Value: `did=did:plc:…`, exactly as Bluesky shows it.
   - Leave the existing `_lexicon` and `_github-pages-challenge-…` records alone.
   - Click "Verify" in Bluesky.
3. **App password:** in Bluesky, go to Settings → Privacy and security → App passwords → Add. Leave "Allow access to your direct messages" **off**: the bot doesn't need it. Don't use the account password.
4. **Check the lock, install and log in to Cloudflare.** The first command uses only Node's standard library and fails if any locked package version is under 7 days old; `npm run deploy` and `npm run migrate` run the same check first and stop if it fails.
   ```sh
   cd bot
   npm run check-lock-age
   npm ci --ignore-scripts
   npx wrangler login
   ```
   Better than `wrangler login`, which gives this machine access to your whole Cloudflare account: an API
   token limited to the bot. In the Cloudflare dashboard, go to My Profile → API Tokens → Create Token →
   Create Custom Token, and give it only these permissions:
   - Account · Workers Scripts · Edit (deploy, cron trigger, secrets)
   - Account · D1 · Edit (migrations)
   - Account · Workers Tail · Read (`wrangler tail`)
   - Account · Account Settings · Read, User · Memberships · Read, User · User Details · Read (wrangler
     reads which account it is in)

   Under Account Resources, include only your account. Keep the token in a password manager, never in a
   file in this folder, and pass it only to the commands that need it, e.g.
   `CLOUDFLARE_API_TOKEN=<token> npm run deploy`. Then remove the full-account login with
   `npx wrangler logout`. If a command reports a missing permission, add exactly that one to the token.
5. **Create the database** and put the printed `database_id` into `wrangler.toml`:
   ```sh
   npx wrangler d1 create consentvid-bot
   npm run migrate        # lock check, then wrangler d1 migrations apply consentvid-bot --remote
   ```
6. **Add the secrets.** They are stored encrypted by Cloudflare and never go in a file (the handle is a plain variable in `wrangler.toml`). `npm run deploy` refuses to run until both are set:
   ```sh
   npx wrangler secret put BOT_APP_PASSWORD                       # the app password from step 3
   openssl rand -base64 32 | npx wrangler secret put SESSION_KEY  # encrypts the session tokens in D1
   ```
7. **Label the account as a bot.** This adds the `bot` self-label and an "automated account" description, and keeps the other profile fields:
   ```sh
   BOT_HANDLE=consentvid.org BOT_APP_PASSWORD=… npm run setup-profile -- --dry-run   # preview
   BOT_HANDLE=consentvid.org BOT_APP_PASSWORD=… npm run setup-profile
   ```
8. **Deploy in dry-run mode first.** `wrangler.toml` ships with `DRY_RUN = "false"`, so override it on the command line:
   ```sh
   npm run deploy -- --var DRY_RUN:true
   npx wrangler tail     # watch the "run: {…}" summary lines
   ```
   Post a test video tagged `#consentvid` from another account: within a minute or two a summary line shows `"dryRun":true` with `"replied":1`.
9. **Go live:** run `npm run deploy` (no `--var`). A tagged post that was only counted during the dry run gets its real reply if the search finds it again, that is, within about 15 minutes of the switch. Mentions counted during the dry run are not answered again.

**To stop it** (pause), keeping the deletions above running:
```sh
npm run deploy -- --var PAUSED:true      # or set PAUSED = "true" in wrangler.toml and deploy
```
A paused run makes no request to Bluesky; it only expires old queue rows and does the daily prune. To resume, deploy without the `--var` (or with `PAUSED = "false"`); the bot then catches up on at most the last 48 hours. Do not stop it by removing the cron schedule (`crons = []`): that also stops the deletions.

### Updating a deployed bot

Deploy first, wait two minutes, then migrate. The new code checks the database schema before it does anything: until the migration is applied it makes no request and posts nothing, and each run shows the error `database schema is not up to date: run npm run migrate` in Cron Events. The wait lets a run of the old code that started just before the deploy finish first: one still running during the migration could post a reply and then fail to record it. (The other order is safe as well, because migration `0003` renames the table the old code reads before it posts.)

For this update (from the version before migration `0002`):
```sh
cd bot
npm run check-lock-age      # fails while a locked version is under 7 days old; wait and retry
npm ci --ignore-scripts
npm test
openssl rand -base64 32 | npx wrangler secret put SESSION_KEY   # only if not set yet
npm run deploy              # lock check, then wrangler deploy
npm run migrate             # two minutes later: applies 0002 and 0003
npx wrangler tail           # within a minute: the bot logs in once, then summaries without "error"
```
- Migration `0002` turns the `replied` table into a work queue and drops the stored thread roots and server error messages.
- Migration `0003` renames it to `videos`, adds the indexes that keep each run's reads small, the per-author attempt count, and the schema version (`3`).
- The first run after the migration logs in once (`createSession`): session tokens saved before are discarded (plaintext ones are revoked first), because they are now sealed together with the bot's DID and PDS address. If that run reports `createSession backoff`, the next run 10 minutes later logs in.

## Development

```sh
cd bot
npm run check-lock-age
npm ci --ignore-scripts
npm test        # node:test; D1 is stood in by node:sqlite running the real migrations
npm run dev     # local run, always with DRY_RUN=true: curl "http://localhost:8787/__scheduled"
```

`npm run dev` is `wrangler dev --test-scheduled --var DRY_RUN:true`. Do not run `wrangler dev` without the `--var`: its local D1 knows nothing of the deployed bot's replies, so a live local run would answer again, as the real account, tagged posts the deployed bot has already answered.

- `src/bot.js`: one run (candidates, skips, caps, replies, settling unconfirmed replies).
- `src/post.js`: video and tag detection, reply text and facets.
- `src/xrpc.js`: fetch-based XRPC, session cache and refresh, 429 handling, PDS resolution, the response size caps.
- `src/seal.js`: AES-GCM sealing of the session tokens.
- `src/store.js`: D1 queries.
- `migrations/`: the D1 schema. Never edit an applied migration; add a new one and bump `SCHEMA` in `src/store.js`.
- `scripts/setup.mjs`: the one-time profile label.
- `wrangler` is pinned to 4.169.0, an older release that passes the 7-day check, so the bot could be deployed
  without waiting for a newer one. That release's `ws` advisory (GHSA-37g9-w4hg-h9qr, memory exhaustion from
  pongs) is in the local dev server and `wrangler tail`'s connection, not in the deployed Worker, which has no
  npm dependencies. Dependabot proposes the update once a fixed release is 7 days old.
- `.npmrc`: no install scripts, no git dependencies, and `min-release-age=7` for versions npm newly resolves. `npm ci` installs the lock as it is, so the 7-day cooldown for locked versions is `npm run check-lock-age` (`../.github/check_lock_age.mjs`).

**Session tokens:** the session tokens (access and refresh JWTs) are kept in the bot's D1 database, encrypted with the `SESSION_KEY` secret and bound to the bot's DID and PDS address, so a token cannot be redirected by editing the row. Anyone who can only read or write D1 (account members, API tokens with D1 access) sees only ciphertext. The secrets cannot be read back, but anyone who can deploy Workers on the account can deploy code that uses them, so treat that permission as access to the bot account. The app password stays in Worker secrets. Revoking the app password in Bluesky invalidates all sessions.
