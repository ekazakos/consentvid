// Bot state in Cloudflare D1 (SQLite). See migrations/.
//
// On the Workers Free plan every D1 query is a subrequest, out of 50 per run,
// so `queries` counts them for the run's budget. A batch is counted as one:
// that is an assumption (Cloudflare does not document it), which is why the
// run keeps a margin under 50. Methods ending in `Stmt` only build a statement,
// for a batch.

const DAY_MS = 86400_000

// The schema this code is written for (migrations/0003 sets it).
export const SCHEMA = '3'

// Rows the bot may still work on. The text must match the partial indexes'
// WHERE clause in 0003 exactly, or SQLite will not use them.
const OPEN = "status IN ('queued', 'failed', 'posting')"

export class Store {
  constructor(db) {
    this.db = db
    this.queries = 0
  }

  #stmt(sql, ...args) {
    return this.db.prepare(sql).bind(...args)
  }

  #first(sql, ...args) {
    this.queries++
    return this.#stmt(sql, ...args).first()
  }

  #run(sql, ...args) {
    this.queries++
    return this.#stmt(sql, ...args).run()
  }

  async #all(sql, ...args) {
    this.queries++
    return (await this.#stmt(sql, ...args).all()).results
  }

  // Runs statements in one transaction (one subrequest). Results in order.
  async batch(stmts) {
    if (!stmts.length) return []
    this.queries++
    return this.db.batch(stmts)
  }

  // The run lease: taken only when free or expired (another run may still be
  // going), so runs never overlap. True when this run holds it.
  async takeLease(until, now) {
    const r = await this.#run(
      `INSERT INTO state (key, value) VALUES ('run_lock', ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE CAST(state.value AS INTEGER) <= ?`,
      String(until),
      now,
    )
    return r?.meta?.changes === 1
  }

  releaseLeaseStmt(until) {
    return this.#stmt("DELETE FROM state WHERE key = 'run_lock' AND value = ?", String(until))
  }

  async getState(key) {
    const row = await this.#first('SELECT value FROM state WHERE key = ?', key)
    return row ? row.value : null
  }

  // Several state keys in one query: { key: value } for those that exist.
  async loadState(keys) {
    const rows = await this.#all(`SELECT key, value FROM state WHERE key IN (${keys.map(() => '?').join(', ')})`, ...keys)
    return Object.fromEntries(rows.map((r) => [r.key, r.value]))
  }

  setStateStmt(key, value) {
    return this.#stmt(
      'INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      key,
      String(value),
    )
  }

  async setState(key, value) {
    this.queries++
    await this.setStateStmt(key, value).run()
  }

  // Queue a candidate, unless its author already has `openCap` videos open
  // (queued, failed or posting). A video already known stays as it is, except
  // that a dry-run row is queued again once the bot is live. The reply's
  // record key is never cleared: a key that may have been used must still be
  // checked before any new reply.
  enqueueStmt({ video, target, author }, now, live, openCap) {
    return this.#stmt(
      `INSERT INTO videos (video_uri, target_uri, author_did, status, attempts, queued_at, updated_at)
       SELECT ?1, ?2, ?3, 'queued', 0, ?4, ?4
       WHERE (SELECT COUNT(*) FROM videos WHERE author_did = ?3 AND ${OPEN}) < ?6
       ON CONFLICT(video_uri) DO UPDATE SET
         target_uri = excluded.target_uri, status = 'queued', attempts = 0, last_error = NULL,
         queued_at = excluded.queued_at, updated_at = excluded.updated_at
       WHERE videos.status = 'dry-run' AND ?5 = 1`,
      video,
      target,
      author,
      now,
      live ? 1 : 0,
      openCap,
    )
  }

  // Open rows queued before `since` can never be answered (the 48-hour
  // window): they become final, which also takes them out of the open indexes.
  // updated_at stays the time of the last attempt, which the 30-day prune counts from.
  expireStmt(since) {
    return this.#stmt(`UPDATE videos SET status = 'expired' WHERE ${OPEN} AND queued_at < ?`, since)
  }

  // Open videos worth a try, leaving out authors at their daily reply or
  // attempt cap (so they cannot hold the head of the queue) and videos queued
  // before `since`. Authors take turns (each one's oldest video first), so one
  // account's flood cannot keep others waiting. A 'posting' row older than
  // `staleBefore` belongs to a run that died, and is taken up again. In a dry
  // run, rows whose reply may already be out (a record key is set) are left
  // alone, so only a live run, which checks for that reply, touches them.
  async queue({ day, authorCap, triesCap, maxAttempts, since, staleBefore, dryRun, limit }) {
    return this.#all(
      `SELECT * FROM (
         SELECT r.video_uri, r.target_uri, r.author_did, r.status, r.attempts, r.reply_rkey, r.updated_at,
                COALESCE(a.n, 0) AS author_n, COALESCE(a.tries, 0) AS author_tries,
                ROW_NUMBER() OVER (PARTITION BY r.author_did ORDER BY r.updated_at) AS turn
         FROM videos r LEFT JOIN author_day a ON a.author_did = r.author_did AND a.day = ?
         WHERE r.${OPEN} AND r.queued_at >= ?
           AND (r.status <> 'posting' OR r.updated_at < ?)
           AND r.attempts < ? AND COALESCE(a.n, 0) < ? AND COALESCE(a.tries, 0) < ?
           AND (? = 0 OR r.reply_rkey IS NULL)
       )
       ORDER BY turn, updated_at
       LIMIT ?`,
      day,
      since,
      staleBefore,
      maxAttempts,
      authorCap,
      triesCap,
      dryRun ? 1 : 0,
      limit,
    )
  }

  // Claim one row for this run (true when it took), just before working on
  // it: the attempt is spent, counted against the author's daily attempts, and
  // the reply's record key stored first, all in one batch, so a run that dies
  // on this video has still counted it, and has touched no other.
  async claim(row, { rkey, now, day, staleBefore, maxAttempts }) {
    const [r] = await this.batch([
      this.#stmt(
        `UPDATE videos SET status = 'posting', attempts = attempts + 1,
           reply_rkey = COALESCE(reply_rkey, ?), updated_at = ?
         WHERE video_uri = ? AND attempts < ?
           AND (status IN ('queued', 'failed') OR (status = 'posting' AND updated_at < ?))`,
        rkey,
        now,
        row.video_uri,
        maxAttempts,
        staleBefore,
      ),
      // Only when the UPDATE above took (this run's claim time is unique to it).
      this.#stmt(
        `INSERT INTO author_day (author_did, day, n, tries)
         SELECT ?, ?, 0, 1 WHERE EXISTS (SELECT 1 FROM videos WHERE video_uri = ? AND status = 'posting' AND updated_at = ?)
         ON CONFLICT(author_did, day) DO UPDATE SET tries = tries + 1`,
        row.author_did,
        day,
        row.video_uri,
        now,
      ),
    ])
    return r?.meta?.changes === 1
  }

  // A rate limit is not the video's fault: retry later without spending an
  // attempt, and give the author's attempt back.
  rateLimitedStmts(row, day, now) {
    return [
      this.#stmt(
        `UPDATE videos SET status = 'failed', attempts = MAX(attempts - 1, 0), last_error = 'rate limited', updated_at = ?
         WHERE video_uri = ? AND status = 'posting'`,
        now,
        row.video_uri,
      ),
      this.#stmt('UPDATE author_day SET tries = MAX(tries - 1, 0) WHERE author_did = ? AND day = ?', row.author_did, day),
    ]
  }

  // `spend`: count an attempt (for a row that was not claimed).
  // `noReply`: this attempt established that no reply is out under the row's
  // record key, so the key is cleared (and the row can be deleted in time).
  setStatusStmt(videoUri, status, error, now, { spend = false, noReply = false } = {}) {
    return this.#stmt(
      `UPDATE videos SET status = ?, last_error = ?, attempts = attempts + ?, updated_at = ?,
         reply_rkey = CASE WHEN ? = 1 THEN NULL ELSE reply_rkey END
       WHERE video_uri = ?`,
      status,
      error,
      spend ? 1 : 0,
      now,
      noReply ? 1 : 0,
      videoUri,
    )
  }

  // The reply is out: record it and count it, in one batch.
  async done({ videoUri, replyUri, author, day, now }) {
    await this.batch([
      this.#stmt(
        "UPDATE videos SET status = 'done', reply_uri = ?, last_error = NULL, updated_at = ? WHERE video_uri = ?",
        replyUri,
        now,
        videoUri,
      ),
      this.#stmt(
        'INSERT INTO author_day (author_did, day, n) VALUES (?, ?, 1) ON CONFLICT(author_did, day) DO UPDATE SET n = n + 1',
        author,
        day,
      ),
      this.#stmt(
        "INSERT INTO state (key, value) VALUES (?, '1') ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
        `day:${day}`,
      ),
    ])
  }

  // Housekeeping, once a day:
  // - rows with no reply go 30 days after their last update. A row whose
  //   reply may be out (a record key or reply URI is set) is not deleted, so
  //   that video can never get a second reply, until the bot has looked the
  //   key up in its own repo and found no reply there (settleStmts);
  // - after 90 days answered rows (and any whose reply is still unconfirmed)
  //   keep only the video URI, status, attempts and date (plus, when the reply
  //   is not confirmed, the bot's own record key, which marks the row as kept);
  // - daily counters live at most 3 days: today's, yesterday's and the day
  //   before's are kept, so a day's row goes at the start of its 3rd day after.
  pruneStmts(now) {
    const before = (days) => new Date(now - days * DAY_MS).toISOString()
    const day2 = before(2).slice(0, 10)
    return [
      this.#stmt(
        "DELETE FROM videos WHERE status <> 'done' AND reply_rkey IS NULL AND reply_uri IS NULL AND updated_at < ?",
        before(30),
      ),
      this.#stmt(
        `UPDATE videos SET target_uri = NULL, author_did = NULL, last_error = NULL, reply_uri = NULL, queued_at = NULL,
           reply_rkey = CASE WHEN status = 'done' THEN NULL ELSE reply_rkey END
         WHERE (status = 'done' OR reply_rkey IS NOT NULL OR reply_uri IS NOT NULL)
           AND status NOT IN ('queued', 'failed', 'posting') AND updated_at < ? AND target_uri IS NOT NULL`,
        before(90),
      ),
      this.#stmt('DELETE FROM author_day WHERE day < ?', day2),
      this.#stmt("DELETE FROM state WHERE key >= 'day:' AND key < ?", `day:${day2}`),
    ]
  }

  // Final rows whose reply may be out but was never confirmed, last tried
  // before `before`, oldest first. Run rarely: no index covers them.
  async unsettled(before, limit) {
    return this.#all(
      `SELECT video_uri, reply_rkey FROM videos
       WHERE reply_rkey IS NOT NULL AND reply_uri IS NULL
         AND status NOT IN ('queued', 'failed', 'posting', 'done') AND updated_at < ?
       ORDER BY updated_at LIMIT ?`,
      before,
      limit,
    )
  }

  // The outcome of looking up an unconfirmed reply. Found (`replyUri`): the
  // row is answered. Not found: the key is cleared, so the row is deleted 30
  // days after its last attempt, and at once when that is before
  // `deleteBefore`. The date is left as it is: it is the last attempt's.
  settleStmts(videoUri, rkey, replyUri, deleteBefore) {
    const final = "status NOT IN ('queued', 'failed', 'posting', 'done')"
    if (replyUri) {
      return [
        this.#stmt(
          `UPDATE videos SET status = 'done', reply_uri = ?, last_error = NULL WHERE video_uri = ? AND reply_rkey = ? AND ${final}`,
          replyUri,
          videoUri,
          rkey,
        ),
      ]
    }
    return [
      this.#stmt(`DELETE FROM videos WHERE video_uri = ? AND reply_rkey = ? AND ${final} AND updated_at < ?`, videoUri, rkey, deleteBefore),
      this.#stmt(`UPDATE videos SET reply_rkey = NULL WHERE video_uri = ? AND reply_rkey = ? AND ${final}`, videoUri, rkey),
    ]
  }

  async getVideo(videoUri) {
    return this.#first('SELECT * FROM videos WHERE video_uri = ?', videoUri)
  }

  async getSession() {
    return this.#first('SELECT * FROM session WHERE id = 1')
  }

  async putSession(s, now) {
    await this.#run(
      `INSERT INTO session (id, did, handle, pds, access_jwt, refresh_jwt, updated_at)
       VALUES (1, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET did = excluded.did, handle = excluded.handle, pds = excluded.pds,
         access_jwt = excluded.access_jwt, refresh_jwt = excluded.refresh_jwt, updated_at = excluded.updated_at`,
      s.did,
      s.handle,
      s.pds,
      s.access_jwt,
      s.refresh_jwt,
      now,
    )
  }

  async clearSession() {
    await this.#run('DELETE FROM session WHERE id = 1')
  }
}
