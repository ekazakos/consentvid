-- ConsentVid bot state, version 3.
--
-- 1. `replied` is renamed to `videos`. A bot from before version 2 reads
--    `replied` before it posts anything, so on this schema it fails at once
--    instead of replying without being able to record the reply. That makes
--    "migrate, then deploy" safe too, not only "deploy, then migrate".
-- 2. The open part of the queue (queued, failed, posting) gets its own partial
--    indexes, so a run reads only open rows, and the per-author cap on open
--    rows is a short index range. Rows past the 48-hour window are marked
--    'expired' by every run, which takes them out of these indexes.
-- 3. author_day counts attempts (`tries`) as well as replies (`n`), at claim
--    time, so one account cannot have the bot spend unlimited work on it.
-- 4. state.schema = '3': the bot refuses to run on any other schema.

ALTER TABLE replied RENAME TO videos;

DROP INDEX IF EXISTS replied_queue;

CREATE INDEX videos_open ON videos (queued_at)
  WHERE status IN ('queued', 'failed', 'posting');

CREATE INDEX videos_open_author ON videos (author_did)
  WHERE status IN ('queued', 'failed', 'posting');

ALTER TABLE author_day ADD COLUMN tries INTEGER NOT NULL DEFAULT 0;

INSERT INTO state (key, value) VALUES ('schema', '3')
  ON CONFLICT(key) DO UPDATE SET value = excluded.value;
