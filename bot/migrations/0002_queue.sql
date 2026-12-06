-- ConsentVid bot state, version 2.
--
-- `replied` becomes a work queue: candidates are stored ('queued') before the
-- cursors move, a run claims a row ('posting') before working on it, and the
-- reply's record key is chosen and stored before the reply is posted, so a
-- retry can check whether it already went out. Thread roots and CIDs are no
-- longer stored (they are read fresh before replying), and last_error holds an
-- error class, never a server's message.

CREATE TABLE replied_v2 (
  video_uri   TEXT PRIMARY KEY,  -- the video post linked (one reply per video, ever)
  target_uri  TEXT,              -- the post replied to (video post or mention); NULL once old
  author_did  TEXT,              -- NULL once old
  status      TEXT NOT NULL,     -- queued | posting | done | dry-run | failed | skipped-*
  attempts    INTEGER NOT NULL DEFAULT 0,
  last_error  TEXT,              -- error class only
  reply_rkey  TEXT,              -- record key of the reply, chosen before posting
  reply_uri   TEXT,
  queued_at   TEXT,
  updated_at  TEXT NOT NULL
);

INSERT INTO replied_v2 (video_uri, target_uri, author_did, status, attempts, last_error, reply_uri, queued_at, updated_at)
  SELECT video_uri, target_uri, author_did, status, attempts,
         CASE WHEN last_error IS NULL THEN NULL ELSE 'before v2' END,
         reply_uri, updated_at, updated_at
  FROM replied;

DROP TABLE replied;
ALTER TABLE replied_v2 RENAME TO replied;

CREATE INDEX replied_queue ON replied (status, updated_at);
