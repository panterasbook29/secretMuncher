CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Every thing we know about: company, domain, host, name_variant, social, org,
-- account, person, email, repo, job_board. (kind, platform, key) is the identity.
CREATE TABLE IF NOT EXISTS entity (
  id         INTEGER PRIMARY KEY,
  kind       TEXT NOT NULL,
  platform   TEXT NOT NULL DEFAULT '',
  key        TEXT NOT NULL,
  label      TEXT NOT NULL DEFAULT '',
  data       TEXT NOT NULL DEFAULT '{}',
  depth      INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  UNIQUE (kind, platform, key)
);
CREATE INDEX IF NOT EXISTS entity_kind ON entity (kind, platform);

-- One row per observed fact about an entity. Attribution score of an entity is the
-- sum over features of the strongest observation of that feature.
CREATE TABLE IF NOT EXISTS evidence (
  id           INTEGER PRIMARY KEY,
  entity_id    INTEGER NOT NULL REFERENCES entity (id),
  collector    TEXT NOT NULL,
  feature      TEXT NOT NULL,
  value        TEXT NOT NULL DEFAULT '',
  points       REAL NOT NULL DEFAULT 0,
  url          TEXT NOT NULL DEFAULT '',
  retrieved_at TEXT NOT NULL,
  UNIQUE (entity_id, collector, feature, value)
);
CREATE INDEX IF NOT EXISTS evidence_entity ON evidence (entity_id);

CREATE TABLE IF NOT EXISTS edge (
  src INTEGER NOT NULL REFERENCES entity (id),
  dst INTEGER NOT NULL REFERENCES entity (id),
  rel TEXT NOT NULL,
  UNIQUE (src, dst, rel)
);

-- One row per (collector, entity) unit of work. Drives resumability and the
-- coverage report.
CREATE TABLE IF NOT EXISTS job (
  id          INTEGER PRIMARY KEY,
  collector   TEXT NOT NULL,
  entity_id   INTEGER NOT NULL REFERENCES entity (id),
  state       TEXT NOT NULL,           -- running | done | error
  attempts    INTEGER NOT NULL DEFAULT 0,
  error       TEXT NOT NULL DEFAULT '',
  started_at  TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '',
  UNIQUE (collector, entity_id)
);

-- Anything that limits coverage: rate limit we gave up on, 5xx, skipped source,
-- capped result set. A gap is never silent.
CREATE TABLE IF NOT EXISTS gap (
  id        INTEGER PRIMARY KEY,
  collector TEXT NOT NULL,
  subject   TEXT NOT NULL,
  reason    TEXT NOT NULL,
  at        TEXT NOT NULL,
  entity_id INTEGER NOT NULL DEFAULT 0 -- the job's entity (0: not from a job); its gaps are cleared when it runs again
);

-- Identity evidence: one row per observed fact that a person and an account are
-- the same human. Pair score = sum over features of the strongest row.
CREATE TABLE IF NOT EXISTS match (
  person_id    INTEGER NOT NULL REFERENCES entity (id),
  account_id   INTEGER NOT NULL REFERENCES entity (id),
  collector    TEXT NOT NULL,
  feature      TEXT NOT NULL,
  value        TEXT NOT NULL DEFAULT '',
  points       REAL NOT NULL DEFAULT 0,
  url          TEXT NOT NULL DEFAULT '',
  retrieved_at TEXT NOT NULL,
  UNIQUE (person_id, account_id, collector, feature, value)
);
CREATE INDEX IF NOT EXISTS match_account ON match (account_id);

-- One row per secret location reported by a scanner. Unique secrets are grouped
-- by secret_hash (sha256 of the raw value). The raw value stays in this database
-- only; reports show it redacted.
CREATE TABLE IF NOT EXISTS finding (
  id          INTEGER PRIMARY KEY,
  repo_id     INTEGER NOT NULL REFERENCES entity (id),
  scanner     TEXT NOT NULL,
  rule        TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  secret      TEXT NOT NULL,
  file        TEXT NOT NULL DEFAULT '',
  commit_sha  TEXT NOT NULL DEFAULT '',
  author      TEXT NOT NULL DEFAULT '',
  email       TEXT NOT NULL DEFAULT '',
  date        TEXT NOT NULL DEFAULT '',
  line        INTEGER NOT NULL DEFAULT 0,
  match       TEXT NOT NULL DEFAULT '',
  on_branch   INTEGER NOT NULL DEFAULT -1, -- commit reachable from a branch (1), only from PR or recovered refs (0), unknown (-1)
  in_head     INTEGER NOT NULL DEFAULT -1, -- secret still in the file at HEAD
  context     TEXT NOT NULL DEFAULT '',    -- path of the +-20 line context file
  found_at    TEXT NOT NULL,
  ctx         TEXT NOT NULL DEFAULT '',    -- locctx.Ctx JSON: the text around the value, for triage ('' = not computed)
  extra       TEXT NOT NULL DEFAULT '',    -- scanner details as JSON (TruffleHog decoder, raw_v2)
  UNIQUE (repo_id, scanner, rule, secret_hash, file, commit_sha, line)
);
CREATE INDEX IF NOT EXISTS finding_hash ON finding (secret_hash);
