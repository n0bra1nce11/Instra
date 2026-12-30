CREATE TABLE assessments (
  n            INTEGER PRIMARY KEY AUTOINCREMENT,
  kind         TEXT NOT NULL CHECK (kind IN ('script','package','comparison')),
  title        TEXT NOT NULL,
  created_at   INTEGER NOT NULL,          -- Unix nanoseconds, UTC
  artifact     TEXT NOT NULL DEFAULT '',
  sha256       TEXT NOT NULL DEFAULT '',
  incomplete   INTEGER NOT NULL,
  evidence_n   INTEGER NOT NULL,
  n_info       INTEGER NOT NULL,
  n_review     INTEGER NOT NULL,
  n_issue      INTEGER NOT NULL,
  doc          BLOB NOT NULL              -- gzip JSON without evidence
) STRICT;
CREATE INDEX assessments_kind ON assessments (kind, n);

CREATE TABLE evidence (
  assessment   INTEGER NOT NULL REFERENCES assessments (n) ON DELETE CASCADE,
  seq          INTEGER NOT NULL,
  id           TEXT NOT NULL,
  class        TEXT NOT NULL,
  category     TEXT NOT NULL,
  subject      TEXT NOT NULL,
  doc          TEXT NOT NULL,
  PRIMARY KEY (assessment, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX evidence_id ON evidence (assessment, id);

CREATE TABLE findings (
  assessment   INTEGER NOT NULL REFERENCES assessments (n) ON DELETE CASCADE,
  seq          INTEGER NOT NULL,
  rule         TEXT NOT NULL,
  rule_version INTEGER NOT NULL,
  category     TEXT NOT NULL,
  level        TEXT NOT NULL,
  title        TEXT NOT NULL,
  doc          TEXT NOT NULL,
  PRIMARY KEY (assessment, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE snapshots (
  n            INTEGER PRIMARY KEY AUTOINCREMENT,
  name         TEXT NOT NULL UNIQUE,
  created_at   INTEGER NOT NULL,
  status       TEXT NOT NULL,
  items_n      INTEGER NOT NULL,
  doc          BLOB NOT NULL              -- gzip JSON metadata
) STRICT;

CREATE TABLE snapshot_items (
  snapshot     INTEGER NOT NULL REFERENCES snapshots (n) ON DELETE CASCADE,
  component    TEXT NOT NULL,
  key          BLOB NOT NULL,             -- raw bytes, so names are lossless
  state        TEXT NOT NULL,
  attrs        TEXT NOT NULL,
  PRIMARY KEY (snapshot, component, key)
) STRICT, WITHOUT ROWID;

CREATE TABLE comparison_snapshots (
  assessment   INTEGER NOT NULL REFERENCES assessments (n) ON DELETE CASCADE,
  snapshot     INTEGER NOT NULL REFERENCES snapshots (n) ON DELETE RESTRICT,
  PRIMARY KEY (assessment, snapshot)
) STRICT, WITHOUT ROWID;
CREATE INDEX comparison_snapshots_snapshot ON comparison_snapshots (snapshot);
