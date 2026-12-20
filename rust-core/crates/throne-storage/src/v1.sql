CREATE TABLE meta (
  name TEXT PRIMARY KEY,
  payload BLOB NOT NULL
) STRICT;
CREATE TABLE groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id >= 0),
  position INTEGER NOT NULL,
  name TEXT NOT NULL,
  archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0,1)),
  subscribed INTEGER NOT NULL DEFAULT 0 CHECK(subscribed IN (0,1)),
  skip_auto INTEGER NOT NULL DEFAULT 0 CHECK(skip_auto IN (0,1)),
  last_update INTEGER NOT NULL DEFAULT 0,
  quota TEXT NOT NULL DEFAULT '{}',
  body BLOB NOT NULL DEFAULT X''
) STRICT;
CREATE TABLE profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id >= 0),
  gid INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  server TEXT,
  port INTEGER CHECK(port BETWEEN 1 AND 65535),
  body BLOB NOT NULL DEFAULT X'',
  latency_ms INTEGER,
  latency_at INTEGER NOT NULL DEFAULT 0,
  upload INTEGER NOT NULL DEFAULT 0 CHECK(upload >= 0),
  download INTEGER NOT NULL DEFAULT 0 CHECK(download >= 0),
  country TEXT,
  exit_ip TEXT,
  download_bps INTEGER,
  upload_bps INTEGER
) STRICT;
CREATE INDEX profiles_group_order ON profiles(gid,position,id);
CREATE INDEX profiles_name ON profiles(name);
CREATE TABLE routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id >= 0),
  name TEXT NOT NULL,
  rule_count INTEGER NOT NULL DEFAULT 0,
  raw INTEGER NOT NULL DEFAULT 0,
  remote INTEGER NOT NULL DEFAULT 0,
  auto_update INTEGER NOT NULL DEFAULT 0,
  last_update INTEGER NOT NULL DEFAULT 0,
  body BLOB NOT NULL DEFAULT X''
) STRICT;
CREATE TABLE route_refs (
  owner INTEGER NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
  target INTEGER NOT NULL REFERENCES profiles(id) DEFERRABLE INITIALLY DEFERRED,
  PRIMARY KEY(owner,target)
) STRICT;
CREATE TABLE group_refs (
  owner INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  target INTEGER NOT NULL REFERENCES profiles(id) DEFERRABLE INITIALLY DEFERRED,
  PRIMARY KEY(owner,target)
) STRICT;
CREATE TABLE chain_refs (
  owner INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  target INTEGER NOT NULL REFERENCES profiles(id) DEFERRABLE INITIALLY DEFERRED,
  PRIMARY KEY(owner,target),
  CHECK(owner <> target)
) STRICT;
CREATE TABLE selector_refs (
  owner INTEGER PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
  target INTEGER NOT NULL REFERENCES groups(id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE warp (
  id INTEGER PRIMARY KEY REFERENCES profiles(id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX route_targets ON route_refs(target);
CREATE INDEX group_targets ON group_refs(target);
CREATE INDEX chain_targets ON chain_refs(target);
CREATE INDEX selector_targets ON selector_refs(target);
CREATE TABLE otp (
  id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id >= 0),
  position INTEGER NOT NULL,
  name TEXT NOT NULL,
  issuer TEXT NOT NULL,
  kind INTEGER NOT NULL,
  body BLOB NOT NULL DEFAULT X''
) STRICT;
CREATE TABLE traffic (
  subject TEXT NOT NULL,
  seconds INTEGER NOT NULL CHECK(seconds IN (60,3600)),
  bucket INTEGER NOT NULL CHECK(bucket >= 0),
  up INTEGER NOT NULL CHECK(up >= 0),
  down INTEGER NOT NULL CHECK(down >= 0),
  PRIMARY KEY(subject,seconds,bucket)
) STRICT, WITHOUT ROWID;
CREATE INDEX traffic_retention ON traffic(seconds,bucket);
CREATE TABLE legacy (
  category TEXT NOT NULL,
  source_id INTEGER NOT NULL,
  body BLOB NOT NULL,
  PRIMARY KEY(category,source_id)
) STRICT, WITHOUT ROWID;
PRAGMA application_id=1414024782;
PRAGMA user_version=1;
