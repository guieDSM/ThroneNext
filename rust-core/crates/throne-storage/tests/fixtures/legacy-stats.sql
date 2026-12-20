-- TrafficStatsRepo.cpp at e455cd8.
CREATE TABLE IF NOT EXISTS config_traffic_minute (
    bucket_start INTEGER NOT NULL,
    profile_id   INTEGER NOT NULL,
    up           INTEGER NOT NULL DEFAULT 0,
    down         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_start, profile_id)
);

CREATE TABLE IF NOT EXISTS config_traffic_hour (
    bucket_start INTEGER NOT NULL,
    profile_id   INTEGER NOT NULL,
    up           INTEGER NOT NULL DEFAULT 0,
    down         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_start, profile_id)
);

CREATE TABLE IF NOT EXISTS app_traffic_minute (
    bucket_start INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    up           INTEGER NOT NULL DEFAULT 0,
    down         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_start, process_name)
);

CREATE TABLE IF NOT EXISTS app_traffic_hour (
    bucket_start INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    up           INTEGER NOT NULL DEFAULT 0,
    down         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_start, process_name)
);

CREATE TABLE IF NOT EXISTS config_meta (
    profile_id     INTEGER PRIMARY KEY,
    name           TEXT,
    group_name     TEXT,
    type           TEXT,
    server_address TEXT,
    first_seen     INTEGER NOT NULL DEFAULT 0,
    last_seen      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS app_meta (
    process_name TEXT PRIMARY KEY,
    last_path    TEXT,
    first_seen   INTEGER NOT NULL DEFAULT 0,
    last_seen    INTEGER NOT NULL DEFAULT 0
);
