CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    scan_type     TEXT NOT NULL,
    port_spec     TEXT NOT NULL,
    status        TEXT NOT NULL,
    started_at    DATETIME NOT NULL,
    completed_at  DATETIME,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id  INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip       TEXT NOT NULL,
    hostname TEXT
);

CREATE TABLE IF NOT EXISTS port_results (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL,
    protocol   TEXT NOT NULL,
    state      TEXT NOT NULL,
    service    TEXT,
    banner     TEXT,
    latency_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_port_results_host ON port_results(host_id);
CREATE INDEX IF NOT EXISTS idx_hosts_scan ON hosts(scan_id);
