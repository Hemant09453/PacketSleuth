"""SQLite schema definitions for PacketSleuth."""

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    analyst TEXT NOT NULL DEFAULT 'SOC Analyst',
    description TEXT DEFAULT '',
    filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    total_packets INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    duration_seconds REAL NOT NULL DEFAULT 0.0,
    start_time TEXT,
    end_time TEXT,
    alert_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    analyst_notes TEXT DEFAULT '',
    conclusion TEXT DEFAULT '',
    summary_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    packet_no INTEGER NOT NULL,
    timestamp REAL NOT NULL,
    timestamp_iso TEXT NOT NULL,
    length INTEGER NOT NULL,
    src_mac TEXT,
    dst_mac TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    ip_version INTEGER,
    ttl INTEGER,
    protocol TEXT NOT NULL,
    app_protocol TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    tcp_flags TEXT,
    seq_num INTEGER,
    ack_num INTEGER,
    payload_len INTEGER NOT NULL DEFAULT 0,
    info TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    raw_sha256 TEXT NOT NULL,
    raw_hex TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_packets_case_no ON packets(case_id, packet_no);
CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(case_id, src_ip);
CREATE INDEX IF NOT EXISTS idx_packets_dst_ip ON packets(case_id, dst_ip);
CREATE INDEX IF NOT EXISTS idx_packets_proto ON packets(case_id, protocol);
CREATE INDEX IF NOT EXISTS idx_packets_app_proto ON packets(case_id, app_protocol);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'Medium',
    mitre_id TEXT,
    mitre_tactic TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT,
    first_seen TEXT,
    last_seen TEXT,
    evidence_packets_json TEXT NOT NULL DEFAULT '[]',
    metrics_json TEXT NOT NULL DEFAULT '{}',
    explanation TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    analyst_comment TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_case ON alerts(case_id, severity);

CREATE TABLE IF NOT EXISTS ioc_watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL UNIQUE,
    ioc_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'HIGH',
    source TEXT NOT NULL DEFAULT 'Local Watchlist',
    description TEXT NOT NULL DEFAULT '',
    mitre_id TEXT DEFAULT '',
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ioc_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    indicator TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    provider TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    checked_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS chain_of_custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    details TEXT NOT NULL,
    evidence_sha256 TEXT,
    timestamp TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_coc_case ON chain_of_custody(case_id, id);
"""
