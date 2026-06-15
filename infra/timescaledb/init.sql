-- Enable TimescaleDB extension
CREATE EXTENSION IF NOT EXISTS timescaledb;

-- Core behavioral events table
CREATE TABLE IF NOT EXISTS network_events (
    time            TIMESTAMPTZ         NOT NULL,
    event_id        UUID                DEFAULT gen_random_uuid(),
    source_ip       INET                NOT NULL,
    dest_ip         INET                NOT NULL,
    source_port     INTEGER,
    dest_port       INTEGER,
    protocol        VARCHAR(16)         NOT NULL,
    event_type      VARCHAR(64)         NOT NULL,
    success         BOOLEAN,
    bytes_sent      BIGINT              DEFAULT 0,
    bytes_received  BIGINT              DEFAULT 0,
    duration_ms     INTEGER             DEFAULT 0,
    payload_hash    VARCHAR(64),
    raw_metadata    JSONB               DEFAULT '{}'
);

-- Convert to hypertable for time-series performance
SELECT create_hypertable('network_events', 'time', if_not_exists => TRUE);

-- Behavioral profiles per IP
CREATE TABLE IF NOT EXISTS ip_profiles (
    ip_address          INET            PRIMARY KEY,
    first_seen          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    last_seen           TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    total_events        BIGINT          DEFAULT 0,
    failed_auths        BIGINT          DEFAULT 0,
    protocols_seen      TEXT[]          DEFAULT '{}',
    anomaly_score       FLOAT           DEFAULT 0.0,
    risk_level          VARCHAR(16)     DEFAULT 'unknown',
    is_flagged          BOOLEAN         DEFAULT FALSE,
    kill_chain_stage    INTEGER         DEFAULT 0,
    predicted_next      VARCHAR(64),
    metadata            JSONB           DEFAULT '{}'
);

-- Attack incidents
CREATE TABLE IF NOT EXISTS incidents (
    id              UUID                DEFAULT gen_random_uuid() PRIMARY KEY,
    detected_at     TIMESTAMPTZ         NOT NULL DEFAULT NOW(),
    source_ip       INET                NOT NULL,
    attack_type     VARCHAR(64),
    kill_chain_stage INTEGER,
    confidence      FLOAT,
    protocols       TEXT[],
    event_ids       UUID[],
    resolved        BOOLEAN             DEFAULT FALSE,
    resolution_note TEXT,
    metadata        JSONB               DEFAULT '{}'
);

-- Indexes for performance
CREATE INDEX ON network_events (source_ip, time DESC);
CREATE INDEX ON network_events (protocol, time DESC);
CREATE INDEX ON network_events (event_type, time DESC);
CREATE INDEX ON ip_profiles (risk_level);
CREATE INDEX ON ip_profiles (is_flagged);
CREATE INDEX ON incidents (source_ip, detected_at DESC);
CREATE INDEX ON incidents (resolved);

-- Continuous aggregate: per-IP stats every 5 minutes
CREATE MATERIALIZED VIEW ip_stats_5min
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('5 minutes', time) AS bucket,
    source_ip,
    protocol,
    COUNT(*)                        AS event_count,
    SUM(CASE WHEN NOT success THEN 1 ELSE 0 END) AS failed_count,
    AVG(duration_ms)                AS avg_duration,
    SUM(bytes_sent)                 AS total_bytes_sent,
    SUM(bytes_received)             AS total_bytes_received
FROM network_events
GROUP BY bucket, source_ip, protocol
WITH NO DATA;