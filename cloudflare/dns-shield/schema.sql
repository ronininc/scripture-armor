CREATE TABLE IF NOT EXISTS block_log (
  id INTEGER PRIMARY KEY,
  prev_id INTEGER UNIQUE,          -- UNIQUE => concurrent appends can't fork the chain
  ts TEXT NOT NULL,
  qname TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  client_net TEXT NOT NULL,        -- truncated: IPv4 /24, IPv6 /48 (never the full IP)
  reason TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL               -- sha256(prev_hash|ts|qname|qtype|client_net|reason)
);
-- Compact blocklist: sorted 64-bit hashes of HaGeZi domains, split into 48 KiB BLOB rows.
CREATE TABLE IF NOT EXISTS blocklist_chunks (idx INTEGER PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
