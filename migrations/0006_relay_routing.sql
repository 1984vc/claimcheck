-- Relays have a public name and base URL, and connections are explicitly
-- assigned to the relays allowed to relay them. A connection may be assigned
-- to multiple relays; a relay may be assigned to multiple connections.

ALTER TABLE relays ADD COLUMN url TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS relay_connections (
  relay_id TEXT NOT NULL,
  connection_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  PRIMARY KEY (relay_id, connection_id),
  FOREIGN KEY (relay_id) REFERENCES relays(id) ON DELETE CASCADE,
  FOREIGN KEY (connection_id) REFERENCES connections(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_relay_connections_connection
  ON relay_connections(connection_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_relays_name_nocase
  ON relays(name COLLATE NOCASE);
