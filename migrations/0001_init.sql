CREATE TABLE IF NOT EXISTS settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  approve_all INTEGER NOT NULL DEFAULT 1,
  approved_ids TEXT NOT NULL DEFAULT '[]'
);

INSERT OR IGNORE INTO settings (id, approve_all, approved_ids) VALUES (1, 1, '[]');
