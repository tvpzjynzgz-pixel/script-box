-- アプリ全体の単一状態。初期管理者セットアップの原子的な確保に使う。
CREATE TABLE app_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  created_at TEXT NOT NULL
);
