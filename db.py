"""SQLite (thay tạm DynamoDB trong thiết kế AWS): người dùng, lịch sử, báo cáo, khiếu nại, danh sách xác minh.

Có cơ chế tự động migrate lược đồ (idempotent schema migration) để nâng cấp an toàn trên CSDL sẵn có.
"""
from __future__ import annotations

import contextlib
import sqlite3
import time

from config import HISTORY_DAYS, PUBLISH_THRESHOLD, get_data_dir

DB_PATH = get_data_dir() / "scamlens.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  pw_hash TEXT NOT NULL,
  pw_version INTEGER NOT NULL DEFAULT 1,
  role TEXT NOT NULL DEFAULT 'user',
  save_history INTEGER NOT NULL DEFAULT 1,
  allow_training INTEGER NOT NULL DEFAULT 0,
  consent_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  risk_level TEXT,
  score INTEGER,
  scenario TEXT,
  masked_text TEXT,
  summary TEXT,
  result_json TEXT,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_an_user ON analyses(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_an_risk ON analyses(risk_level, created_at DESC);

CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  value_hash TEXT NOT NULL,
  value_masked TEXT NOT NULL,
  category TEXT,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  reviewer_note TEXT DEFAULT '',
  created_at INTEGER NOT NULL,
  reviewed_at INTEGER,
  UNIQUE(user_id, value_hash),
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_rep_hash ON reports(value_hash, status);

CREATE TABLE IF NOT EXISTS complaints(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  contact TEXT NOT NULL,
  kind TEXT,
  value_hash TEXT,
  value_masked TEXT,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  resolution TEXT DEFAULT '',
  resolution_note TEXT DEFAULT '',
  created_at INTEGER NOT NULL,
  resolved_at INTEGER
);

CREATE TABLE IF NOT EXISTS verified_list(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  value_hash TEXT UNIQUE NOT NULL,
  value_masked TEXT NOT NULL,
  list_type TEXT NOT NULL DEFAULT 'blacklist',
  category TEXT DEFAULT 'khac',
  source_note TEXT DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ver_hash ON verified_list(value_hash, list_type);
"""

MIGRATIONS: list[tuple[str, str, str]] = [
    ("users", "pw_version", "INTEGER NOT NULL DEFAULT 1"),
    ("users", "consent_at", "INTEGER"),
    ("reports", "reviewer_note", "TEXT DEFAULT ''"),
    ("complaints", "resolution", "TEXT DEFAULT ''"),
    ("complaints", "resolution_note", "TEXT DEFAULT ''"),
    ("complaints", "resolved_at", "INTEGER"),
]


@contextlib.contextmanager
def conn():
    c = sqlite3.connect(get_data_dir() / "scamlens.db", timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    finally:
        c.close()


def _ensure_columns(c: sqlite3.Connection) -> None:
    for table, col, ddl in MIGRATIONS:
        cols = {row["name"] for row in c.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def init():
    with conn() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        _ensure_columns(c)


def now() -> int:
    return int(time.time())


def purge_old_history():
    with conn() as c:
        c.execute("DELETE FROM analyses WHERE created_at < ?", (now() - HISTORY_DAYS * 86400,))


def community_lookup(kind: str, value: str) -> dict:
    """Đối chiếu danh sách xác minh / tạm gỡ (khiếu nại) và ngưỡng báo cáo cộng đồng (>= PUBLISH_THRESHOLD).

    - Nếu định danh đang ở trạng thái `suppress` (đã xác minh báo nhầm qua khiếu nại), ngừng công bố ngay.
    - Nếu định danh thuộc `blacklist` chính thức do Admin nhập (nguồn cơ quan chức năng), công bố kèm nguồn.
    - Nếu là báo cáo cộng đồng, chỉ công bố khi có >= PUBLISH_THRESHOLD tài khoản khác nhau và đã được Admin duyệt.
    """
    from security import hash_identifier

    h = hash_identifier(kind, value)
    with conn() as c:
        vrow = c.execute(
            "SELECT list_type, source_note, created_at FROM verified_list WHERE value_hash=?",
            (h,),
        ).fetchone()
        if vrow and vrow["list_type"] == "suppress":
            return {"published": False, "suppressed": True}

        row = c.execute(
            "SELECT COUNT(DISTINCT user_id) n, MAX(reviewed_at) last FROM reports WHERE value_hash=? AND status='approved'",
            (h,),
        ).fetchone()

    n = (row["n"] if row else 0) or 0
    if vrow and vrow["list_type"] == "blacklist":
        return {
            "published": True,
            "verified_official": True,
            "source_note": vrow["source_note"] or "Nguồn cảnh báo đã xác minh",
            "count": max(n, 1),
            "last": row["last"] or vrow["created_at"],
        }
    if n >= PUBLISH_THRESHOLD:
        return {"published": True, "count": n, "last": row["last"]}
    return {"published": False}
