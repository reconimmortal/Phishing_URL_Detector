"""Small SQLite cache for network enrichment results."""

import json
import sqlite3
import time
from pathlib import Path
from typing import Any


class SQLiteTTLCache:
    def __init__(self, path: Path, ttl_seconds: int):
        self.path = path
        self.ttl_seconds = max(0, ttl_seconds)

    def _ensure_table(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS cache (
                namespace TEXT NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (namespace, key)
            )"""
        )

    def get(self, namespace: str, key: str) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        with sqlite3.connect(self.path) as connection:
            self._ensure_table(connection)
            row = connection.execute(
                "SELECT value, expires_at FROM cache WHERE namespace = ? AND key = ?",
                (namespace, key),
            ).fetchone()
        if row is None:
            return None
        value, expires_at = row
        if expires_at <= time.time():
            self.delete(namespace, key)
            return None
        return json.loads(value)

    def put(self, namespace: str, key: str, value: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        expires_at = time.time() + self.ttl_seconds
        with sqlite3.connect(self.path) as connection:
            self._ensure_table(connection)
            connection.execute(
                """INSERT INTO cache(namespace, key, value, expires_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(namespace, key) DO UPDATE SET
                       value = excluded.value, expires_at = excluded.expires_at""",
                (namespace, key, json.dumps(value), expires_at),
            )

    def delete(self, namespace: str, key: str) -> None:
        if not self.path.exists():
            return
        with sqlite3.connect(self.path) as connection:
            self._ensure_table(connection)
            connection.execute(
                "DELETE FROM cache WHERE namespace = ? AND key = ?",
                (namespace, key),
            )
