"""SQLite access layer.

A single :class:`Database` object owns the schema and hands out short-lived
connections. Connections are created per operation (cheap in SQLite) so the
monitor thread and Flask request threads never share a connection object.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path), timeout=15.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        return connection

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """Connection with an explicit transaction, committed on success."""

        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.execute("COMMIT")
        except BaseException:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            connection.close()

    @contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            yield connection
        finally:
            connection.close()

    def initialize(self) -> None:
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        connection = self.connect()
        try:
            connection.executescript(schema)
            connection.execute("PRAGMA journal_mode = WAL")
            self._migrate(connection)
        finally:
            connection.close()

    @staticmethod
    def _migrate(connection: sqlite3.Connection) -> None:
        """Additive migrations only; SQLite makes drops/rewrites risky.

        The application is new, but an operator may have run an earlier build,
        so missing columns are added in place instead of failing at runtime.
        """

        wanted = {
            "devices": {"interfaces": "TEXT NOT NULL DEFAULT '[]'"},
        }
        for table, columns in wanted.items():
            existing = {
                row[1] for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if not existing:
                continue
            for name, declaration in columns.items():
                if name not in existing:
                    connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")

    def schema_version(self) -> str:
        with self.reader() as conn:
            row = conn.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()
            return row["value"] if row else "0"

    def integrity_check(self) -> str:
        with self.reader() as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            return row[0] if row else "unknown"

    def table_counts(self) -> dict[str, int]:
        tables = ("devices", "trust", "events", "alerts", "scans", "quarantine", "audit_log", "admins")
        counts: dict[str, int] = {}
        with self.reader() as conn:
            for table in tables:
                try:
                    counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                except sqlite3.Error:
                    counts[table] = 0
        return counts


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None
