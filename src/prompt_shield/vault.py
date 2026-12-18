"""SQLite-backed bidirectional token vault and message cache."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Dict, List, Optional, Tuple

VALID_CATEGORIES = ("THEME", "STYLE", "ROLE", "SCENE", "TAG", "NAME", "MISC")
TOKEN_PREFIX = "‹PS:"
TOKEN_SUFFIX = "›"


class VaultError(RuntimeError):
    """Raised when the local mapping vault cannot be read or written."""


@dataclass(frozen=True)
class MappingRecord:
    """One bidirectional redaction mapping entry."""

    namespace: str
    raw_span: str
    category: str
    token: str
    source: str


def normalize_category(category: str) -> str:
    """Coerce category names into the fixed neutral category enum."""
    upper = (category or "").strip().upper()
    if upper in VALID_CATEGORIES:
        return upper
    return "MISC"


def hash_content(text: str) -> str:
    """Return a SHA-256 hex digest for cache keying without storing raw text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ShieldVault:
    """Thread-safe SQLite WAL store for deterministic token mappings."""

    def __init__(self, db_path: str) -> None:
        self._db_path = Path(os.path.expanduser(db_path))
        self._lock = threading.RLock()
        self._conn = self._open_and_init()

    @property
    def db_path(self) -> Path:
        """Return the resolved path to the SQLite database."""
        return self._db_path

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def _open_and_init(self) -> sqlite3.Connection:
        try:
            parent = self._db_path.parent
            parent.mkdir(parents=True, exist_ok=True)
            if parent.stat().st_uid == os.getuid() and str(parent.resolve()) not in ("/tmp", "/private/tmp"):
                os.chmod(parent, 0o700)
            conn = sqlite3.connect(
                str(self._db_path),
                check_same_thread=False,
                isolation_level=None,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            self._create_schema(conn)
            os.chmod(self._db_path, 0o600)
            return conn
        except (OSError, sqlite3.Error) as exc:
            raise VaultError(f"Vault initialization failed: {type(exc).__name__}") from exc

    @staticmethod
    def _create_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS mappings (
                namespace TEXT NOT NULL,
                raw_span TEXT NOT NULL,
                category TEXT NOT NULL,
                token TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at REAL NOT NULL,
                PRIMARY KEY (namespace, raw_span),
                UNIQUE (namespace, token)
            );
            CREATE TABLE IF NOT EXISTS sequences (
                namespace TEXT NOT NULL,
                category TEXT NOT NULL,
                next_seq INTEGER NOT NULL,
                PRIMARY KEY (namespace, category)
            );
            CREATE TABLE IF NOT EXISTS meta (
                namespace TEXT PRIMARY KEY,
                rules_epoch INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS message_cache (
                namespace TEXT NOT NULL,
                role TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                rules_epoch INTEGER NOT NULL,
                sanitized_text TEXT NOT NULL,
                created_at REAL NOT NULL,
                PRIMARY KEY (namespace, role, content_hash, rules_epoch)
            );
            """
        )

    def _run_write_tx(self, action):
        """Execute a write callback inside BEGIN IMMEDIATE with short busy retry."""
        for attempt in range(3):
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                result = action()
                self._conn.execute("COMMIT")
                return result
            except sqlite3.OperationalError as exc:
                self._safe_rollback()
                if "locked" in str(exc).lower() and attempt < 2:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                raise VaultError(f"Vault write failed: {type(exc).__name__}") from exc
            except sqlite3.Error as exc:
                self._safe_rollback()
                raise VaultError(f"Vault write failed: {type(exc).__name__}") from exc
        raise VaultError("Vault write failed: OperationalError")

    def _safe_rollback(self) -> None:
        try:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def get_rules_epoch(self, namespace: str) -> int:
        """Return the current cache invalidation epoch for a namespace."""
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT rules_epoch FROM meta WHERE namespace = ?",
                    (namespace,),
                ).fetchone()
                return int(row["rules_epoch"]) if row else 1
            except sqlite3.Error as exc:
                raise VaultError(f"Vault read failed: {type(exc).__name__}") from exc

    def _bump_rules_epoch_locked(self, namespace: str) -> int:
        row = self._conn.execute(
            "SELECT rules_epoch FROM meta WHERE namespace = ?",
            (namespace,),
        ).fetchone()
        next_epoch = (int(row["rules_epoch"]) + 1) if row else 2
        self._conn.execute(
            """
            INSERT INTO meta(namespace, rules_epoch) VALUES (?, ?)
            ON CONFLICT(namespace) DO UPDATE SET rules_epoch = excluded.rules_epoch
            """,
            (namespace, next_epoch),
        )
        return next_epoch

    def get_or_create_token(
        self,
        namespace: str,
        raw_span: str,
        category: str,
        source: str = "llm",
        bump_epoch: bool = False,
    ) -> str:
        """Return an existing token for raw_span or allocate a deterministic new one."""
        if not raw_span:
            raise ValueError("raw_span must be non-empty")
        norm_cat = normalize_category(category)
        with self._lock:
            def _write() -> str:
                row = self._conn.execute(
                    "SELECT token FROM mappings WHERE namespace = ? AND raw_span = ?",
                    (namespace, raw_span),
                ).fetchone()
                if row:
                    return str(row["token"])
                seq_row = self._conn.execute(
                    "SELECT next_seq FROM sequences WHERE namespace = ? AND category = ?",
                    (namespace, norm_cat),
                ).fetchone()
                seq = int(seq_row["next_seq"]) if seq_row else 1
                token = f"{TOKEN_PREFIX}{norm_cat}_{seq:03d}{TOKEN_SUFFIX}"
                self._conn.execute(
                    """
                    INSERT INTO sequences(namespace, category, next_seq) VALUES (?, ?, ?)
                    ON CONFLICT(namespace, category) DO UPDATE SET next_seq = excluded.next_seq
                    """,
                    (namespace, norm_cat, seq + 1),
                )
                self._conn.execute(
                    """
                    INSERT INTO mappings(namespace, raw_span, category, token, source, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (namespace, raw_span, norm_cat, token, source, time.time()),
                )
                if bump_epoch:
                    self._bump_rules_epoch_locked(namespace)
                return token

            return str(self._run_write_tx(_write))

    def remove_mapping(self, namespace: str, raw_or_token: str) -> bool:
        """Remove a mapping by raw_span or token and bump rules_epoch."""
        with self._lock:
            def _delete() -> bool:
                cursor = self._conn.execute(
                    """
                    DELETE FROM mappings
                    WHERE namespace = ? AND (raw_span = ? OR token = ?)
                    """,
                    (namespace, raw_or_token, raw_or_token),
                )
                deleted = cursor.rowcount > 0
                if deleted:
                    self._bump_rules_epoch_locked(namespace)
                return deleted

            return bool(self._run_write_tx(_delete))

    def list_mappings(self, namespace: str) -> List[MappingRecord]:
        """Return all mapping records in a namespace ordered by span length descending."""
        with self._lock:
            try:
                rows = self._conn.execute(
                    """
                    SELECT namespace, raw_span, category, token, source
                    FROM mappings
                    WHERE namespace = ?
                    ORDER BY LENGTH(raw_span) DESC, created_at ASC
                    """,
                    (namespace,),
                ).fetchall()
                return [
                    MappingRecord(
                        namespace=str(r["namespace"]),
                        raw_span=str(r["raw_span"]),
                        category=str(r["category"]),
                        token=str(r["token"]),
                        source=str(r["source"]),
                    )
                    for r in rows
                ]
            except sqlite3.Error as exc:
                raise VaultError(f"Vault list failed: {type(exc).__name__}") from exc

    def get_token_map(self, namespace: str) -> Dict[str, str]:
        """Return token -> raw_span lookup dictionary for a namespace."""
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT token, raw_span FROM mappings WHERE namespace = ?",
                    (namespace,),
                ).fetchall()
                return {str(r["token"]): str(r["raw_span"]) for r in rows}
            except sqlite3.Error as exc:
                raise VaultError(f"Vault token map read failed: {type(exc).__name__}") from exc

    def lookup_token(self, namespace: str, token: str) -> Optional[str]:
        """Look up raw_span for a single token in a namespace."""
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT raw_span FROM mappings WHERE namespace = ? AND token = ?",
                    (namespace, token),
                ).fetchone()
                return str(row["raw_span"]) if row else None
            except sqlite3.Error as exc:
                raise VaultError(f"Vault lookup failed: {type(exc).__name__}") from exc

    def get_cached_message(
        self, namespace: str, role: str, raw_content: str
    ) -> Optional[str]:
        """Return cached sanitized message text for the active rules_epoch if present."""
        digest = hash_content(raw_content)
        with self._lock:
            try:
                epoch = self.get_rules_epoch(namespace)
                row = self._conn.execute(
                    """
                    SELECT sanitized_text FROM message_cache
                    WHERE namespace = ? AND role = ? AND content_hash = ? AND rules_epoch = ?
                    """,
                    (namespace, role, digest, epoch),
                ).fetchone()
                return str(row["sanitized_text"]) if row else None
            except sqlite3.Error as exc:
                raise VaultError(f"Vault cache read failed: {type(exc).__name__}") from exc

    def put_cached_message(
        self, namespace: str, role: str, raw_content: str, sanitized_text: str
    ) -> None:
        """Persist sanitized message text keyed by content hash and rules_epoch."""
        digest = hash_content(raw_content)
        with self._lock:
            def _put() -> None:
                epoch = self.get_rules_epoch(namespace)
                self._conn.execute(
                    """
                    INSERT INTO message_cache(
                        namespace, role, content_hash, rules_epoch, sanitized_text, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(namespace, role, content_hash, rules_epoch)
                    DO UPDATE SET sanitized_text = excluded.sanitized_text,
                                  created_at = excluded.created_at
                    """,
                    (namespace, role, digest, epoch, sanitized_text, time.time()),
                )

            self._run_write_tx(_put)

    def count_stats(self, namespace: str) -> Tuple[int, int]:
        """Return (mapping_count, rules_epoch) for health and status reporting."""
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM mappings WHERE namespace = ?",
                    (namespace,),
                ).fetchone()
                return int(row["cnt"]), self.get_rules_epoch(namespace)
            except sqlite3.Error as exc:
                raise VaultError(f"Vault stats failed: {type(exc).__name__}") from exc
