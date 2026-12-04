"""SQLite schema and transaction helpers."""

import os
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "voiceguard.sqlite3"
BUSY_TIMEOUT_MS = 5000


class DatabaseBusyError(Exception):
    """Raised when SQLite cannot acquire a write lock within its timeout."""


class Storage:
    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(
            db_path or os.environ.get("VOICEGUARD_DB_PATH", DEFAULT_DB_PATH)
        )

    def connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(
            str(self.db_path),
            timeout=BUSY_TIMEOUT_MS / 1000,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        return connection

    def initialize(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS calls (
                    call_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK (
                        status IN ('ACTIVE', 'HANDED_OFF', 'ENDED')
                    ),
                    next_sequence INTEGER NOT NULL CHECK (next_sequence >= 2),
                    consent_active INTEGER NOT NULL CHECK (
                        consent_active IN (0, 1)
                    )
                );

                CREATE TABLE IF NOT EXISTS call_authorizations (
                    call_id TEXT NOT NULL REFERENCES calls(call_id),
                    tool_name TEXT NOT NULL,
                    PRIMARY KEY (call_id, tool_name)
                );

                CREATE TABLE IF NOT EXISTS event_receipts (
                    event_id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    payload_fingerprint TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'BLOCK')),
                    reason TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'BLOCK')),
                    reason TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    entry_type TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_call_time
                    ON audit_log(call_id, audit_id DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_decision
                    ON audit_log(decision, audit_id DESC);

                CREATE TABLE IF NOT EXISTS simulated_actions (
                    action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE
                        REFERENCES event_receipts(event_id),
                    call_id TEXT NOT NULL REFERENCES calls(call_id),
                    tool_name TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_policies (
                    policy_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL CHECK (
                        severity IN ('CRITICAL', 'WARNING', 'INFO')
                    ),
                    action TEXT NOT NULL CHECK (
                        action IN ('BLOCK', 'MASK', 'ALLOW')
                    ),
                    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                    rule_value TEXT,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_security_policy_name
                    ON security_policies(name COLLATE NOCASE);

                CREATE TABLE IF NOT EXISTS gateway_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    direction TEXT NOT NULL CHECK (
                        direction IN ('INCOMING', 'OUTGOING')
                    ),
                    severity TEXT NOT NULL CHECK (
                        severity IN ('CRITICAL', 'WARNING', 'INFO')
                    ),
                    would_action TEXT NOT NULL CHECK (
                        would_action IN ('BLOCK', 'MASK', 'ALLOW')
                    ),
                    action_taken TEXT NOT NULL CHECK (
                        action_taken IN ('BLOCK', 'MASK', 'ALLOW', 'SIMULATED')
                    ),
                    request_status TEXT NOT NULL,
                    dry_run INTEGER NOT NULL CHECK (dry_run IN (0, 1)),
                    client_ip TEXT NOT NULL,
                    is_attack INTEGER NOT NULL CHECK (is_attack IN (0, 1)),
                    detection_count INTEGER NOT NULL CHECK (detection_count >= 0),
                    sensitive_count INTEGER NOT NULL CHECK (sensitive_count >= 0),
                    detected_categories TEXT NOT NULL,
                    matched_policy_names TEXT NOT NULL,
                    detected_content TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_gateway_events_time
                    ON gateway_events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_gateway_events_severity_time
                    ON gateway_events(severity, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_gateway_events_action_time
                    ON gateway_events(would_action, timestamp DESC);

                CREATE TABLE IF NOT EXISTS gateway_event_matches (
                    match_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL REFERENCES gateway_events(event_id)
                        ON DELETE CASCADE,
                    policy_id TEXT NOT NULL,
                    policy_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    action TEXT NOT NULL,
                    match_count INTEGER NOT NULL CHECK (match_count > 0)
                );
                CREATE INDEX IF NOT EXISTS idx_gateway_matches_policy
                    ON gateway_event_matches(policy_id, event_id);

                CREATE TABLE IF NOT EXISTS gateway_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._seed_gateway_policies(connection)

    @staticmethod
    def _seed_gateway_policies(connection: sqlite3.Connection) -> None:
        from app.gateway import DEFAULT_POLICIES

        connection.execute("BEGIN IMMEDIATE")
        try:
            seeded = connection.execute(
                "SELECT value FROM gateway_metadata "
                "WHERE key = 'gateway_policy_defaults_v1'"
            ).fetchone()
            if seeded is None:
                timestamp = datetime.now(timezone.utc).isoformat(
                    timespec="milliseconds"
                )
                connection.executemany(
                    """
                    INSERT INTO security_policies (
                        policy_id, name, category, severity, action, enabled,
                        rule_value, description, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 1, NULL, ?, ?, ?)
                    """,
                    [
                        (
                            policy_id,
                            name,
                            category,
                            severity,
                            action,
                            description,
                            timestamp,
                            timestamp,
                        )
                        for policy_id, name, category, severity, action, description
                        in DEFAULT_POLICIES
                    ],
                )
                connection.execute(
                    "INSERT INTO gateway_metadata (key, value) "
                    "VALUES ('gateway_policy_defaults_v1', 'seeded')"
                )
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except sqlite3.OperationalError as error:
            if connection.in_transaction:
                connection.rollback()
            message = str(error).lower()
            if "locked" in message or "busy" in message:
                raise DatabaseBusyError(
                    "Database is busy; retry the request."
                ) from error
            raise
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def get_call(
        connection: sqlite3.Connection, call_id: str
    ) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT call_id, status, next_sequence, consent_active "
            "FROM calls WHERE call_id = ?",
            (call_id,),
        ).fetchone()

    @staticmethod
    def get_authorized_tools(
        connection: sqlite3.Connection, call_id: str
    ) -> set[str]:
        rows = connection.execute(
            "SELECT tool_name FROM call_authorizations WHERE call_id = ?",
            (call_id,),
        ).fetchall()
        return {row["tool_name"] for row in rows}

    @staticmethod
    def clear_authorizations(
        connection: sqlite3.Connection, call_id: str
    ) -> None:
        connection.execute(
            "DELETE FROM call_authorizations WHERE call_id = ?", (call_id,)
        )

    @staticmethod
    def save_receipt(
        connection: sqlite3.Connection,
        *,
        event_id: str,
        call_id: str,
        fingerprint: str,
        event_type: str,
        sequence: int,
        decision: str,
        reason: str,
        response_json: str,
        timestamp: str,
    ) -> None:
        connection.execute(
            """
            INSERT INTO event_receipts (
                event_id, call_id, payload_fingerprint, event_type, sequence,
                decision, reason, response_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                call_id,
                fingerprint,
                event_type,
                sequence,
                decision,
                reason,
                response_json,
                timestamp,
            ),
        )

    @staticmethod
    def write_audit(
        connection: sqlite3.Connection,
        *,
        event_id: str,
        call_id: str,
        decision: str,
        reason: str,
        sequence: int,
        timestamp: str,
        entry_type: str,
    ) -> None:
        connection.execute(
            """
            INSERT INTO audit_log (
                event_id, call_id, decision, reason, sequence, timestamp,
                entry_type
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                call_id,
                decision,
                reason,
                sequence,
                timestamp,
                entry_type,
            ),
        )
