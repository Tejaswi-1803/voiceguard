"""Coordinates ordering, idempotency, policy, SQLite, and simulation."""

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from app.policy import evaluate_event
from app.schemas import (
    CallResponse,
    CallStatus,
    DecisionName,
    EventRequest,
    EventResponse,
    EventType,
)
from app.storage import Storage
from app.simulator import record_action


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def event_fingerprint(event: EventRequest) -> str:
    canonical = json.dumps(
        event.model_dump(mode="json", exclude_none=True),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class EventService:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def process_event(self, event: EventRequest) -> EventResponse:
        fingerprint = event_fingerprint(event)
        timestamp = utc_timestamp()

        with self.storage.transaction() as connection:
            receipt = connection.execute(
                "SELECT payload_fingerprint, response_json FROM event_receipts "
                "WHERE event_id = ?",
                (event.event_id,),
            ).fetchone()
            if receipt is not None:
                if receipt["payload_fingerprint"] == fingerprint:
                    original = EventResponse.model_validate_json(
                        receipt["response_json"]
                    )
                    return original.model_copy(update={"replayed": True})
                return self._record_conflict(connection, event, timestamp)

            call = self.storage.get_call(connection, event.call_id)
            if call is None:
                if (
                    event.event_type == EventType.CALL_STARTED
                    and event.sequence == 1
                ):
                    connection.execute(
                        """
                        INSERT INTO calls (
                            call_id, status, next_sequence, consent_active
                        ) VALUES (?, 'ACTIVE', 2, 0)
                        """,
                        (event.call_id,),
                    )
                    return self._record_first_event(
                        connection,
                        event,
                        fingerprint,
                        timestamp,
                        DecisionName.ALLOW,
                        "Call started in the active state.",
                        CallStatus.ACTIVE,
                        entry_type="EVENT",
                    )
                return self._record_first_event(
                    connection,
                    event,
                    fingerprint,
                    timestamp,
                    DecisionName.BLOCK,
                    "Unknown call; the first event must be CALL_STARTED at sequence 1.",
                    CallStatus.UNKNOWN,
                    entry_type="UNKNOWN_CALL",
                )

            if event.sequence != call["next_sequence"]:
                return self._record_first_event(
                    connection,
                    event,
                    fingerprint,
                    timestamp,
                    DecisionName.BLOCK,
                    f"Out of order: expected sequence {call['next_sequence']}.",
                    CallStatus(call["status"]),
                    entry_type="OUT_OF_ORDER",
                )

            status = CallStatus(call["status"])
            authorized_tools = self.storage.get_authorized_tools(
                connection, event.call_id
            )
            result = evaluate_event(
                event,
                status,
                bool(call["consent_active"]),
                authorized_tools,
            )

            if result.decision == DecisionName.ALLOW:
                self._apply_transition(connection, event)

            connection.execute(
                "UPDATE calls SET next_sequence = ? WHERE call_id = ?",
                (event.sequence + 1, event.call_id),
            )
            updated_call = self.storage.get_call(connection, event.call_id)
            assert updated_call is not None
            return self._record_first_event(
                connection,
                event,
                fingerprint,
                timestamp,
                result.decision,
                result.reason,
                CallStatus(updated_call["status"]),
                entry_type="EVENT",
            )

    def _apply_transition(
        self,
        connection: sqlite3.Connection,
        event: EventRequest,
    ) -> None:
        if event.event_type == EventType.CONSENT_GRANTED:
            connection.execute(
                "UPDATE calls SET consent_active = 1 WHERE call_id = ?",
                (event.call_id,),
            )
        elif event.event_type == EventType.CONSENT_REVOKED:
            connection.execute(
                "UPDATE calls SET consent_active = 0 WHERE call_id = ?",
                (event.call_id,),
            )
        elif event.event_type == EventType.AUTHORIZATION_VERIFIED:
            connection.execute(
                """
                INSERT OR IGNORE INTO call_authorizations (call_id, tool_name)
                VALUES (?, ?)
                """,
                (event.call_id, event.tool_name),
            )
        elif event.event_type == EventType.HANDOFF:
            connection.execute(
                """
                UPDATE calls
                SET status = 'HANDED_OFF', consent_active = 0
                WHERE call_id = ?
                """,
                (event.call_id,),
            )
            self.storage.clear_authorizations(connection, event.call_id)
        elif event.event_type == EventType.CALL_ENDED:
            connection.execute(
                """
                UPDATE calls
                SET status = 'ENDED', consent_active = 0
                WHERE call_id = ?
                """,
                (event.call_id,),
            )
            self.storage.clear_authorizations(connection, event.call_id)
        elif event.event_type == EventType.CALL_STARTED:
            raise RuntimeError("CALL_STARTED is only handled when creating a call.")

    def _record_first_event(
        self,
        connection: sqlite3.Connection,
        event: EventRequest,
        fingerprint: str,
        timestamp: str,
        decision: DecisionName,
        reason: str,
        status: CallStatus,
        *,
        entry_type: str,
    ) -> EventResponse:
        response = EventResponse(
            event_id=event.event_id,
            call_id=event.call_id,
            decision=decision,
            reason=reason,
            sequence=event.sequence,
            call_status=status,
        )
        self.storage.save_receipt(
            connection,
            event_id=event.event_id,
            call_id=event.call_id,
            fingerprint=fingerprint,
            event_type=event.event_type.value,
            sequence=event.sequence,
            decision=decision.value,
            reason=reason,
            response_json=response.model_dump_json(),
            timestamp=timestamp,
        )
        self.storage.write_audit(
            connection,
            event_id=event.event_id,
            call_id=event.call_id,
            decision=decision.value,
            reason=reason,
            sequence=event.sequence,
            timestamp=timestamp,
            entry_type=entry_type,
        )
        if (
            decision == DecisionName.ALLOW
            and event.event_type == EventType.TOOL_REQUESTED
        ):
            record_action(connection, event, timestamp)
        return response

    def _record_conflict(
        self,
        connection: sqlite3.Connection,
        event: EventRequest,
        timestamp: str,
    ) -> EventResponse:
        reason = "Event ID conflict: this ID was previously used with a different payload."
        self.storage.write_audit(
            connection,
            event_id=event.event_id,
            call_id=event.call_id,
            decision=DecisionName.BLOCK.value,
            reason=reason,
            sequence=event.sequence,
            timestamp=timestamp,
            entry_type="ID_CONFLICT",
        )
        call = self.storage.get_call(connection, event.call_id)
        status = CallStatus(call["status"]) if call else CallStatus.UNKNOWN
        return EventResponse(
            event_id=event.event_id,
            call_id=event.call_id,
            decision=DecisionName.BLOCK,
            reason=reason,
            sequence=event.sequence,
            call_status=status,
        )

    def get_call(self, call_id: str) -> CallResponse | None:
        with closing(self.storage.connect()) as connection:
            call = self.storage.get_call(connection, call_id)
            if call is None:
                return None
            return CallResponse(
                call_id=call["call_id"],
                status=CallStatus(call["status"]),
                next_sequence=call["next_sequence"],
                consent_active=bool(call["consent_active"]),
                authorized_tools=sorted(
                    self.storage.get_authorized_tools(connection, call_id)
                ),
            )

    def get_audit(
        self,
        call_id: str | None,
        decision: DecisionName | None,
        limit: int,
        offset: int,
    ) -> list[sqlite3.Row]:
        clauses: list[str] = []
        values: list[str | int] = []
        if call_id is not None:
            clauses.append("call_id = ?")
            values.append(call_id)
        if decision is not None:
            clauses.append("decision = ?")
            values.append(decision.value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        values.extend((limit, offset))
        with closing(self.storage.connect()) as connection:
            return connection.execute(
                f"""
                SELECT audit_id, event_id, call_id, decision, reason, sequence,
                       timestamp, entry_type
                FROM audit_log {where}
                ORDER BY audit_id DESC LIMIT ? OFFSET ?
                """,
                values,
            ).fetchall()
