"""Records simulated tool actions; this module never calls external services."""

import sqlite3

from app.schemas import EventRequest


def record_action(
    connection: sqlite3.Connection, event: EventRequest, timestamp: str
) -> None:
    if event.tool_name is None:
        raise ValueError("A simulated action requires a tool name.")
    connection.execute(
        """
        INSERT INTO simulated_actions (event_id, call_id, tool_name, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (event.event_id, event.call_id, event.tool_name, timestamp),
    )
