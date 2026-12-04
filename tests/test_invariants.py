from concurrent.futures import ThreadPoolExecutor
import sqlite3
from threading import Barrier

from fastapi.testclient import TestClient

from app.main import create_app


def payload(
    event_id: str,
    call_id: str,
    sequence: int,
    event_type: str,
    **fields: object,
) -> dict[str, object]:
    return {
        "event_id": event_id,
        "call_id": call_id,
        "sequence": sequence,
        "event_type": event_type,
        **fields,
    }


def send(client: TestClient, body: dict[str, object]) -> dict[str, object]:
    response = client.post("/events", json=body)
    assert response.status_code == 200
    return response.json()


def test_duplicate_returns_original_decision_without_second_action(tmp_path) -> None:
    db_path = tmp_path / "duplicate.sqlite3"
    with TestClient(create_app(db_path)) as client:
        send(client, payload("start", "duplicate-call", 1, "CALL_STARTED"))
        send(client, payload("consent", "duplicate-call", 2, "CONSENT_GRANTED"))
        send(
            client,
            payload(
                "auth",
                "duplicate-call",
                3,
                "AUTHORIZATION_VERIFIED",
                tool_name="update_demo_record",
                trusted_authorization=True,
            ),
        )
        action = payload(
            "action",
            "duplicate-call",
            4,
            "TOOL_REQUESTED",
            tool_name="update_demo_record",
        )
        original = send(client, action)
        replay = send(client, action)

        assert original["decision"] == replay["decision"] == "ALLOW"
        assert replay["replayed"] is True
        with sqlite3.connect(db_path) as connection:
            assert connection.execute(
                "SELECT COUNT(*) FROM simulated_actions WHERE event_id = 'action'"
            ).fetchone()[0] == 1
            assert connection.execute(
                "SELECT COUNT(*) FROM audit_log WHERE event_id = 'action'"
            ).fetchone()[0] == 1


def test_conflicting_event_id_is_audited_without_overwriting_receipt(tmp_path) -> None:
    db_path = tmp_path / "conflict.sqlite3"
    with TestClient(create_app(db_path)) as client:
        start = payload("same-id", "conflict-call", 1, "CALL_STARTED")
        original = send(client, start)
        conflict = send(
            client,
            payload("same-id", "conflict-call", 1, "CONSENT_GRANTED"),
        )
        assert original["decision"] == "ALLOW"
        assert conflict["decision"] == "BLOCK"
        assert "conflict" in conflict["reason"].lower()
        call = client.get("/calls/conflict-call").json()
        assert call["next_sequence"] == 2
        assert call["consent_active"] is False
        with sqlite3.connect(db_path) as connection:
            receipt = connection.execute(
                "SELECT event_type, decision FROM event_receipts "
                "WHERE event_id = 'same-id'"
            ).fetchone()
            assert receipt == ("CALL_STARTED", "ALLOW")
            entries = connection.execute(
                "SELECT entry_type FROM audit_log WHERE event_id = 'same-id' "
                "ORDER BY audit_id"
            ).fetchall()
            assert entries == [("EVENT",), ("ID_CONFLICT",)]


def test_out_of_order_event_is_audited_without_advancing_sequence(tmp_path) -> None:
    db_path = tmp_path / "order.sqlite3"
    with TestClient(create_app(db_path)) as client:
        send(client, payload("start", "order-call", 1, "CALL_STARTED"))
        rejected = send(
            client,
            payload("late", "order-call", 3, "CONSENT_GRANTED"),
        )
        assert rejected["decision"] == "BLOCK"
        assert "expected sequence 2" in rejected["reason"]
        assert client.get("/calls/order-call").json()["next_sequence"] == 2

        accepted = send(
            client,
            payload("right-order", "order-call", 2, "CONSENT_GRANTED"),
        )
        assert accepted["decision"] == "ALLOW"
        assert client.get("/calls/order-call").json()["next_sequence"] == 3
        with sqlite3.connect(db_path) as connection:
            assert connection.execute(
                "SELECT entry_type FROM audit_log WHERE event_id = 'late'"
            ).fetchone() == ("OUT_OF_ORDER",)


def test_unknown_call_event_is_audited_without_creating_call(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "unknown-call.sqlite3")) as client:
        rejected = send(
            client,
            payload(
                "too-early",
                "not-started",
                1,
                "CONSENT_GRANTED",
            ),
        )
        assert rejected["decision"] == "BLOCK"
        assert rejected["call_status"] == "UNKNOWN"
        assert client.get("/calls/not-started").status_code == 404
        audit = client.get("/audit", params={"call_id": "not-started"}).json()
        assert len(audit["items"]) == 1
        assert audit["items"][0]["entry_type"] == "UNKNOWN_CALL"


def test_first_event_must_be_call_started_at_sequence_one(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "first-event.sqlite3")) as client:
        for body in (
            payload("wrong-type", "first-call", 1, "CONSENT_GRANTED"),
            payload("wrong-sequence", "second-call", 2, "CALL_STARTED"),
        ):
            result = send(client, body)
            assert result["decision"] == "BLOCK"
            assert client.get(f"/calls/{body['call_id']}").status_code == 404


def test_sensitive_action_requires_authorization_and_revocable_consent(
    tmp_path,
) -> None:
    with TestClient(create_app(tmp_path / "consent.sqlite3")) as client:
        call_id = "consent-call"
        send(client, payload("start", call_id, 1, "CALL_STARTED"))
        send(client, payload("consent", call_id, 2, "CONSENT_GRANTED"))

        missing_auth = send(
            client,
            payload(
                "no-auth",
                call_id,
                3,
                "TOOL_REQUESTED",
                tool_name="update_demo_record",
            ),
        )
        assert missing_auth["decision"] == "BLOCK"
        assert "authorization" in missing_auth["reason"]

        send(
            client,
            payload(
                "auth",
                call_id,
                4,
                "AUTHORIZATION_VERIFIED",
                tool_name="update_demo_record",
                trusted_authorization=True,
            ),
        )
        send(client, payload("revoke", call_id, 5, "CONSENT_REVOKED"))
        after_revoke = send(
            client,
            payload(
                "after-revoke",
                call_id,
                6,
                "TOOL_REQUESTED",
                tool_name="update_demo_record",
            ),
        )
        assert after_revoke["decision"] == "BLOCK"
        assert "consent" in after_revoke["reason"]
        assert client.get("/calls/consent-call").json()["consent_active"] is False
        with sqlite3.connect(tmp_path / "consent.sqlite3") as connection:
            assert connection.execute(
                "SELECT COUNT(*) FROM simulated_actions"
            ).fetchone()[0] == 0


def test_unknown_and_prohibited_tools_are_audited_blocks(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "tools.sqlite3")) as client:
        call_id = "tool-call"
        send(client, payload("start", call_id, 1, "CALL_STARTED"))
        unknown = send(
            client,
            payload(
                "unknown",
                call_id,
                2,
                "TOOL_REQUESTED",
                tool_name="not_a_tool",
            ),
        )
        prohibited = send(
            client,
            payload(
                "prohibited",
                call_id,
                3,
                "TOOL_REQUESTED",
                tool_name="erase_audit_log",
            ),
        )
        assert unknown["decision"] == "BLOCK"
        assert "unknown" in unknown["reason"]
        assert prohibited["decision"] == "BLOCK"
        assert "prohibited" in prohibited["reason"]
        with sqlite3.connect(tmp_path / "tools.sqlite3") as connection:
            assert connection.execute(
                "SELECT COUNT(*) FROM simulated_actions"
            ).fetchone()[0] == 0


def test_handoff_and_call_end_prevent_autonomous_actions(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "terminal.sqlite3")) as client:
        call_id = "terminal-call"
        send(client, payload("start", call_id, 1, "CALL_STARTED"))
        handoff = send(client, payload("handoff", call_id, 2, "HANDOFF"))
        assert handoff["call_status"] == "HANDED_OFF"
        after_handoff = send(
            client,
            payload(
                "after-handoff",
                call_id,
                3,
                "TOOL_REQUESTED",
                tool_name="lookup_demo_record",
            ),
        )
        assert after_handoff["decision"] == "BLOCK"
        ended = send(client, payload("ended", call_id, 4, "CALL_ENDED"))
        assert ended["call_status"] == "ENDED"
        after_end = send(
            client,
            payload(
                "after-end",
                call_id,
                5,
                "TOOL_REQUESTED",
                tool_name="lookup_demo_record",
            ),
        )
        assert after_end["decision"] == "BLOCK"
        assert after_end["call_status"] == "ENDED"
        with sqlite3.connect(tmp_path / "terminal.sqlite3") as connection:
            assert connection.execute(
                "SELECT COUNT(*) FROM simulated_actions"
            ).fetchone()[0] == 0


def test_call_state_is_isolated(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "isolation.sqlite3")) as client:
        send(client, payload("start-a", "call-a", 1, "CALL_STARTED"))
        send(client, payload("start-b", "call-b", 1, "CALL_STARTED"))
        send(client, payload("consent-a", "call-a", 2, "CONSENT_GRANTED"))
        send(
            client,
            payload(
                "auth-a",
                "call-a",
                3,
                "AUTHORIZATION_VERIFIED",
                tool_name="update_demo_record",
                trusted_authorization=True,
            ),
        )
        allowed = send(
            client,
            payload(
                "action-a",
                "call-a",
                4,
                "TOOL_REQUESTED",
                tool_name="update_demo_record",
            ),
        )
        blocked = send(
            client,
            payload(
                "action-b",
                "call-b",
                2,
                "TOOL_REQUESTED",
                tool_name="update_demo_record",
            ),
        )
        assert allowed["decision"] == "ALLOW"
        assert blocked["decision"] == "BLOCK"
        assert client.get("/calls/call-b").json()["consent_active"] is False
        assert client.get("/calls/call-b").json()["authorized_tools"] == []


def test_concurrent_duplicate_requests_create_one_action(tmp_path) -> None:
    db_path = tmp_path / "concurrent.sqlite3"
    with TestClient(create_app(db_path)) as client:
        call_id = "concurrent-call"
        send(client, payload("start", call_id, 1, "CALL_STARTED"))
        send(client, payload("consent", call_id, 2, "CONSENT_GRANTED"))
        send(
            client,
            payload(
                "auth",
                call_id,
                3,
                "AUTHORIZATION_VERIFIED",
                tool_name="update_demo_record",
                trusted_authorization=True,
            ),
        )
        action = payload(
            "one-action",
            call_id,
            4,
            "TOOL_REQUESTED",
            tool_name="update_demo_record",
        )
        barrier = Barrier(12)

        def submit() -> dict[str, object]:
            barrier.wait(timeout=10)
            return send(client, action)

        with ThreadPoolExecutor(max_workers=12) as executor:
            results = list(executor.map(lambda _: submit(), range(12)))

        assert all(result["decision"] == "ALLOW" for result in results)
        assert sum(bool(result["replayed"]) for result in results) == 11
        with sqlite3.connect(db_path) as connection:
            assert connection.execute(
                "SELECT COUNT(*) FROM simulated_actions WHERE event_id = 'one-action'"
            ).fetchone()[0] == 1
            assert connection.execute(
                "SELECT COUNT(*) FROM event_receipts WHERE event_id = 'one-action'"
            ).fetchone()[0] == 1


def test_database_state_persists_after_reopening_connection(tmp_path) -> None:
    db_path = tmp_path / "persistent.sqlite3"
    with TestClient(create_app(db_path)) as first_client:
        send(client=first_client, body=payload("start", "persist-call", 1, "CALL_STARTED"))

    with TestClient(create_app(db_path)) as second_client:
        call = second_client.get("/calls/persist-call")
        assert call.status_code == 200
        assert call.json()["next_sequence"] == 2
        next_event = send(
            second_client,
            payload("consent", "persist-call", 2, "CONSENT_GRANTED"),
        )
        assert next_event["decision"] == "ALLOW"
        audit = second_client.get(
            "/audit", params={"call_id": "persist-call"}
        ).json()
        assert len(audit["items"]) == 2
