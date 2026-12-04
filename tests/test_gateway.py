import sqlite3
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.main import create_app


def inspect(client: TestClient, content: str, *, dry_run: bool = False):
    return client.post(
        "/gateway/inspect",
        json={
            "direction": "INCOMING",
            "content": content,
            "dry_run": dry_run,
        },
    )


def test_seeded_policies_and_policy_crud_persist(tmp_path) -> None:
    db_path = tmp_path / "policies.sqlite3"
    with TestClient(create_app(db_path)) as client:
        policies = client.get("/gateway/policies").json()["items"]
        assert len(policies) == 7
        email_policy = next(policy for policy in policies if policy["category"] == "email")
        assert email_policy["enabled"] is True

        created = client.post(
            "/gateway/policies",
            json={
                "name": "Internal Marker",
                "category": "custom",
                "severity": "WARNING",
                "action": "BLOCK",
                "rule_value": "internal-marker",
                "description": "Blocks a local test marker.",
            },
        )
        assert created.status_code == 201
        policy_id = created.json()["id"]
        assert created.json()["enabled"] is True
        assert (
            client.post(
                "/gateway/policies",
                json={
                    "name": "internal marker",
                    "category": "custom",
                    "severity": "WARNING",
                    "action": "BLOCK",
                    "rule_value": "different-marker",
                },
            ).status_code
            == 409
        )

        updated = client.patch(
            f"/gateway/policies/{policy_id}",
            json={"enabled": False, "severity": "INFO"},
        )
        assert updated.status_code == 200
        assert updated.json()["enabled"] is False
        assert updated.json()["severity"] == "INFO"
        assert any(
            policy["name"] == "Internal Marker"
            for policy in client.get("/gateway/policies").json()["items"]
        )

        assert client.delete(f"/gateway/policies/{policy_id}").status_code == 204
        assert client.delete(f"/gateway/policies/{policy_id}").status_code == 404

    with TestClient(create_app(db_path)) as reopened:
        remaining = reopened.get("/gateway/policies").json()["items"]
        assert len(remaining) == 7
        assert not any(policy["name"] == "Internal Marker" for policy in remaining)


def test_inspection_redacts_secrets_and_updates_shared_metrics(tmp_path) -> None:
    db_path = tmp_path / "detection.sqlite3"
    content = (
        "Contact demo.person@example.test or +1 415-555-0132. "
        "password=vg_test_password_72 api_key=VG_FAKE_TOKEN_0123456789 "
        "identifier 123-45-6789 UNION SELECT records"
    )
    with TestClient(create_app(db_path)) as client:
        response = inspect(client, content)
        assert response.status_code == 200
        result = response.json()
        assert result["would_action"] == "BLOCK"
        assert result["action_taken"] == "BLOCK"
        assert result["request_status"] == "BLOCKED"
        assert result["is_attack"] is True
        assert {
            "email",
            "phone",
            "password",
            "api_key",
            "sensitive_data",
            "vulnerability",
        }.issubset(set(result["detected_categories"]))
        assert "demo.person@example.test" not in result["redacted_preview"]
        assert "415-555-0132" not in result["redacted_preview"]
        assert "vg_test_password_72" not in result["redacted_preview"]
        assert "VG_FAKE_TOKEN_0123456789" not in result["redacted_preview"]
        assert "123-45-6789" not in result["redacted_preview"]

        overview = client.get("/gateway/overview").json()
        assert overview["attacks_detected"] == 1
        assert overview["attacks_blocked"] == 1
        assert overview["blocked_attempts"] == 1
        assert overview["sensitive_detections"] == 5
        assert overview["masked_information"] == 0
        assert overview["threat_score"] > 0
        assert overview["active_policies"] == 7

        audit = client.get("/gateway/audit").json()
        assert audit["total"] == 1
        assert audit["items"][0]["client_ip"] == "testclient"
        assert "vg_test_password_72" not in audit["items"][0]["detected_content"]
        assert audit["items"][0]["would_action"] == "BLOCK"

    with sqlite3.connect(db_path) as connection:
        stored = " ".join(
            str(value)
            for row in connection.execute(
                "SELECT detected_content, detected_categories, matched_policy_names "
                "FROM gateway_events"
            )
            for value in row
        )
        assert "vg_test_password_72" not in stored
        assert "VG_FAKE_TOKEN_0123456789" not in stored
        assert connection.execute(
            "SELECT COUNT(*) FROM gateway_events"
        ).fetchone()[0] == 1


def test_dry_run_is_logged_but_does_not_change_live_counters(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "dry-run.sqlite3")) as client:
        dry_run = inspect(
            client,
            "api_key=VG_DRY_RUN_TOKEN_0123456789",
            dry_run=True,
        )
        assert dry_run.status_code == 200
        assert dry_run.json()["would_action"] == "BLOCK"
        assert dry_run.json()["action_taken"] == "SIMULATED"
        assert dry_run.json()["request_status"] == "DRY_RUN"
        assert "VG_DRY_RUN_TOKEN_0123456789" not in dry_run.json()["redacted_preview"]

        overview = client.get("/gateway/overview").json()
        assert overview["total_events"] == 0
        assert overview["attacks_blocked"] == 0
        assert overview["simulated_events"] == 1

        actual = inspect(client, "api_key=VG_REAL_TEST_TOKEN_0123456789")
        assert actual.json()["action_taken"] == "BLOCK"
        overview = client.get("/gateway/overview").json()
        assert overview["total_events"] == 1
        assert overview["attacks_blocked"] == 1
        assert overview["simulated_events"] == 1

        audit = client.get("/gateway/audit", params={"action": "BLOCK"}).json()
        assert audit["total"] == 2
        assert {item["action_taken"] for item in audit["items"]} == {
            "BLOCK",
            "SIMULATED",
        }


def test_policy_changes_drive_detection_and_analytics_filters(tmp_path) -> None:
    db_path = tmp_path / "shared-state.sqlite3"
    with TestClient(create_app(db_path)) as client:
        policy = client.post(
            "/gateway/policies",
            json={
                "name": "Project Marker",
                "category": "custom",
                "severity": "CRITICAL",
                "action": "BLOCK",
                "rule_value": "vg-project-marker",
            },
        ).json()
        blocked = inspect(client, "contains vg-project-marker")
        assert blocked.json()["would_action"] == "BLOCK"

        changed = client.patch(
            f"/gateway/policies/{policy['id']}",
            json={"action": "ALLOW", "severity": "INFO"},
        )
        assert changed.status_code == 200
        allowed = inspect(client, "contains vg-project-marker")
        assert allowed.json()["would_action"] == "ALLOW"
        assert allowed.json()["severity"] == "INFO"

        event_date = datetime.fromisoformat(
            allowed.json()["timestamp"].replace("Z", "+00:00")
        ).date().isoformat()
        audit = client.get(
            "/gateway/audit",
            params={
                "severity": "INFO",
                "action": "ALLOW",
                "start_date": event_date,
                "end_date": event_date,
                "search": "Project Marker",
            },
        ).json()
        assert audit["total"] == 1
        assert audit["items"][0]["action_taken"] == "ALLOW"

        analytics = client.get(
            "/gateway/analytics",
            params={"start_date": event_date, "end_date": event_date},
        ).json()
        assert analytics["daily"][0]["detections"] == 2
        assert analytics["top_policies"][0]["name"] == "Project Marker"
        assert analytics["severity_distribution"]["CRITICAL"] == 1
        assert analytics["severity_distribution"]["INFO"] == 1
