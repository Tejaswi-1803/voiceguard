from fastapi.testclient import TestClient

from app.main import create_app


def test_dashboard_and_static_assets_are_served(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "dashboard.sqlite3")) as client:
        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert (
            "<title>VoiceGuard – AI Voice Agent Safety &amp; Invariant Verification Framework</title>"
            in dashboard.text
        )
        assert "VOICEGUARD SECURITY CENTER" in dashboard.text

        stylesheet = client.get("/static/css/style.css")
        script = client.get("/static/js/app.js")
        assert stylesheet.status_code == 200
        assert "--page: #090909" in stylesheet.text
        assert script.status_code == 200
        assert 'fetchJson("/health")' in script.text


def test_health_event_processing_call_and_audit(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "api.sqlite3")) as client:
        assert client.get("/health").json() == {"status": "ok"}

        started = client.post(
            "/events",
            json={
                "event_id": "start-1",
                "call_id": "api-call",
                "sequence": 1,
                "event_type": "CALL_STARTED",
            },
        )
        assert started.status_code == 200
        assert started.json()["decision"] == "ALLOW"
        assert started.json()["call_status"] == "ACTIVE"

        consent = client.post(
            "/events",
            json={
                "event_id": "consent-1",
                "call_id": "api-call",
                "sequence": 2,
                "event_type": "CONSENT_GRANTED",
            },
        )
        assert consent.json()["decision"] == "ALLOW"

        call = client.get("/calls/api-call")
        assert call.status_code == 200
        assert call.json()["next_sequence"] == 3
        assert call.json()["consent_active"] is True

        audit = client.get("/audit", params={"call_id": "api-call"})
        assert audit.status_code == 200
        assert len(audit.json()["items"]) == 2
        assert audit.json()["items"][0]["event_id"] == "consent-1"
        assert "timestamp" in audit.json()["items"][0]


def test_schema_invalid_request_is_not_processed_or_audited(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "invalid.sqlite3")) as client:
        response = client.post(
            "/events",
            json={
                "event_id": "invalid-1",
                "call_id": "missing-fields",
                "sequence": 1,
                "event_type": "TOOL_REQUESTED",
            },
        )
        assert response.status_code == 422
        assert client.get("/calls/missing-fields").status_code == 404
        assert client.get("/audit").json()["items"] == []


def test_event_specific_fields_are_validated(tmp_path) -> None:
    with TestClient(create_app(tmp_path / "schema.sqlite3")) as client:
        response = client.post(
            "/events",
            json={
                "event_id": "bad-fields",
                "call_id": "call-schema",
                "sequence": 1,
                "event_type": "CALL_STARTED",
                "trusted_authorization": True,
            },
        )
        assert response.status_code == 422
