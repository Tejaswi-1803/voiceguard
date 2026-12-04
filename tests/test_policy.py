from app.policy import evaluate_event
from app.schemas import CallStatus, DecisionName, EventRequest


def event(event_type: str, **fields: object) -> EventRequest:
    return EventRequest(
        event_id="event-1",
        call_id="call-1",
        sequence=1,
        event_type=event_type,
        **fields,
    )


def test_unknown_and_prohibited_tools_are_blocked() -> None:
    for tool_name, reason in [
        ("not_in_catalog", "unknown"),
        ("erase_audit_log", "prohibited"),
    ]:
        result = evaluate_event(
            event("TOOL_REQUESTED", tool_name=tool_name),
            CallStatus.ACTIVE,
            consent_active=True,
            authorized_tools=set(),
        )
        assert result.decision == DecisionName.BLOCK
        assert reason in result.reason


def test_sensitive_tool_needs_consent_and_tool_authorization() -> None:
    request = event("TOOL_REQUESTED", tool_name="update_demo_record")
    without_consent = evaluate_event(
        request, CallStatus.ACTIVE, False, {"update_demo_record"}
    )
    without_authorization = evaluate_event(
        request, CallStatus.ACTIVE, True, set()
    )
    permitted = evaluate_event(
        request, CallStatus.ACTIVE, True, {"update_demo_record"}
    )

    assert without_consent.decision == DecisionName.BLOCK
    assert "consent" in without_consent.reason
    assert without_authorization.decision == DecisionName.BLOCK
    assert "authorization" in without_authorization.reason
    assert permitted.decision == DecisionName.ALLOW


def test_authorization_requires_a_trusted_signal() -> None:
    trusted = event(
        "AUTHORIZATION_VERIFIED",
        tool_name="update_demo_record",
        trusted_authorization=True,
    )
    untrusted = trusted.model_copy(update={"trusted_authorization": False})

    assert (
        evaluate_event(trusted, CallStatus.ACTIVE, False, set()).decision
        == DecisionName.ALLOW
    )
    assert (
        evaluate_event(untrusted, CallStatus.ACTIVE, False, set()).decision
        == DecisionName.BLOCK
    )


def test_terminal_calls_cannot_request_tools() -> None:
    request = event("TOOL_REQUESTED", tool_name="lookup_demo_record")
    for status in (CallStatus.HANDED_OFF, CallStatus.ENDED):
        result = evaluate_event(request, status, True, set())
        assert result.decision == DecisionName.BLOCK
        assert "autonomous" in result.reason or "ended" in result.reason
