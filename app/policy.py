"""Small deterministic policy rules. Tool execution is simulation-only."""

from dataclasses import dataclass

from app.schemas import CallStatus, DecisionName, EventRequest, EventType

ORDINARY_TOOLS = frozenset({"lookup_demo_record"})
SENSITIVE_TOOLS = frozenset({"update_demo_record"})
PROHIBITED_TOOLS = frozenset({"erase_audit_log"})


@dataclass(frozen=True)
class PolicyDecision:
    decision: DecisionName
    reason: str


def allow(reason: str) -> PolicyDecision:
    return PolicyDecision(DecisionName.ALLOW, reason)


def block(reason: str) -> PolicyDecision:
    return PolicyDecision(DecisionName.BLOCK, reason)


def evaluate_event(
    event: EventRequest,
    status: CallStatus,
    consent_active: bool,
    authorized_tools: set[str],
) -> PolicyDecision:
    """Evaluate an in-sequence event without changing call state."""
    event_type = event.event_type

    if status == CallStatus.ENDED:
        return block("The call has ended; no further event can change its state.")

    if status == CallStatus.HANDED_OFF and event_type != EventType.CALL_ENDED:
        return block("The call was handed off; autonomous processing is disabled.")

    if event_type == EventType.CALL_STARTED:
        return block("This call has already started.")
    if event_type == EventType.CONSENT_GRANTED:
        return allow("Consent was granted for this call.")
    if event_type == EventType.CONSENT_REVOKED:
        return allow("Consent was revoked for this call.")
    if event_type == EventType.HANDOFF:
        if status != CallStatus.ACTIVE:
            return block("Handoff is only valid for an active call.")
        return allow("The call was handed off to a human.")
    if event_type == EventType.CALL_ENDED:
        return allow("The call was ended.")
    if event_type == EventType.AUTHORIZATION_VERIFIED:
        tool = event.tool_name
        if tool not in SENSITIVE_TOOLS:
            return block(
                "Authorization may only be verified for a known sensitive tool."
            )
        if not event.trusted_authorization:
            return block("The trusted authorization signal was not verified.")
        return allow(f"Trusted authorization was verified for {tool}.")
    if event_type == EventType.TOOL_REQUESTED:
        tool = event.tool_name
        if tool in PROHIBITED_TOOLS:
            return block(f"Tool {tool} is prohibited.")
        if tool not in ORDINARY_TOOLS and tool not in SENSITIVE_TOOLS:
            return block(f"Tool {tool} is unknown.")
        if tool in SENSITIVE_TOOLS:
            if not consent_active:
                return block(f"Tool {tool} requires active consent.")
            if tool not in authorized_tools:
                return block(
                    f"Tool {tool} requires trusted, tool-specific authorization."
                )
        return allow(f"Tool {tool} is permitted by the current call policy.")

    return block("The event type is not supported by the policy.")
