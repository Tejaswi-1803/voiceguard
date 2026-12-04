"""Validated API models for VoiceGuard events and responses."""

from enum import Enum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EventType(str, Enum):
    CALL_STARTED = "CALL_STARTED"
    CONSENT_GRANTED = "CONSENT_GRANTED"
    CONSENT_REVOKED = "CONSENT_REVOKED"
    AUTHORIZATION_VERIFIED = "AUTHORIZATION_VERIFIED"
    TOOL_REQUESTED = "TOOL_REQUESTED"
    HANDOFF = "HANDOFF"
    CALL_ENDED = "CALL_ENDED"


class DecisionName(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class CallStatus(str, Enum):
    ACTIVE = "ACTIVE"
    HANDED_OFF = "HANDED_OFF"
    ENDED = "ENDED"
    UNKNOWN = "UNKNOWN"


class EventRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(min_length=1, max_length=128)
    call_id: str = Field(min_length=1, max_length=128)
    sequence: int = Field(ge=1)
    event_type: EventType
    tool_name: str | None = Field(default=None, min_length=1, max_length=128)
    trusted_authorization: bool | None = None

    @model_validator(mode="after")
    def validate_event_fields(self) -> Self:
        needs_tool = self.event_type in {
            EventType.AUTHORIZATION_VERIFIED,
            EventType.TOOL_REQUESTED,
        }
        if needs_tool and self.tool_name is None:
            raise ValueError(f"{self.event_type.value} requires tool_name")
        if not needs_tool and self.tool_name is not None:
            raise ValueError(f"{self.event_type.value} must not include tool_name")
        needs_trust_signal = self.event_type == EventType.AUTHORIZATION_VERIFIED
        if needs_trust_signal and self.trusted_authorization is None:
            raise ValueError(
                "AUTHORIZATION_VERIFIED requires trusted_authorization"
            )
        if not needs_trust_signal and self.trusted_authorization is not None:
            raise ValueError(
                f"{self.event_type.value} must not include trusted_authorization"
            )
        return self


class EventResponse(BaseModel):
    event_id: str
    call_id: str
    decision: DecisionName
    reason: str
    sequence: int
    call_status: CallStatus
    replayed: bool = False


class CallResponse(BaseModel):
    call_id: str
    status: CallStatus
    next_sequence: int
    consent_active: bool
    authorized_tools: list[str]


class AuditEntry(BaseModel):
    audit_id: int
    event_id: str
    call_id: str
    decision: DecisionName
    reason: str
    sequence: int
    timestamp: str
    entry_type: str


class AuditResponse(BaseModel):
    items: list[AuditEntry]
    limit: int
    offset: int


class GatewayDirection(str, Enum):
    INCOMING = "INCOMING"
    OUTGOING = "OUTGOING"


class GatewaySeverity(str, Enum):
    CRITICAL = "CRITICAL"
    WARNING = "WARNING"
    INFO = "INFO"


class GatewayAction(str, Enum):
    BLOCK = "BLOCK"
    MASK = "MASK"
    ALLOW = "ALLOW"


class GatewayCategory(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    PASSWORD = "password"
    API_KEY = "api_key"
    SENSITIVE_DATA = "sensitive_data"
    SECURITY_CODE = "security_code"
    VULNERABILITY = "vulnerability"
    CUSTOM = "custom"


class GatewayPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=120)
    category: GatewayCategory
    severity: GatewaySeverity
    action: GatewayAction
    enabled: bool = True
    rule_value: str | None = Field(default=None, min_length=1, max_length=120)
    description: str = Field(default="", max_length=300)

    @model_validator(mode="after")
    def validate_custom_rule(self) -> Self:
        if self.category == GatewayCategory.CUSTOM and not self.rule_value:
            raise ValueError("Custom policies require a literal detection phrase.")
        if self.category != GatewayCategory.CUSTOM and self.rule_value:
            raise ValueError("Only custom policies can set a detection phrase.")
        return self


class GatewayPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str | None = Field(default=None, min_length=1, max_length=120)
    category: GatewayCategory | None = None
    severity: GatewaySeverity | None = None
    action: GatewayAction | None = None
    enabled: bool | None = None
    rule_value: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=300)


class GatewayPolicy(BaseModel):
    id: str
    name: str
    category: GatewayCategory
    severity: GatewaySeverity
    action: GatewayAction
    enabled: bool
    rule_value: str | None
    description: str
    created_at: str
    updated_at: str


class GatewayInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    direction: GatewayDirection
    content: str = Field(min_length=1, max_length=20000)
    dry_run: bool = False


class GatewayDetectionMatch(BaseModel):
    policy_id: str
    policy_name: str
    category: GatewayCategory
    severity: GatewaySeverity
    action: GatewayAction
    match_count: int


class GatewayInspectResponse(BaseModel):
    event_id: str
    timestamp: str
    direction: GatewayDirection
    severity: GatewaySeverity
    would_action: GatewayAction
    action_taken: str
    request_status: str
    dry_run: bool
    is_attack: bool
    detection_count: int
    detected_categories: list[GatewayCategory]
    matched_policies: list[GatewayDetectionMatch]
    detected_content: str
    redacted_preview: str | None


class GatewayAuditEntry(BaseModel):
    event_id: str
    timestamp: str
    direction: GatewayDirection
    severity: GatewaySeverity
    would_action: GatewayAction
    action_taken: str
    request_status: str
    dry_run: bool
    client_ip: str
    is_attack: bool
    detection_count: int
    sensitive_count: int
    detected_categories: list[GatewayCategory]
    matched_policy_names: list[str]
    detected_content: str


class GatewayAuditResponse(BaseModel):
    items: list[GatewayAuditEntry]
    limit: int
    offset: int
    total: int
