"""Persisted security-policy evaluation for simulated gateway traffic."""

from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import json
import re
import sqlite3
from uuid import uuid4

from app.schemas import (
    GatewayAction,
    GatewayAuditEntry,
    GatewayAuditResponse,
    GatewayCategory,
    GatewayDetectionMatch,
    GatewayDirection,
    GatewayInspectRequest,
    GatewayInspectResponse,
    GatewayPolicy,
    GatewayPolicyCreate,
    GatewaySeverity,
)
from app.storage import Storage

DEFAULT_POLICIES = (
    (
        "default-email",
        "Email Masking",
        "email",
        "WARNING",
        "MASK",
        "Detects and masks email addresses in inspected text.",
    ),
    (
        "default-phone",
        "Phone Number Masking",
        "phone",
        "WARNING",
        "MASK",
        "Detects and masks phone numbers in inspected text.",
    ),
    (
        "default-password",
        "Password Detection",
        "password",
        "CRITICAL",
        "BLOCK",
        "Blocks text containing password assignments.",
    ),
    (
        "default-api-key",
        "Universal API Key Detection",
        "api_key",
        "CRITICAL",
        "BLOCK",
        "Blocks text containing common API key or token patterns.",
    ),
    (
        "default-sensitive-data",
        "Sensitive Data Detection",
        "sensitive_data",
        "WARNING",
        "MASK",
        "Detects and masks common government and payment identifiers.",
    ),
    (
        "default-security-code",
        "Security Code Analysis",
        "security_code",
        "CRITICAL",
        "BLOCK",
        "Blocks a small set of risky code and command patterns.",
    ),
    (
        "default-vulnerability",
        "Vulnerability Detection",
        "vulnerability",
        "CRITICAL",
        "BLOCK",
        "Blocks common injection, traversal, and script signatures.",
    ),
)

CATEGORY_LABELS = {
    GatewayCategory.EMAIL: "Email address",
    GatewayCategory.PHONE: "Phone number",
    GatewayCategory.PASSWORD: "Password",
    GatewayCategory.API_KEY: "API key or token",
    GatewayCategory.SENSITIVE_DATA: "Sensitive identifier",
    GatewayCategory.SECURITY_CODE: "Risky code pattern",
    GatewayCategory.VULNERABILITY: "Vulnerability pattern",
    GatewayCategory.CUSTOM: "Custom phrase",
}

SENSITIVE_CATEGORIES = {
    GatewayCategory.EMAIL,
    GatewayCategory.PHONE,
    GatewayCategory.PASSWORD,
    GatewayCategory.API_KEY,
    GatewayCategory.SENSITIVE_DATA,
}
ATTACK_CATEGORIES = {
    GatewayCategory.PASSWORD,
    GatewayCategory.API_KEY,
    GatewayCategory.SECURITY_CODE,
    GatewayCategory.VULNERABILITY,
}
ACTION_RANK = {
    GatewayAction.ALLOW: 0,
    GatewayAction.MASK: 1,
    GatewayAction.BLOCK: 2,
}
SEVERITY_RANK = {
    GatewaySeverity.INFO: 0,
    GatewaySeverity.WARNING: 1,
    GatewaySeverity.CRITICAL: 2,
}

PATTERNS: dict[GatewayCategory, tuple[re.Pattern[str], ...]] = {
    GatewayCategory.EMAIL: (
        re.compile(
            r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])",
            re.IGNORECASE,
        ),
    ),
    GatewayCategory.PHONE: (
        re.compile(
            r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)"
            r"\d{3}[\s.-]?\d{4}(?!\w)"
        ),
    ),
    GatewayCategory.PASSWORD: (
        re.compile(
            r"""(?i)\b(?:password|passwd|pwd)\s*[:=]\s*["']?(?P<value>[^\s,;'"<>]{4,})"""
        ),
    ),
    GatewayCategory.API_KEY: (
        re.compile(
            r"""(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*(?:Bearer\s+)?["']?(?P<value>[A-Za-z0-9_./+=-]{8,})"""
        ),
        re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{16,})\b"),
    ),
    GatewayCategory.SENSITIVE_DATA: (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"),
    ),
    GatewayCategory.SECURITY_CODE: (
        re.compile(
            r"\b(?:eval|exec|compile)\s*\(|"
            r"\b(?:os\.system|subprocess\.(?:run|call|Popen)|pickle\.loads)\s*\(|"
            r"\b(?:drop|truncate)\s+table\b",
            re.IGNORECASE,
        ),
    ),
    GatewayCategory.VULNERABILITY: (
        re.compile(
            r"\bunion\s+select\b|(?:\.\.[\\/]){2,}|"
            r"<\s*script\b|javascript\s*:",
            re.IGNORECASE,
        ),
    ),
}


@dataclass(frozen=True)
class PolicyHit:
    policy: GatewayPolicy
    spans: tuple[tuple[int, int], ...]


class PolicyNameConflict(Exception):
    """Raised when a policy name is already in use."""


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _row_to_policy(row: sqlite3.Row) -> GatewayPolicy:
    return GatewayPolicy(
        id=row["policy_id"],
        name=row["name"],
        category=GatewayCategory(row["category"]),
        severity=GatewaySeverity(row["severity"]),
        action=GatewayAction(row["action"]),
        enabled=bool(row["enabled"]),
        rule_value=row["rule_value"],
        description=row["description"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _luhn_valid(value: str) -> bool:
    digits = [int(character) for character in value if character.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _find_policy_spans(
    content: str, policy: GatewayPolicy
) -> tuple[tuple[int, int], ...]:
    if policy.category == GatewayCategory.CUSTOM:
        phrase = policy.rule_value or ""
        if not phrase:
            return ()
        pattern = re.compile(re.escape(phrase), re.IGNORECASE)
        spans = []
        for match in pattern.finditer(content):
            if len(spans) == 100:
                break
            spans.append(match.span())
        return tuple(spans)

    spans = []
    for pattern in PATTERNS.get(policy.category, ()):
        for match in pattern.finditer(content):
            start, end = match.span("value") if "value" in match.re.groupindex else match.span()
            if policy.category == GatewayCategory.PHONE:
                digits = "".join(character for character in match.group() if character.isdigit())
                if not 10 <= len(digits) <= 15 or len(set(digits)) == 1:
                    continue
            if (
                policy.category == GatewayCategory.SENSITIVE_DATA
                and len("".join(character for character in match.group() if character.isdigit())) > 9
                and not _luhn_valid(match.group())
            ):
                continue
            spans.append((start, end))
            if len(spans) >= 100:
                break
    return tuple(sorted(set(spans)))


def _redact(content: str, hits: list[PolicyHit]) -> str | None:
    spans: list[tuple[int, int, set[str]]] = []
    for hit in hits:
        label = CATEGORY_LABELS[hit.policy.category]
        for start, end in hit.spans:
            spans.append((start, end, {label}))
    if not spans:
        return None

    spans.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int, set[str]]] = []
    for start, end, labels in spans:
        if merged and start < merged[-1][1]:
            old_start, old_end, old_labels = merged[-1]
            merged[-1] = (old_start, max(old_end, end), old_labels | labels)
        else:
            merged.append((start, end, set(labels)))

    parts: list[str] = []
    cursor = 0
    for start, end, labels in merged:
        parts.append(content[cursor:start])
        parts.append(f"[REDACTED: {', '.join(sorted(labels))}]")
        cursor = end
    parts.append(content[cursor:])
    return "".join(parts)


def _category_counts(hits: list[PolicyHit]) -> Counter[GatewayCategory]:
    counts: Counter[GatewayCategory] = Counter()
    for hit in hits:
        counts[hit.policy.category] += len(hit.spans)
    return counts


def _safe_content_summary(hits: list[PolicyHit]) -> str:
    if not hits:
        return "No configured policy matched; request content was not retained."
    counts = _category_counts(hits)
    return " · ".join(
        f"{CATEGORY_LABELS[category]} [REDACTED] × {count}"
        for category, count in sorted(counts.items(), key=lambda item: item[0].value)
    )


class GatewayService:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def list_policies(self) -> list[GatewayPolicy]:
        with closing(self.storage.connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM security_policies ORDER BY name COLLATE NOCASE"
            ).fetchall()
        return [_row_to_policy(row) for row in rows]

    def get_policy(self, policy_id: str) -> GatewayPolicy | None:
        with closing(self.storage.connect()) as connection:
            row = connection.execute(
                "SELECT * FROM security_policies WHERE policy_id = ?", (policy_id,)
            ).fetchone()
        return _row_to_policy(row) if row is not None else None

    def create_policy(self, policy: GatewayPolicyCreate) -> GatewayPolicy:
        timestamp = utc_timestamp()
        policy_id = f"policy-{uuid4().hex}"
        try:
            with self.storage.transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO security_policies (
                        policy_id, name, category, severity, action, enabled,
                        rule_value, description, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        policy_id,
                        policy.name,
                        policy.category.value,
                        policy.severity.value,
                        policy.action.value,
                        int(policy.enabled),
                        policy.rule_value,
                        policy.description,
                        timestamp,
                        timestamp,
                    ),
                )
        except sqlite3.IntegrityError as error:
            if "unique constraint failed" in str(error).lower():
                raise PolicyNameConflict(policy.name) from error
            raise
        return GatewayPolicy(
            id=policy_id,
            **policy.model_dump(mode="json"),
            created_at=timestamp,
            updated_at=timestamp,
        )

    def update_policy(
        self, policy_id: str, policy: GatewayPolicyCreate
    ) -> GatewayPolicy | None:
        timestamp = utc_timestamp()
        try:
            with self.storage.transaction() as connection:
                existing = connection.execute(
                    "SELECT created_at FROM security_policies WHERE policy_id = ?",
                    (policy_id,),
                ).fetchone()
                if existing is None:
                    return None
                connection.execute(
                    """
                    UPDATE security_policies SET
                        name = ?, category = ?, severity = ?, action = ?,
                        enabled = ?, rule_value = ?, description = ?, updated_at = ?
                    WHERE policy_id = ?
                    """,
                    (
                        policy.name,
                        policy.category.value,
                        policy.severity.value,
                        policy.action.value,
                        int(policy.enabled),
                        policy.rule_value,
                        policy.description,
                        timestamp,
                        policy_id,
                    ),
                )
        except sqlite3.IntegrityError as error:
            if "unique constraint failed" in str(error).lower():
                raise PolicyNameConflict(policy.name) from error
            raise
        return GatewayPolicy(
            id=policy_id,
            **policy.model_dump(mode="json"),
            created_at=existing["created_at"],
            updated_at=timestamp,
        )

    def delete_policy(self, policy_id: str) -> bool:
        with self.storage.transaction() as connection:
            cursor = connection.execute(
                "DELETE FROM security_policies WHERE policy_id = ?", (policy_id,)
            )
            return cursor.rowcount > 0

    def inspect(
        self, request: GatewayInspectRequest, client_ip: str
    ) -> GatewayInspectResponse:
        timestamp = utc_timestamp()
        event_id = f"gateway-{uuid4().hex}"
        with self.storage.transaction() as connection:
            rows = connection.execute(
                "SELECT * FROM security_policies WHERE enabled = 1"
            ).fetchall()
            policies = [_row_to_policy(row) for row in rows]
            hits = [
                PolicyHit(policy, _find_policy_spans(request.content, policy))
                for policy in policies
            ]
            hits = [hit for hit in hits if hit.spans]
            actions = [hit.policy.action for hit in hits]
            would_action = max(actions, key=ACTION_RANK.get) if actions else GatewayAction.ALLOW
            severities = [hit.policy.severity for hit in hits]
            severity = (
                max(severities, key=SEVERITY_RANK.get)
                if severities
                else GatewaySeverity.INFO
            )
            categories = sorted(
                {hit.policy.category for hit in hits}, key=lambda category: category.value
            )
            category_counts = _category_counts(hits)
            detection_count = sum(category_counts.values())
            sensitive_count = sum(
                count
                for category, count in category_counts.items()
                if category in SENSITIVE_CATEGORIES
            )
            is_attack = any(category in ATTACK_CATEGORIES for category in categories)
            action_taken = "SIMULATED" if request.dry_run else would_action.value
            request_status = (
                "DRY_RUN"
                if request.dry_run
                else {
                    GatewayAction.BLOCK: "BLOCKED",
                    GatewayAction.MASK: "MASKED",
                    GatewayAction.ALLOW: "ALLOWED",
                }[would_action]
            )
            matched_policies = [
                GatewayDetectionMatch(
                    policy_id=hit.policy.id,
                    policy_name=hit.policy.name,
                    category=hit.policy.category,
                    severity=hit.policy.severity,
                    action=hit.policy.action,
                    match_count=len(hit.spans),
                )
                for hit in hits
            ]
            detected_content = _safe_content_summary(hits)
            matched_policy_names = [hit.policy.name for hit in hits]
            detected_categories = [category.value for category in categories]
            connection.execute(
                """
                INSERT INTO gateway_events (
                    event_id, timestamp, direction, severity, would_action,
                    action_taken, request_status, dry_run, client_ip, is_attack,
                    detection_count, sensitive_count, detected_categories,
                    matched_policy_names, detected_content
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    timestamp,
                    request.direction.value,
                    severity.value,
                    would_action.value,
                    action_taken,
                    request_status,
                    int(request.dry_run),
                    client_ip[:64],
                    int(is_attack),
                    detection_count,
                    sensitive_count,
                    json.dumps(detected_categories),
                    json.dumps(matched_policy_names),
                    detected_content,
                ),
            )
            connection.executemany(
                """
                INSERT INTO gateway_event_matches (
                    event_id, policy_id, policy_name, category, severity,
                    action, match_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        event_id,
                        hit.policy.id,
                        hit.policy.name,
                        hit.policy.category.value,
                        hit.policy.severity.value,
                        hit.policy.action.value,
                        len(hit.spans),
                    )
                    for hit in hits
                ],
            )

        return GatewayInspectResponse(
            event_id=event_id,
            timestamp=timestamp,
            direction=request.direction,
            severity=severity,
            would_action=would_action,
            action_taken=action_taken,
            request_status=request_status,
            dry_run=request.dry_run,
            is_attack=is_attack,
            detection_count=detection_count,
            detected_categories=categories,
            matched_policies=matched_policies,
            detected_content=detected_content,
            redacted_preview=_redact(request.content, hits),
        )

    def get_audit(
        self,
        *,
        limit: int,
        offset: int,
        severity: GatewaySeverity | None = None,
        action: GatewayAction | None = None,
        direction: GatewayDirection | None = None,
        start_date: date | None = None,
        end_date: date | None = None,
        search: str | None = None,
    ) -> GatewayAuditResponse:
        clauses: list[str] = []
        values: list[str | int] = []
        if severity is not None:
            clauses.append("severity = ?")
            values.append(severity.value)
        if action is not None:
            clauses.append("would_action = ?")
            values.append(action.value)
        if direction is not None:
            clauses.append("direction = ?")
            values.append(direction.value)
        if start_date is not None:
            clauses.append("timestamp >= ?")
            values.append(f"{start_date.isoformat()}T00:00:00")
        if end_date is not None:
            clauses.append("timestamp < ?")
            values.append(
                f"{(end_date + timedelta(days=1)).isoformat()}T00:00:00"
            )
        if search:
            clauses.append(
                "(LOWER(event_id) LIKE ? OR LOWER(client_ip) LIKE ? "
                "OR LOWER(detected_content) LIKE ? "
                "OR LOWER(matched_policy_names) LIKE ? "
                "OR LOWER(detected_categories) LIKE ?)"
            )
            term = f"%{search.strip().lower()}%"
            values.extend((term, term, term, term, term))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with closing(self.storage.connect()) as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM gateway_events {where}", values
            ).fetchone()[0]
            rows = connection.execute(
                f"""
                SELECT * FROM gateway_events {where}
                ORDER BY timestamp DESC, rowid DESC LIMIT ? OFFSET ?
                """,
                [*values, limit, offset],
            ).fetchall()
        return GatewayAuditResponse(
            items=[
                GatewayAuditEntry(
                    event_id=row["event_id"],
                    timestamp=row["timestamp"],
                    direction=GatewayDirection(row["direction"]),
                    severity=GatewaySeverity(row["severity"]),
                    would_action=GatewayAction(row["would_action"]),
                    action_taken=row["action_taken"],
                    request_status=row["request_status"],
                    dry_run=bool(row["dry_run"]),
                    client_ip=row["client_ip"],
                    is_attack=bool(row["is_attack"]),
                    detection_count=row["detection_count"],
                    sensitive_count=row["sensitive_count"],
                    detected_categories=json.loads(row["detected_categories"]),
                    matched_policy_names=json.loads(row["matched_policy_names"]),
                    detected_content=row["detected_content"],
                )
                for row in rows
            ],
            limit=limit,
            offset=offset,
            total=total,
        )

    def get_overview(self) -> dict[str, object]:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        with closing(self.storage.connect()) as connection:
            totals = connection.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE dry_run = 0) AS total_events,
                    COALESCE(SUM(is_attack) FILTER (WHERE dry_run = 0), 0)
                        AS attacks_detected,
                    COALESCE(SUM(is_attack = 1 AND action_taken = 'BLOCK')
                        FILTER (WHERE dry_run = 0), 0) AS attacks_blocked,
                    COALESCE(SUM(action_taken = 'BLOCK')
                        FILTER (WHERE dry_run = 0), 0) AS blocked_attempts,
                    COALESCE(SUM(sensitive_count)
                        FILTER (WHERE dry_run = 0), 0) AS sensitive_detections,
                    COALESCE(SUM(sensitive_count)
                        FILTER (WHERE dry_run = 0 AND action_taken = 'MASK'), 0)
                        AS masked_information,
                    COALESCE(SUM(dry_run), 0) AS simulated_events
                FROM gateway_events
                """
            ).fetchone()
            severity_rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS count
                FROM gateway_events
                WHERE dry_run = 0 AND detection_count > 0 AND timestamp >= ?
                GROUP BY severity
                """,
                (cutoff,),
            ).fetchall()
            policy_count = connection.execute(
                "SELECT COUNT(*) FROM security_policies WHERE enabled = 1"
            ).fetchone()[0]
            recent = connection.execute(
                """
                SELECT m.category, COUNT(*) AS count
                FROM gateway_event_matches AS m
                JOIN gateway_events AS e ON e.event_id = m.event_id
                WHERE e.timestamp >= ? AND e.dry_run = 0
                GROUP BY m.category ORDER BY count DESC
                """,
                (cutoff,),
            ).fetchall()

        severity_counts = {row["severity"]: row["count"] for row in severity_rows}
        score = min(
            100,
            severity_counts.get("CRITICAL", 0) * 22
            + severity_counts.get("WARNING", 0) * 9
            + severity_counts.get("INFO", 0) * 2,
        )
        return {
            "total_events": totals["total_events"],
            "attacks_detected": totals["attacks_detected"],
            "attacks_blocked": totals["attacks_blocked"],
            "blocked_attempts": totals["blocked_attempts"],
            "sensitive_detections": totals["sensitive_detections"],
            "masked_information": totals["masked_information"],
            "active_policies": policy_count,
            "simulated_events": totals["simulated_events"],
            "threat_score": score,
            "threat_level": (
                "HIGH" if score >= 70 else "MEDIUM" if score >= 35 else "LOW"
            ),
            "severity_counts_24h": severity_counts,
            "recent_patterns": [
                {"category": row["category"], "count": row["count"]}
                for row in recent
            ],
        }

    def get_analytics(
        self, start_date: date | None, end_date: date | None
    ) -> dict[str, object]:
        today = datetime.now(timezone.utc).date()
        end = end_date or today
        start = start_date or (end - timedelta(days=29))
        if start > end:
            raise ValueError("start_date must be on or before end_date.")
        if (end - start).days > 365:
            raise ValueError("Date range cannot exceed 366 days.")

        start_bound = f"{start.isoformat()}T00:00:00"
        end_bound = f"{(end + timedelta(days=1)).isoformat()}T00:00:00"
        with closing(self.storage.connect()) as connection:
            daily_rows = connection.execute(
                """
                SELECT substr(timestamp, 1, 10) AS day,
                    COUNT(*) FILTER (WHERE dry_run = 0) AS total,
                    COALESCE(SUM(is_attack) FILTER (WHERE dry_run = 0), 0)
                        AS attacks,
                    COALESCE(SUM(action_taken = 'BLOCK')
                        FILTER (WHERE dry_run = 0), 0) AS blocked,
                    COALESCE(SUM(action_taken = 'ALLOW')
                        FILTER (WHERE dry_run = 0), 0) AS allowed,
                    COALESCE(SUM(action_taken = 'MASK')
                        FILTER (WHERE dry_run = 0), 0) AS masked,
                    COALESCE(SUM(detection_count) FILTER (WHERE dry_run = 0), 0)
                        AS detections,
                    COALESCE(SUM(sensitive_count) FILTER (WHERE dry_run = 0), 0)
                        AS sensitive
                FROM gateway_events
                WHERE timestamp >= ? AND timestamp < ?
                GROUP BY day ORDER BY day
                """,
                (start_bound, end_bound),
            ).fetchall()
            severity_rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS count
                FROM gateway_events
                WHERE timestamp >= ? AND timestamp < ?
                    AND dry_run = 0 AND detection_count > 0
                GROUP BY severity
                """,
                (start_bound, end_bound),
            ).fetchall()
            policy_rows = connection.execute(
                """
                SELECT m.policy_name, m.category, SUM(m.match_count) AS count
                FROM gateway_event_matches AS m
                JOIN gateway_events AS e ON e.event_id = m.event_id
                WHERE e.timestamp >= ? AND e.timestamp < ? AND e.dry_run = 0
                GROUP BY m.policy_id, m.policy_name, m.category
                ORDER BY count DESC, m.policy_name LIMIT 10
                """,
                (start_bound, end_bound),
            ).fetchall()

        daily_by_date = {row["day"]: row for row in daily_rows}
        daily: list[dict[str, object]] = []
        current = start
        while current <= end:
            key = current.isoformat()
            row = daily_by_date.get(key)
            daily.append(
                {
                    "date": key,
                    "total": row["total"] if row else 0,
                    "attacks": row["attacks"] if row else 0,
                    "blocked": row["blocked"] if row else 0,
                    "allowed": row["allowed"] if row else 0,
                    "masked": row["masked"] if row else 0,
                    "detections": row["detections"] if row else 0,
                    "sensitive_detections": row["sensitive"] if row else 0,
                }
            )
            current += timedelta(days=1)
        severity_counts = {row["severity"]: row["count"] for row in severity_rows}
        return {
            "start_date": start.isoformat(),
            "end_date": end.isoformat(),
            "daily": daily,
            "severity_distribution": severity_counts,
            "top_policies": [
                {
                    "name": row["policy_name"],
                    "category": row["category"],
                    "count": row["count"],
                }
                for row in policy_rows
            ],
        }
