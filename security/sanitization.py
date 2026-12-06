"""Reusable validation and sanitization functions."""

import ipaddress
import re

from typing import Any


ALLOWED_SEVERITIES = frozenset({
    "INFORMATIONAL",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
})

ALLOWED_COMPLIANCE_STATUSES = frozenset({
    "PASSED",
    "WARNING",
    "FAILED",
    "NOT_AVAILABLE",
})

ALLOWED_WORKFLOW_STATUSES = frozenset({
    "NEW",
    "NOTIFIED",
    "RESOLVED",
    "SUPPRESSED",
})


def normalize_enum(
    value: Any,
    allowed_values: frozenset[str],
) -> str:
    """Return a validated enumeration value."""

    if not isinstance(value, str):
        return "UNKNOWN"

    normalized = value.strip().upper()

    if normalized not in allowed_values:
        return "UNKNOWN"

    return normalized


def normalize_severity(value: Any) -> str:
    """Validate a security finding severity."""

    return normalize_enum(
        value,
        ALLOWED_SEVERITIES,
    )


def normalize_compliance_status(value: Any) -> str:
    """Validate a security finding compliance status."""

    return normalize_enum(
        value,
        ALLOWED_COMPLIANCE_STATUSES,
    )


def normalize_workflow_status(value: Any) -> str:
    """Validate a security finding workflow status."""

    return normalize_enum(
        value,
        ALLOWED_WORKFLOW_STATUSES,
    )

# Sensitive-data detection patterns

SENSITIVE_PATTERNS = (
    (
        re.compile(r"\barn:[^\s\"'<>]+"),
        "[REDACTED_ARN]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        "[REDACTED_ACCESS_KEY]",
    ),
    (
        re.compile(
            r"\b[A-Za-z0-9._%+-]+"
            r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
        "[REDACTED_EMAIL]",
    ),
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{12}\b"
        ),
        "[REDACTED_UUID]",
    ),
    (
        re.compile(r"\b\d{12}\b"),
        "[REDACTED_ACCOUNT_ID]",
    ),
)


IP_ADDRESS_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]+"
    r"|(?:\d{1,3}\.){3}\d{1,3})"
    r"(?![A-Za-z0-9])"
)


def redact_ip_address(match: re.Match) -> str:
    """Redact a candidate if it is a valid IP address."""

    candidate = match.group()
    address = candidate.rstrip(".")
    suffix = candidate[len(address):]

    try:
        ipaddress.ip_address(address)
    except ValueError:
        return candidate

    return "[REDACTED_IP]" + suffix


def redact_sensitive_data(value: Any) -> str:
    """Redact recognized sensitive identifiers from text."""

    if not isinstance(value, str):
        return ""

    sanitized = value

    for pattern, replacement in SENSITIVE_PATTERNS:
        sanitized = pattern.sub(
            replacement,
            sanitized,
        )

    sanitized = IP_ADDRESS_PATTERN.sub(
        redact_ip_address,
        sanitized,
    )

    return sanitized