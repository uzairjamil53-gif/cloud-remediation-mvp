"""Enforce size limits on AI-visible finding responses."""

import json

from typing import Any

from security.catalog_lookup import (
    ControlCatalogLookup,
)

from security.content_guard import (
    validate_projected_finding,
)


MAX_FINDINGS_PER_RESPONSE = 20

MAX_RESPONSE_BYTES = 16 * 1024

MAX_FINDING_BYTES = 2 * 1024


class ResponseLimitError(ValueError):
    """Raised when a response violates size limits."""


def serialized_size(value: Any) -> int:
    """Return the serialized JSON size in UTF-8 bytes."""

    serialized = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )

    return len(serialized.encode("utf-8"))


def build_limited_response(
    findings: list[dict],
    catalog: ControlCatalogLookup,
) -> dict:
    """Build a validated response within configured limits."""

    if not isinstance(catalog, ControlCatalogLookup):
        raise ResponseLimitError(
            "A valid control catalog is required"
        )

    if not isinstance(findings, list):
        raise ResponseLimitError(
            "Findings must be provided as a list"
        )

    total_findings = len(findings)

    response = {
        "findings": [],
        "total_findings": total_findings,
        "returned_findings": 0,
        "omitted_findings": total_findings,
        "truncated": total_findings > 0,
    }

    if serialized_size(response) > MAX_RESPONSE_BYTES:
        raise ResponseLimitError(
            "Response metadata exceeds size limit"
        )

    for finding in findings[:MAX_FINDINGS_PER_RESPONSE]:

        validate_projected_finding(finding, catalog)

        if serialized_size(finding) > MAX_FINDING_BYTES:
            raise ResponseLimitError(
                "Individual finding exceeds size limit"
            )

        candidate_findings = [
            *response["findings"],
            finding,
        ]

        returned_count = len(candidate_findings)

        candidate_response = {
            "findings": candidate_findings,
            "total_findings": total_findings,
            "returned_findings": returned_count,
            "omitted_findings": (
                total_findings - returned_count
            ),
            "truncated": (
                returned_count < total_findings
            ),
        }

        if (
            serialized_size(candidate_response)
            > MAX_RESPONSE_BYTES
        ):
            break

        response = candidate_response

    return response
