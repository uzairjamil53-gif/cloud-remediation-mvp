
"""AWS Security Hub investigation capabilities."""

from providers.aws.auth import create_aws_session
from botocore.exceptions import BotoCoreError, ClientError

from providers.aws.auth import AWSIdentityValidationError
from providers.aws.errors import translate_aws_error


VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFORMATIONAL",
}

VALID_COMPLIANCE_STATUSES = {
    "PASSED",
    "FAILED",
    "WARNING",
    "NOT_AVAILABLE",
}

VALID_WORKFLOW_STATUSES = {
    "NEW",
    "NOTIFIED",
    "RESOLVED",
    "SUPPRESSED",
}


def build_filters(
    severity: list[str] | None = None,
    compliance_status: list[str] | None = None,
    workflow_status: list[str] | None = None,
    resource_type: list[str] | None = None,
) -> dict:
    """Build validated AWS Security Hub filters."""

    filters = {
        "RecordState": [
            {
                "Value": "ACTIVE",
                "Comparison": "EQUALS",
            }
        ]
    }

    filter_options = [
        ("SeverityLabel", severity, VALID_SEVERITIES),
        (
            "ComplianceStatus",
            compliance_status,
            VALID_COMPLIANCE_STATUSES,
        ),
        (
            "WorkflowStatus",
            workflow_status,
            VALID_WORKFLOW_STATUSES,
        ),
        ("ResourceType", resource_type, None),
    ]

    for field, values, allowed_values in filter_options:
        if not values:
            continue

        if allowed_values is not None:
            invalid_values = set(values) - allowed_values

            if invalid_values:
                raise ValueError(
                    f"Invalid values for {field}: {invalid_values}"
                )

        filters[field] = [
            {
                "Value": value,
                "Comparison": "EQUALS",
            }
            for value in values
        ]

    return filters


def get_findings(
    max_results: int = 10,
    severity: list[str] | None = None,
    compliance_status: list[str] | None = None,
    workflow_status: list[str] | None = None,
    resource_type: list[str] | None = None,
) -> dict:
    """Retrieve filtered findings with bounded pagination."""

    if type(max_results) is not int or not 1 <= max_results <= 500:
        raise ValueError(
            "max_results must be an integer between 1 and 500."
        )

    filters = build_filters(
        severity=severity,
        compliance_status=compliance_status,
        workflow_status=workflow_status,
        resource_type=resource_type,
    )

    try:
        session = create_aws_session()
        securityhub = session.client("securityhub")

    except (
        AWSIdentityValidationError,
        BotoCoreError,
        ClientError,
    ) as error:
        raise translate_aws_error(error) from error

    findings = []
    next_token = None
    pages_retrieved = 0

    while len(findings) < max_results:
        remaining = max_results - len(findings)

        request = {
            "Filters": filters,
            "MaxResults": min(remaining, 100),
        }

        if next_token:
            request["NextToken"] = next_token

        try:
            response = securityhub.get_findings(**request)

        except (BotoCoreError, ClientError) as error:
            raise translate_aws_error(error) from error

        findings.extend(response.get("Findings", []))
        pages_retrieved += 1

        next_token = response.get("NextToken")

        if not next_token:
            break

        if pages_retrieved >= 20:
            break

    return {
        "findings": findings,
        "count": len(findings),
        "pages_retrieved": pages_retrieved,
        "next_token": next_token,
        "has_more": bool(next_token),
        "filters": filters,
    }

