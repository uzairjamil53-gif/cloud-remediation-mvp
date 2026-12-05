
"""AWS authentication and identity validation."""

import os

import boto3


AWS_PROFILE = "cloud-remediation-investigator"
AWS_REGION = "us-east-1"

EXPECTED_ROLE = (
    "AWSReservedSSO_CloudRemediationInvestigator_e82551708f0eb9cf"
)
EXPECTED_SESSION_NAME = "cloud-investigator"


class AWSIdentityValidationError(RuntimeError):
    """Raised when the authenticated AWS identity is unexpected."""


def validate_aws_identity(session: boto3.Session) -> dict:
    """Verify that the session uses the expected AWS identity."""

    expected_account = os.environ.get("EXPECTED_AWS_ACCOUNT_ID")

    if not expected_account:
        raise AWSIdentityValidationError(
            "EXPECTED_AWS_ACCOUNT_ID is not configured."
        )

    sts = session.client("sts")
    identity = sts.get_caller_identity()

    actual_account = identity["Account"]
    actual_arn = identity["Arn"]

    expected_arn = (
        f"arn:aws:sts::{expected_account}:assumed-role/"
        f"{EXPECTED_ROLE}/{EXPECTED_SESSION_NAME}"
    )

    if actual_account != expected_account:
        raise AWSIdentityValidationError(
            "Unexpected AWS account. Access denied."
        )

    if actual_arn != expected_arn:
        raise AWSIdentityValidationError(
            "Unexpected AWS identity. Access denied."
        )

    return identity


def create_aws_session() -> boto3.Session:
    """Create and validate an AWS investigation session."""

    session = boto3.Session(
        profile_name=AWS_PROFILE,
        region_name=AWS_REGION,
    )

    validate_aws_identity(session)

    return session
