"""Retrieve official AWS Security Hub CSPM control definitions."""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError

from providers.aws.auth import (
    AWSIdentityValidationError,
    create_aws_session,
)
from providers.aws.errors import (
    AWSProviderError,
    translate_aws_error,
)


CONTROL_DEFINITION_PAGE_SIZE = 100
MAX_CONTROL_DEFINITION_PAGES = 100
MAX_CONTROL_DEFINITIONS = 10000


def list_security_control_definitions() -> dict:
    """Retrieve a complete, bounded AWS security control catalog."""

    try:
        session = create_aws_session()
        securityhub = session.client("securityhub")

    except (
        AWSIdentityValidationError,
        BotoCoreError,
        ClientError,
    ) as error:
        raise translate_aws_error(error) from error

    definitions = []
    next_token = None
    seen_tokens = set()
    pages_retrieved = 0

    while True:
        if pages_retrieved >= MAX_CONTROL_DEFINITION_PAGES:
            raise AWSProviderError(
                "CATALOG_PAGE_LIMIT_EXCEEDED",
                "Security control catalog retrieval exceeded "
                "the maximum permitted page count.",
            )

        request = {
            "MaxResults": CONTROL_DEFINITION_PAGE_SIZE,
            "Providers": ["AWS"],
        }

        if next_token is not None:
            request["NextToken"] = next_token

        try:
            response = (
                securityhub.list_security_control_definitions(
                    **request
                )
            )

        except (BotoCoreError, ClientError) as error:
            raise translate_aws_error(error) from error

        if not isinstance(response, dict):
            raise AWSProviderError(
                "INVALID_CATALOG_RESPONSE",
                "AWS returned an invalid catalog response.",
            )

        page_definitions = response.get(
            "SecurityControlDefinitions"
        )

        if not isinstance(page_definitions, list):
            raise AWSProviderError(
                "INVALID_CATALOG_RESPONSE",
                "AWS returned an invalid control definitions list.",
            )

        if len(page_definitions) > CONTROL_DEFINITION_PAGE_SIZE:
            raise AWSProviderError(
                "INVALID_CATALOG_RESPONSE",
                "AWS returned more definitions than requested.",
            )

        if not all(
            isinstance(definition, dict)
            for definition in page_definitions
        ):
            raise AWSProviderError(
                "INVALID_CATALOG_RESPONSE",
                "AWS returned a malformed control definition.",
            )

        if (
            len(definitions) + len(page_definitions)
            > MAX_CONTROL_DEFINITIONS
        ):
            raise AWSProviderError(
                "CATALOG_CONTROL_LIMIT_EXCEEDED",
                "Security control catalog retrieval exceeded "
                "the maximum permitted control count.",
            )

        definitions.extend(page_definitions)
        pages_retrieved += 1

        next_token = response.get("NextToken")

        if next_token is None:
            break

        if (
            not isinstance(next_token, str)
            or not next_token.strip()
        ):
            raise AWSProviderError(
                "INVALID_CATALOG_RESPONSE",
                "AWS returned an invalid pagination token.",
            )

        if next_token in seen_tokens:
            raise AWSProviderError(
                "CATALOG_PAGINATION_ERROR",
                "AWS returned a repeated pagination token.",
            )

        seen_tokens.add(next_token)

    if not definitions:
        raise AWSProviderError(
            "EMPTY_CONTROL_CATALOG",
            "AWS returned no security control definitions.",
        )

    return {
        "provider": "AWS",
        "source": "AWS_SECURITY_HUB",
        "source_operation": "ListSecurityControlDefinitions",
        "source_region": securityhub.meta.region_name,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "definitions": definitions,
        "count": len(definitions),
        "pages_retrieved": pages_retrieved,
        "complete": True,
    }
