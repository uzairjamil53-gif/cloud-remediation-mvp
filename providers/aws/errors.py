
"""Controlled AWS provider errors."""

from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    UnauthorizedSSOTokenError,
    SSOTokenLoadError,
    TokenRetrievalError,
    EndpointConnectionError,
    ConnectTimeoutError,
    ReadTimeoutError,
    BotoCoreError,
)

from providers.aws.auth import AWSIdentityValidationError


class AWSProviderError(RuntimeError):
    """Base exception for controlled AWS provider failures."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def translate_aws_error(error: Exception) -> AWSProviderError:
    """Convert AWS exceptions into controlled application errors."""

    if isinstance(error, AWSIdentityValidationError):
        return AWSProviderError(
            "IDENTITY_VALIDATION_FAILED",
            "AWS identity validation failed. Operation blocked.",
        )

    if isinstance(
        error,
        (
            UnauthorizedSSOTokenError,
            SSOTokenLoadError,
            TokenRetrievalError,
        ),
    ):
        return AWSProviderError(
            "AUTHENTICATION_REQUIRED",
            "AWS SSO authentication is unavailable. "
            "Renew the investigation session.",
        )

    if isinstance(
        error,
        (NoCredentialsError, PartialCredentialsError),
    ):
        return AWSProviderError(
            "CREDENTIALS_UNAVAILABLE",
            "Valid AWS investigation credentials are unavailable.",
        )

    if isinstance(
        error,
        (
            EndpointConnectionError,
            ConnectTimeoutError,
            ReadTimeoutError,
        ),
    ):
        return AWSProviderError(
            "CONNECTION_FAILED",
            "Unable to communicate with AWS.",
        )

    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")

        if code in {
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
            "UnauthorizedException",
        }:
            return AWSProviderError(
                "ACCESS_DENIED",
                "The investigation identity is not authorized "
                "to perform this operation.",
            )

        if code in {
            "Throttling",
            "ThrottlingException",
            "TooManyRequestsException",
            "LimitExceededException",
            "RequestLimitExceeded",
        }:
            return AWSProviderError(
                "RATE_LIMITED",
                "AWS API request limit reached. Try again later.",
            )

        if code in {
            "ExpiredToken",
            "ExpiredTokenException",
            "InvalidClientTokenId",
            "UnrecognizedClientException",
        }:
            return AWSProviderError(
                "AUTHENTICATION_REQUIRED",
                "AWS credentials are expired or invalid.",
            )

        return AWSProviderError(
            "AWS_API_ERROR",
            "AWS rejected the requested operation.",
        )

    if isinstance(error, BotoCoreError):
        return AWSProviderError(
            "AWS_SDK_ERROR",
            "An AWS SDK operation failed.",
        )

    return AWSProviderError(
        "UNEXPECTED_ERROR",
        "An unexpected provider error occurred.",
    )
