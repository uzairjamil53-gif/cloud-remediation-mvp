"""Validation and normalization of AWS security control catalogs."""

import re

from datetime import datetime, timedelta
from urllib.parse import urlsplit


CATALOG_SCHEMA_VERSION = "1.0"

MAX_CATALOG_CONTROLS = 10000
MAX_CONTROL_ID_LENGTH = 64
MAX_TITLE_LENGTH = 300
MAX_DESCRIPTION_LENGTH = 4096
MAX_REMEDIATION_URL_LENGTH = 2048

CONTROL_ID_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9]*\.[0-9]+"
)

REGION_PATTERN = re.compile(
    r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+"
)

VALID_SEVERITY_RATINGS = frozenset({
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFORMATIONAL",
})

VALID_REGION_AVAILABILITY = frozenset({
    "AVAILABLE",
    "UNAVAILABLE",
})

ALLOWED_REMEDIATION_HOSTS = frozenset({
    "docs.aws.amazon.com",
})

REQUIRED_CONTROL_FIELDS = frozenset({
    "control_id",
    "title",
    "description",
    "remediation_url",
    "severity_rating",
    "region_availability",
    "provider",
})

REQUIRED_CATALOG_FIELDS = frozenset({
    "schema_version",
    "provider",
    "source",
    "source_operation",
    "source_region",
    "retrieved_at",
    "control_count",
    "controls",
})


class ControlCatalogError(ValueError):
    """Raised when a security control catalog is invalid."""



def validate_string(
    value: object,
    field_name: str,
    max_length: int,
) -> str:
    """Validate a required, bounded text field."""

    if not isinstance(value, str):
        raise ControlCatalogError(
            f"{field_name} must be a string."
        )

    if not value.strip():
        raise ControlCatalogError(
            f"{field_name} must not be empty."
        )

    if len(value) > max_length:
        raise ControlCatalogError(
            f"{field_name} exceeds its maximum length."
        )

    for character in value:
        code_point = ord(character)

        # AWS descriptions may contain legitimate newlines.
        if field_name == "description" and character == "\n":
            continue

        if code_point < 32 or 127 <= code_point <= 159:
            raise ControlCatalogError(
                f"{field_name} contains prohibited control characters."
            )

    return value



def validate_control_id(value: object) -> str:
    """Validate an AWS control identifier without changing its case."""

    control_id = validate_string(
        value,
        "control_id",
        MAX_CONTROL_ID_LENGTH,
    )

    if not CONTROL_ID_PATTERN.fullmatch(control_id):
        raise ControlCatalogError(
            "Invalid AWS security control identifier."
        )

    return control_id


def validate_remediation_url(value: object) -> str:
    """Accept HTTPS URLs on approved AWS documentation hosts."""

    url = validate_string(
        value,
        "remediation_url",
        MAX_REMEDIATION_URL_LENGTH,
    )

    if any(character.isspace() for character in url):
        raise ControlCatalogError(
            "Remediation URL contains whitespace."
        )

    if "\\" in url:
        raise ControlCatalogError(
            "Remediation URL contains a prohibited character."
        )

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port

    except ValueError as error:
        raise ControlCatalogError(
            "Invalid remediation URL."
        ) from error

    if parsed.scheme != "https":
        raise ControlCatalogError(
            "Remediation URL must use HTTPS."
        )

    if hostname not in ALLOWED_REMEDIATION_HOSTS:
        raise ControlCatalogError(
            "Remediation URL hostname is not approved."
        )

    if parsed.username is not None or parsed.password is not None:
        raise ControlCatalogError(
            "Remediation URL must not contain credentials."
        )

    if port not in (None, 443):
        raise ControlCatalogError(
            "Remediation URL contains an unsupported port."
        )

    if not parsed.path.startswith("/"):
        raise ControlCatalogError(
            "Remediation URL must contain a documentation path."
        )

    return url


def validate_enum(
    value: object,
    allowed_values: frozenset,
    field_name: str,
) -> str:
    """Validate a field against an explicit set of allowed values."""

    if not isinstance(value, str):
        raise ControlCatalogError(
            f"{field_name} must be a string."
        )

    if value not in allowed_values:
        raise ControlCatalogError(
            f"{field_name} contains an unsupported value."
        )

    return value


def validate_control_definition(control: dict) -> None:
    """Validate one normalized security control definition."""

    if not isinstance(control, dict):
        raise ControlCatalogError(
            "Control definition must be a dictionary."
        )

    if set(control) != REQUIRED_CONTROL_FIELDS:
        raise ControlCatalogError(
            "Control definition has an invalid field structure."
        )

    validate_control_id(control["control_id"])

    validate_string(
        control["title"],
        "title",
        MAX_TITLE_LENGTH,
    )

    validate_string(
        control["description"],
        "description",
        MAX_DESCRIPTION_LENGTH,
    )

    validate_remediation_url(
        control["remediation_url"]
    )

    validate_enum(
        control["severity_rating"],
        VALID_SEVERITY_RATINGS,
        "severity_rating",
    )

    validate_enum(
        control["region_availability"],
        VALID_REGION_AVAILABILITY,
        "region_availability",
    )

    if control["provider"] != "AWS":
        raise ControlCatalogError(
            "Unsupported security control provider."
        )


def normalize_control_definition(definition: dict) -> dict:
    """Project an AWS API definition into the catalog schema."""

    if not isinstance(definition, dict):
        raise ControlCatalogError(
            "Raw control definition must be a dictionary."
        )

    control = {
        "control_id": definition.get("SecurityControlId"),
        "title": definition.get("Title"),
        "description": definition.get("Description"),
        "remediation_url": definition.get("RemediationUrl"),
        "severity_rating": definition.get("SeverityRating"),
        "region_availability": definition.get(
            "CurrentRegionAvailability"
        ),
        "provider": definition.get("Provider"),
    }

    validate_control_definition(control)

    return control


def validate_catalog(catalog: dict) -> None:
    """Validate the complete normalized catalog."""

    if not isinstance(catalog, dict):
        raise ControlCatalogError(
            "Catalog must be a dictionary."
        )

    if set(catalog) != REQUIRED_CATALOG_FIELDS:
        raise ControlCatalogError(
            "Catalog has an invalid field structure."
        )

    if catalog["schema_version"] != CATALOG_SCHEMA_VERSION:
        raise ControlCatalogError(
            "Unsupported catalog schema version."
        )

    if catalog["provider"] != "AWS":
        raise ControlCatalogError(
            "Unsupported catalog provider."
        )

    if catalog["source"] != "AWS_SECURITY_HUB":
        raise ControlCatalogError(
            "Unsupported catalog source."
        )

    if (
        catalog["source_operation"]
        != "ListSecurityControlDefinitions"
    ):
        raise ControlCatalogError(
            "Unsupported catalog source operation."
        )

    region = validate_string(
        catalog["source_region"],
        "source_region",
        64,
    )

    if not REGION_PATTERN.fullmatch(region):
        raise ControlCatalogError(
            "Invalid catalog source region."
        )

    timestamp = validate_string(
        catalog["retrieved_at"],
        "retrieved_at",
        64,
    )

    try:
        retrieved_at = datetime.fromisoformat(timestamp)

    except ValueError as error:
        raise ControlCatalogError(
            "Invalid catalog retrieval timestamp."
        ) from error

    if (
        retrieved_at.tzinfo is None
        or retrieved_at.utcoffset() != timedelta(0)
    ):
        raise ControlCatalogError(
            "Catalog retrieval timestamp must use UTC."
        )

    controls = catalog["controls"]

    if not isinstance(controls, dict):
        raise ControlCatalogError(
            "Catalog controls must be a dictionary."
        )

    if not 1 <= len(controls) <= MAX_CATALOG_CONTROLS:
        raise ControlCatalogError(
            "Catalog control count is outside permitted limits."
        )

    if type(catalog["control_count"]) is not int:
        raise ControlCatalogError(
            "Catalog control count must be an integer."
        )

    if catalog["control_count"] != len(controls):
        raise ControlCatalogError(
            "Catalog control count does not match its contents."
        )

    for control_id, control in controls.items():
        validate_control_id(control_id)
        validate_control_definition(control)

        if control_id != control["control_id"]:
            raise ControlCatalogError(
                "Catalog key does not match the control identifier."
            )


def build_control_catalog(provider_result: dict) -> dict:
    """Construct a validated catalog from a complete provider result."""

    if not isinstance(provider_result, dict):
        raise ControlCatalogError(
            "Provider result must be a dictionary."
        )

    if provider_result.get("complete") is not True:
        raise ControlCatalogError(
            "Incomplete provider results cannot form a catalog."
        )

    definitions = provider_result.get("definitions")

    if not isinstance(definitions, list):
        raise ControlCatalogError(
            "Provider definitions must be a list."
        )

    if not 1 <= len(definitions) <= MAX_CATALOG_CONTROLS:
        raise ControlCatalogError(
            "Provider control count is outside permitted limits."
        )

    reported_count = provider_result.get("count")

    if (
        type(reported_count) is not int
        or reported_count != len(definitions)
    ):
        raise ControlCatalogError(
            "Provider control count does not match its contents."
        )

    controls = {}

    for definition in definitions:
        control = normalize_control_definition(definition)
        control_id = control["control_id"]

        if control_id in controls:
            raise ControlCatalogError(
                "Duplicate security control identifier."
            )

        controls[control_id] = control

    catalog = {
        "schema_version": CATALOG_SCHEMA_VERSION,
        "provider": provider_result.get("provider"),
        "source": provider_result.get("source"),
        "source_operation": provider_result.get(
            "source_operation"
        ),
        "source_region": provider_result.get("source_region"),
        "retrieved_at": provider_result.get("retrieved_at"),
        "control_count": len(controls),
        "controls": dict(sorted(controls.items())),
    }

    validate_catalog(catalog)

    return catalog
