# Validate projected findings before AI exposure.

from typing import Any
import re

from security.catalog_lookup import (
    ControlCatalogLookup,
    UNKNOWN_CONTROL_ID,
    UNKNOWN_CONTROL_TITLE,
)

from security.finding_projection import (
    ALLOWED_RESOURCE_TYPES,
    MAX_RESOURCES_PER_FINDING,
    normalize_region,
)

from security.sanitization import (
    ALLOWED_SEVERITIES,
    ALLOWED_COMPLIANCE_STATUSES,
    ALLOWED_WORKFLOW_STATUSES,
)


REQUIRED_FINDING_FIELDS = frozenset({
    "control_id",
    "title",
    "severity",
    "compliance_status",
    "workflow_status",
    "resource_types",
    "finding_region",
    "resources",
    "resources_truncated",
})


class UnsafeContentError(ValueError):
    """Raised when projected content violates security policy."""


def validate_allowed_value(
    value: Any,
    allowed_values: frozenset[str],
    field_name: str,
) -> None:
    # Reject values outside the authorized set.

    if not isinstance(value, str):
        raise UnsafeContentError(
            f"Invalid data type for {field_name}"
        )

    if value not in allowed_values:
        raise UnsafeContentError(
            f"Unauthorized value for {field_name}"
        )


def validate_projected_finding(
    finding: Any,
    catalog: ControlCatalogLookup,
) -> None:
    # Validate a projected finding against the security policy.

    if not isinstance(catalog, ControlCatalogLookup):
        raise UnsafeContentError(
            "A valid control catalog is required"
        )

    if not isinstance(finding, dict):
        raise UnsafeContentError(
            "Projected finding must be a dictionary"
        )

    if set(finding.keys()) != REQUIRED_FINDING_FIELDS:
        raise UnsafeContentError(
            "Projected finding contains missing or unexpected fields"
        )

    control_id = finding["control_id"]

    if not isinstance(control_id, str):
        raise UnsafeContentError(
            "Invalid data type for control_id"
        )

    if control_id == UNKNOWN_CONTROL_ID:

        expected_title = UNKNOWN_CONTROL_TITLE

    else:

        if not catalog.has_control(control_id):
            raise UnsafeContentError(
                "Unauthorized value for control_id"
            )

        expected_title = catalog.get_title(control_id)

    if not isinstance(finding["title"], str):
        raise UnsafeContentError(
            "Invalid data type for title"
        )

    if finding["title"] != expected_title:
        raise UnsafeContentError(
            "Finding title does not match trusted catalog"
        )

    validate_allowed_value(
        finding["severity"],
        ALLOWED_SEVERITIES | {"UNKNOWN"},
        "severity",
    )

    validate_allowed_value(
        finding["compliance_status"],
        ALLOWED_COMPLIANCE_STATUSES | {"UNKNOWN"},
        "compliance_status",
    )

    validate_allowed_value(
        finding["workflow_status"],
        ALLOWED_WORKFLOW_STATUSES | {"UNKNOWN"},
        "workflow_status",
    )

    resource_types = finding["resource_types"]

    if not isinstance(resource_types, list):
        raise UnsafeContentError(
            "Resource types must be a list"
        )

    for resource_type in resource_types:
        validate_allowed_value(
            resource_type,
            ALLOWED_RESOURCE_TYPES,
            "resource_types",
        )

    if resource_types != sorted(set(resource_types)):
        raise UnsafeContentError(
            "Resource types must be unique and sorted"
        )


    finding_region = finding["finding_region"]

    if (
        not isinstance(finding_region, str)
        or normalize_region(finding_region) != finding_region
    ):
        raise UnsafeContentError(
            "Invalid finding region"
        )

    if type(finding["resources_truncated"]) is not bool:
        raise UnsafeContentError(
            "Invalid resource omission indicator"
        )

    resources = finding["resources"]

    if (
        not isinstance(resources, list)
        or len(resources) > MAX_RESOURCES_PER_FINDING
    ):
        raise UnsafeContentError(
            "Invalid projected resources"
        )

    required_resource_fields = {
        "resource_type",
        "region",
        "resource_ref",
    }

    seen_references = set()

    for resource in resources:

        if (
            not isinstance(resource, dict)
            or set(resource) != required_resource_fields
        ):
            raise UnsafeContentError(
                "Invalid resource field structure"
            )

        validate_allowed_value(
            resource["resource_type"],
            ALLOWED_RESOURCE_TYPES,
            "resource_type",
        )

        if resource["resource_type"] not in resource_types:
            raise UnsafeContentError(
                "Inconsistent resource type"
            )

        region = resource["region"]

        if (
            not isinstance(region, str)
            or region == "UNKNOWN"
            or normalize_region(region) != region
        ):
            raise UnsafeContentError(
                "Invalid resource region"
            )

        reference = resource["resource_ref"]

        if (
            not isinstance(reference, str)
            or not re.fullmatch(
                r"res_[a-f0-9]{32}",
                reference,
            )
        ):
            raise UnsafeContentError(
                "Invalid resource reference"
            )

        if reference in seen_references:
            raise UnsafeContentError(
                "Duplicate resource reference"
            )

        seen_references.add(reference)
