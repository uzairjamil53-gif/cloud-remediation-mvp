"""Controlled projection of AWS Security Hub findings."""

from typing import Any
import re

from security.resource_registry import (
    ResourceRegistry,
    ResourceRegistryError,
)

from security.catalog_lookup import (
    ControlCatalogLookup,
)

from security.sanitization import (
    normalize_severity,
    normalize_compliance_status,
    normalize_workflow_status,
)


ALLOWED_RESOURCE_TYPES = frozenset({
    "AwsAccount",
    "AwsS3Bucket",
    "AwsEc2Instance",
    "AwsEc2SecurityGroup",
    "AwsEc2Vpc",
    "AwsEc2Subnet",
    "AwsEc2Volume",
    "AwsEc2Snapshot",
    "AwsIamRole",
    "AwsIamUser",
    "AwsIamPolicy",
    "AwsCloudTrailTrail",
    "AwsLambdaFunction",
    "AwsRdsDbInstance",
    "AwsEksCluster",
    "AwsEcsCluster",
    "AwsSsmDocument",
    "AwsKmsKey",
})


def safe_dict(value: Any) -> dict:

    if isinstance(value, dict):
        return value

    return {}


def get_control_id(
    finding: dict,
    catalog: ControlCatalogLookup,
) -> str:

    compliance = safe_dict(
        finding.get("Compliance")
    )

    control_id = compliance.get(
        "SecurityControlId"
    )

    if not isinstance(catalog, ControlCatalogLookup):
        raise TypeError("A valid control catalog is required")

    return catalog.resolve_control_id(control_id)


def get_resource_types(finding: dict) -> list[str]:

    resources = finding.get("Resources")

    if not isinstance(resources, list):
        return []

    resource_types = set()

    for resource in resources:

        resource = safe_dict(resource)

        resource_type = resource.get("Type")

        if (
            isinstance(resource_type, str)
            and resource_type in ALLOWED_RESOURCE_TYPES
        ):
            resource_types.add(resource_type)

    return sorted(resource_types)



MAX_RESOURCES_PER_FINDING = 5

REGION_PATTERN = re.compile(
    r"[a-z]{2}(?:-[a-z0-9]+){1,4}-[0-9]{1,2}"
)

ALLOWED_PARTITIONS = frozenset({
    "aws",
    "aws-cn",
    "aws-us-gov",
})


def normalize_region(value: Any) -> str:

    if not isinstance(value, str):
        return "UNKNOWN"

    if len(value) > 32:
        return "UNKNOWN"

    if not REGION_PATTERN.fullmatch(value):
        return "UNKNOWN"

    return value


def project_resources(
    finding: dict,
    registry: ResourceRegistry,
) -> tuple[list[dict], bool]:

    if not isinstance(registry, ResourceRegistry):
        raise TypeError("A valid resource registry is required")

    resources = finding.get("Resources")

    if not isinstance(resources, list):
        return [], False

    account_id = finding.get("AwsAccountId")

    projected = []
    seen = set()
    truncated = False

    for resource in resources:

        resource = safe_dict(resource)

        resource_type = resource.get("Type")

        if (
            not isinstance(resource_type, str)
            or resource_type not in ALLOWED_RESOURCE_TYPES
        ):
            truncated = True
            continue

        region = normalize_region(
            resource.get("Region")
        )

        partition = resource.get("Partition")

        if (
            not isinstance(partition, str)
            or partition not in ALLOWED_PARTITIONS
        ):
            truncated = True
            continue

        if region == "UNKNOWN":
            truncated = True
            continue

        resource_id = resource.get("Id")

        if not isinstance(resource_id, str):
            truncated = True
            continue

        identity_key = (
            resource_type,
            resource_id,
            region,
            partition,
        )

        if identity_key in seen:
            continue

        if len(projected) >= MAX_RESOURCES_PER_FINDING:
            truncated = True
            break

        try:
            reference = registry.register(
                account_id=account_id,
                resource_id=resource_id,
                resource_type=resource_type,
                region=region,
                partition=partition,
            )

        except ResourceRegistryError:
            truncated = True
            continue

        seen.add(identity_key)

        projected.append({
            "resource_type": resource_type,
            "region": region,
            "resource_ref": reference,
        })

    return projected, truncated


def project_finding(
    value: Any,
    catalog: ControlCatalogLookup,
    registry: ResourceRegistry,
) -> dict:

    finding = safe_dict(value)

    severity = safe_dict(
        finding.get("Severity")
    )

    compliance = safe_dict(
        finding.get("Compliance")
    )

    workflow = safe_dict(
        finding.get("Workflow")
    )

    control_id = get_control_id(
        finding,
        catalog,
    )

    title = catalog.get_title(control_id)

    resources, resources_truncated = project_resources(
        finding,
        registry,
    )

    return {
        "control_id": control_id,

        "title": title,

        "severity": normalize_severity(
            severity.get("Label")
        ),

        "compliance_status": normalize_compliance_status(
            compliance.get("Status")
        ),

        "workflow_status": normalize_workflow_status(
            workflow.get("Status")
        ),

        "resource_types": get_resource_types(
            finding
        ),

        "finding_region": normalize_region(
            finding.get("Region")
        ),

        "resources": resources,

        "resources_truncated": resources_truncated,
    }
