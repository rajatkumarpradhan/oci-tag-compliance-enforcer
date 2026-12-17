"""The audit itself: policy plus inventory in, findings and a score out."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Mapping as MappingABC, Sequence
from dataclasses import dataclass
from pathlib import Path

from .model import (
    Finding,
    InventoryError,
    PolicyError,
    Resource,
    TagPolicy,
    resource_from_row,
)

FREEFORM_TAG_PRESENT = "FREEFORM_TAG_PRESENT"
MALFORMED_TAG = "MALFORMED_TAG"
MISSING_REQUIRED_TAG = "MISSING_REQUIRED_TAG"
EMPTY_TAG_VALUE = "EMPTY_TAG_VALUE"
INVALID_TAG_VALUE = "INVALID_TAG_VALUE"
UNDECLARED_TAG_KEY = "UNDECLARED_TAG_KEY"
UNKNOWN_TAG_NAMESPACE = "UNKNOWN_TAG_NAMESPACE"


@dataclass(frozen=True)
class AuditResult:
    """Findings for one inventory plus the compliance summary."""

    resources: tuple[Resource, ...]
    findings: tuple[Finding, ...]
    policy: TagPolicy

    @property
    def resources_total(self) -> int:
        return len(self.resources)

    @property
    def resources_with_findings(self) -> int:
        flagged = {finding.resource_id for finding in self.findings}
        return len(flagged)

    @property
    def compliant_resources(self) -> int:
        return self.resources_total - self.resources_with_findings

    @property
    def score(self) -> float:
        if not self.resources_total:
            return 1.0
        return self.compliant_resources / self.resources_total

    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def findings_for(self, resource_id: str) -> tuple[Finding, ...]:
        return tuple(finding for finding in self.findings if finding.resource_id == resource_id)

    def blocks(self, fail_under: float) -> bool:
        """True when the run should fail: any critical finding or a low score."""

        if self.severity_counts()["critical"]:
            return True
        return round(self.score, 6) < round(fail_under, 6)


def load_policy(path: str | Path) -> TagPolicy:
    """Read and validate a tagging policy document."""

    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"policy file is not valid JSON: {exc}") from exc
    return TagPolicy.from_dict(raw)


def load_inventory(path: str | Path) -> tuple[Resource, ...]:
    """Read a resource inventory CSV and return one resource per row."""

    try:
        handle = Path(path).open(newline="", encoding="utf-8")
    except FileNotFoundError as exc:
        raise InventoryError(f"inventory file not found: {path}") from exc
    with handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames or []
        missing = [column for column in ("resource_id", "resource_type", "compartment", "lifecycle_state") if column not in fieldnames]
        if missing:
            raise InventoryError(f"inventory header is missing {', '.join(missing)}")
        resources = []
        for line_number, row in enumerate(reader, start=2):
            try:
                resources.append(resource_from_row(row))
            except InventoryError as exc:
                raise InventoryError(f"{path}:{line_number}: {exc}") from exc
    return tuple(resources)


def audit(resources: Iterable[Resource], policy: TagPolicy) -> AuditResult:
    """Evaluate every rule that applies to every resource."""

    ordered = tuple(resources)
    findings: list[Finding] = []
    for resource in ordered:
        findings.extend(_audit_resource(resource, policy))
    return AuditResult(resources=ordered, findings=tuple(findings), policy=policy)


def _audit_resource(resource: Resource, policy: TagPolicy) -> list[Finding]:
    findings: list[Finding] = []

    for entry in resource.malformed_defined_tags:
        findings.append(
            Finding(
                resource_id=resource.resource_id,
                code=MALFORMED_TAG,
                severity="high",
                detail=f"defined tag entry {entry!r} is not a Namespace.Key=Value pair with a value",
                tag=entry,
            )
        )

    for rule in policy.rules_for(resource):
        value = resource.defined_value(rule.keyspace, rule.key, case_sensitive=policy.case_sensitive)
        if value is None:
            if rule.required:
                findings.append(
                    Finding(
                        resource_id=resource.resource_id,
                        code=MISSING_REQUIRED_TAG,
                        severity=rule.severity,
                        detail=f"required tag {rule.tag_name} is absent",
                        rule_id=rule.rule_id,
                        tag=rule.tag_name,
                    )
                )
            continue
        if not value.strip():
            findings.append(
                Finding(
                    resource_id=resource.resource_id,
                    code=EMPTY_TAG_VALUE,
                    severity=rule.severity,
                    detail=f"tag {rule.tag_name} is present with an empty value",
                    rule_id=rule.rule_id,
                    tag=rule.tag_name,
                )
            )
            continue
        if not rule.accepts(value, policy.case_sensitive):
            allowed = ", ".join(rule.allowed_values)
            findings.append(
                Finding(
                    resource_id=resource.resource_id,
                    code=INVALID_TAG_VALUE,
                    severity=rule.severity,
                    detail=f"tag {rule.tag_name} holds {value!r}; allowed values are {allowed}",
                    rule_id=rule.rule_id,
                    tag=rule.tag_name,
                )
            )

    declared = policy.declared_keys
    keyspaces = policy.keyspaces
    for name, value in resource.defined_tags.items():
        keyspace, _, key = name.partition(".")
        if (keyspace.lower(), key.lower()) in declared:
            continue
        if keyspace.lower() not in keyspaces:
            findings.append(
                Finding(
                    resource_id=resource.resource_id,
                    code=UNKNOWN_TAG_NAMESPACE,
                    severity="low",
                    detail=f"tag namespace {keyspace!r} is not managed by this policy (value {value!r})",
                    tag=name,
                )
            )
        else:
            findings.append(
                Finding(
                    resource_id=resource.resource_id,
                    code=UNDECLARED_TAG_KEY,
                    severity="medium",
                    detail=f"tag {name} is not declared by the policy (value {value!r})",
                    tag=name,
                )
            )

    if resource.freeform_tags and not policy.freeform_allowed:
        keys = ", ".join(sorted(resource.freeform_tags))
        findings.append(
            Finding(
                resource_id=resource.resource_id,
                code=FREEFORM_TAG_PRESENT,
                severity="low",
                detail=f"free-form tags are not allowed by this policy: {keys}",
            )
        )

    return findings


def summarise_by_compartment(result: AuditResult) -> dict[str, dict[str, float | int]]:
    """Compliance score per compartment, useful for chargeback reporting."""

    summary: dict[str, dict[str, float | int]] = {}
    for resource in result.resources:
        bucket = summary.setdefault(resource.compartment, {"total": 0, "flagged": 0})
        bucket["total"] = int(bucket["total"]) + 1
        if result.findings_for(resource.resource_id):
            bucket["flagged"] = int(bucket["flagged"]) + 1
    for bucket in summary.values():
        total = int(bucket["total"])
        flagged = int(bucket["flagged"])
        bucket["score"] = 1.0 if not total else (total - flagged) / total
    return summary
