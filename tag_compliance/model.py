"""Immutable objects for tagging policies, inventories and findings.

Nothing here imports the OCI SDK. A policy document (JSON) and a resource
inventory (CSV) are parsed into small value objects so the audit rules can be
exercised without credentials or network access.
"""

from __future__ import annotations

from collections.abc import Mapping as MappingABC
from dataclasses import dataclass, field
from typing import Mapping, Sequence

SEVERITIES = ("critical", "high", "medium", "low")
SUPPORTED_POLICY_VERSIONS = (1,)
INVENTORY_COLUMNS = ("resource_id", "resource_type", "compartment", "lifecycle_state")


class PolicyError(ValueError):
    """Raised when a policy document is malformed or uses an unsupported version."""


class InventoryError(ValueError):
    """Raised when an inventory row is missing a column the audit depends on."""


def _string_tuple(raw: object, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return (raw.strip(),) if raw.strip() else ()
    if not isinstance(raw, (list, tuple)):
        raise PolicyError(f"{field_name} must be a string or a list of strings")
    values: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise PolicyError(f"{field_name} entries must be non-empty strings")
        values.append(item.strip())
    return tuple(values)


@dataclass(frozen=True)
class TagRule:
    """One required or optional defined tag, with optional value constraints."""

    rule_id: str
    keyspace: str
    key: str
    severity: str = "high"
    required: bool = True
    allowed_values: tuple[str, ...] = ()
    applies_to: tuple[str, ...] = ()
    lifecycle_states: tuple[str, ...] = ()

    @property
    def tag_name(self) -> str:
        return f"{self.keyspace}.{self.key}"

    def applies(self, resource: "Resource") -> bool:
        if self.applies_to:
            allowed_types = {value.lower() for value in self.applies_to}
            if resource.resource_type.lower() not in allowed_types:
                return False
        if self.lifecycle_states:
            allowed_states = {value.upper() for value in self.lifecycle_states}
            if resource.lifecycle_state.upper() not in allowed_states:
                return False
        return True

    def accepts(self, value: str, case_sensitive: bool) -> bool:
        if not self.allowed_values:
            return True
        if case_sensitive:
            return value in self.allowed_values
        return value.lower() in {allowed.lower() for allowed in self.allowed_values}

    @classmethod
    def from_dict(cls, raw: object) -> "TagRule":
        if not isinstance(raw, MappingABC):
            raise PolicyError("every rule must be a JSON object")
        rule_id = raw.get("id")
        keyspace = raw.get("keyspace")
        key = raw.get("key")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise PolicyError("a rule is missing its id")
        if not isinstance(keyspace, str) or not keyspace.strip():
            raise PolicyError(f"rule {rule_id} is missing a keyspace")
        if not isinstance(key, str) or not key.strip():
            raise PolicyError(f"rule {rule_id} is missing a key")
        severity = raw.get("severity", "high")
        if severity not in SEVERITIES:
            raise PolicyError(f"rule {rule_id} has unknown severity {severity!r}")
        required = raw.get("required", True)
        if not isinstance(required, bool):
            raise PolicyError(f"rule {rule_id} field required must be a boolean")
        return cls(
            rule_id=rule_id.strip(),
            keyspace=keyspace.strip(),
            key=key.strip(),
            severity=severity,
            required=required,
            allowed_values=_string_tuple(raw.get("allowed_values"), f"rule {rule_id} allowed_values"),
            applies_to=_string_tuple(raw.get("applies_to"), f"rule {rule_id} applies_to"),
            lifecycle_states=_string_tuple(raw.get("lifecycle_states"), f"rule {rule_id} lifecycle_states"),
        )


@dataclass(frozen=True)
class TagPolicy:
    """A tagging standard: the rules every in-scope resource must satisfy."""

    rules: tuple[TagRule, ...]
    version: int = 1
    case_sensitive: bool = False
    freeform_allowed: bool = False

    @property
    def keyspaces(self) -> frozenset[str]:
        return frozenset(rule.keyspace.lower() for rule in self.rules)

    @property
    def declared_keys(self) -> frozenset[tuple[str, str]]:
        return frozenset((rule.keyspace.lower(), rule.key.lower()) for rule in self.rules)

    def rules_for(self, resource: "Resource") -> tuple[TagRule, ...]:
        return tuple(rule for rule in self.rules if rule.applies(resource))

    @classmethod
    def from_dict(cls, raw: object) -> "TagPolicy":
        if not isinstance(raw, MappingABC):
            raise PolicyError("the policy must be a JSON object")
        version = raw.get("version", 1)
        if version not in SUPPORTED_POLICY_VERSIONS:
            raise PolicyError(f"unsupported policy version {version!r}")
        case_sensitive = raw.get("case_sensitive", False)
        if not isinstance(case_sensitive, bool):
            raise PolicyError("case_sensitive must be a boolean")
        freeform_allowed = raw.get("freeform_allowed", False)
        if not isinstance(freeform_allowed, bool):
            raise PolicyError("freeform_allowed must be a boolean")
        raw_rules = raw.get("rules")
        if not isinstance(raw_rules, (list, tuple)) or not raw_rules:
            raise PolicyError("the policy must declare at least one rule")
        rules = tuple(TagRule.from_dict(entry) for entry in raw_rules)
        seen_ids: set[str] = set()
        seen_tags: set[tuple[str, str]] = set()
        for rule in rules:
            if rule.rule_id in seen_ids:
                raise PolicyError(f"duplicate rule id {rule.rule_id}")
            seen_ids.add(rule.rule_id)
            tag_key = (rule.keyspace.lower(), rule.key.lower())
            if tag_key in seen_tags:
                raise PolicyError(f"duplicate rule for tag {rule.tag_name}")
            seen_tags.add(tag_key)
        return cls(
            rules=rules,
            version=version,
            case_sensitive=case_sensitive,
            freeform_allowed=freeform_allowed,
        )


@dataclass(frozen=True)
class Resource:
    """One inventory row: a resource and the tags it currently carries."""

    resource_id: str
    resource_type: str
    compartment: str
    lifecycle_state: str
    defined_tags: Mapping[str, str] = field(default_factory=dict)
    freeform_tags: Mapping[str, str] = field(default_factory=dict)
    malformed_defined_tags: tuple[str, ...] = ()

    def defined_value(self, keyspace: str, key: str, case_sensitive: bool = False) -> str | None:
        wanted = f"{keyspace}.{key}"
        for name, value in self.defined_tags.items():
            if case_sensitive:
                if name == wanted:
                    return value
            elif name.lower() == wanted.lower():
                return value
        return None


@dataclass(frozen=True)
class Finding:
    """A single rule violation, or a structural problem with a tag entry."""

    resource_id: str
    code: str
    severity: str
    detail: str
    rule_id: str = "-"
    tag: str = ""


def parse_defined_tags(raw: str) -> tuple[dict[str, str], tuple[str, ...]]:
    """Parse an inventory ``Namespace.Key=Value;...`` string.

    Returns the parsed pairs plus the raw entries that could not be read. OCI
    requires a non-empty value and a ``Namespace.Key`` shape, so anything else
    is reported rather than silently dropped.
    """

    tags: dict[str, str] = {}
    malformed: list[str] = []
    if not raw or not raw.strip():
        return tags, ()
    for chunk in raw.split(";"):
        entry = chunk.strip()
        if not entry:
            continue
        name, separator, value = entry.partition("=")
        name = name.strip()
        value = value.strip()
        keyspace, dot, key = name.partition(".")
        if not separator or not dot or not keyspace.strip() or not key.strip() or not value:
            malformed.append(entry)
            continue
        tags[name] = value
    return tags, tuple(malformed)


def parse_freeform_tags(raw: str) -> dict[str, str]:
    """Parse an inventory ``key=value;...`` free-form tag string."""

    tags: dict[str, str] = {}
    if not raw or not raw.strip():
        return tags
    for chunk in raw.split(";"):
        entry = chunk.strip()
        if not entry or "=" not in entry:
            continue
        key, _, value = entry.partition("=")
        key = key.strip()
        if key:
            tags[key] = value.strip()
    return tags


def resource_from_row(row: Mapping[str, str]) -> Resource:
    """Build a :class:`Resource` from one inventory CSV row."""

    missing = [column for column in INVENTORY_COLUMNS if not str(row.get(column) or "").strip()]
    if missing:
        raise InventoryError(f"inventory row is missing {', '.join(missing)}")
    defined, malformed = parse_defined_tags(str(row.get("defined_tags") or ""))
    return Resource(
        resource_id=str(row["resource_id"]).strip(),
        resource_type=str(row["resource_type"]).strip(),
        compartment=str(row["compartment"]).strip(),
        lifecycle_state=str(row["lifecycle_state"]).strip(),
        defined_tags=defined,
        freeform_tags=parse_freeform_tags(str(row.get("freeform_tags") or "")),
        malformed_defined_tags=malformed,
    )
