# The tagging policy model

The enforcer separates the standard (what tags must exist) from the inventory
(what tags exist today). Both are plain files, so the same policy can be
reviewed like code and the same inventory can be pulled from any source that
can write CSV.

## Policy document

```json
{
  "version": 1,
  "case_sensitive": false,
  "freeform_allowed": false,
  "rules": [
    {
      "id": "cost-center-required",
      "keyspace": "Operations",
      "key": "CostCenter",
      "severity": "critical",
      "required": true,
      "allowed_values": ["CC-100", "CC-200", "CC-300"],
      "applies_to": ["compute_instance"],
      "lifecycle_states": ["ACTIVE"]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `version` | Only version `1` is understood. An unknown version is a hard error so a newer document cannot be silently half-read. |
| `case_sensitive` | When false (the default), `Operations.CostCenter` and `operations.costcenter` are the same tag and enum values are compared ignoring case. OCI itself treats namespace and key names as case insensitive, so false matches the service. |
| `freeform_allowed` | When false, any free-form tag on an audited resource is a finding. |
| `rules[].required` | When false the rule only validates a value if the tag happens to be present. |
| `rules[].allowed_values` | Empty means any non-empty value is accepted. Otherwise the value must be in the list. |
| `rules[].applies_to` | Empty means every resource type. Otherwise the rule only runs for those `resource_type` values. |
| `rules[].lifecycle_states` | Empty means every state. Otherwise the rule only runs for those states, which is how a standard says "only ACTIVE resources need a reviewer". |
| `rules[].severity` | `critical`, `high`, `medium` or `low`. A critical finding always fails the run. |

Two rules may not share an id, and two rules may not target the same
`keyspace.key`. A policy that tries either is rejected at load time.

## Inventory CSV

Required columns: `resource_id`, `resource_type`, `compartment`,
`lifecycle_state`. Optional columns: `defined_tags`, `freeform_tags`.

```csv
resource_id,resource_type,compartment,lifecycle_state,defined_tags,freeform_tags
ocid1.instance.oc1..a1,compute_instance,platform-prod,ACTIVE,Operations.CostCenter=CC-100;Operations.Owner=payments,team=payments
```

Defined tags use the console's own `Namespace.Key=Value` form joined with
semicolons. An entry that is missing the `=` or the namespace or the value is
kept and reported as `MALFORMED_TAG` rather than dropped, because a dropped
entry would look like a missing tag and hide the real problem.

## Finding codes

| Code | Severity | Meaning |
| --- | --- | --- |
| `MISSING_REQUIRED_TAG` | the rule's severity | A required tag is absent on an in-scope resource. |
| `EMPTY_TAG_VALUE` | the rule's severity | The tag exists but its value is blank. |
| `INVALID_TAG_VALUE` | the rule's severity | The value is not in `allowed_values`. |
| `UNDECLARED_TAG_KEY` | medium | The namespace is managed by the policy but the key is not declared. |
| `UNKNOWN_TAG_NAMESPACE` | low | The namespace is not managed by the policy at all. |
| `FREEFORM_TAG_PRESENT` | low | Free-form tags exist while the policy forbids them. |
| `MALFORMED_TAG` | high | A defined tag entry could not be parsed. |

## Scoring

A resource is compliant when it has no findings at all. The score is
`compliant / total`. The run fails when the score is below `--fail-under`
(default `0.9`) or when any critical finding exists, so one untagged production
resource cannot be averaged away by ninety tagged ones.
