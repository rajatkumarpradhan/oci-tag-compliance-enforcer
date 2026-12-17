# OCI tag compliance enforcer

Audits the tags on an exported OCI resource inventory against a declarative
tagging standard and fails CI when the standard is not met.

The point is to catch tagging drift before a chargeback report does. A
missing `Operations.CostCenter` is invisible in the console but shows up as
unallocated spend a month later; a `Records.RetentionDays` typo silently
changes how long objects are kept.

## What it does

- Reads a policy document (JSON) and an inventory (CSV) and produces findings
  with a severity per rule.
- Covers the four failure shapes that matter: a required tag missing, a value
  outside the allowed set, a key nobody declared, and a tag that could not be
  parsed at all.
- Scores compliance per inventory and per compartment, so a compartment owner
  can see their own number.
- Exits non-zero on any critical finding or when the score falls under a
  threshold, which makes it usable as a CI gate.

## Quick start

```bash
python3 -m tag_compliance.cli samples/inventory.csv samples/policy.json --format markdown
```

The sample inventory is a twelve resource fixture with deliberate problems. Its
report, measured on this machine:

```
- Resources audited: **12**
- Compliant: **4**
- Flagged: **8**
- Score: **33.33%**
- Findings: **10** (critical 2, high 3, medium 2, low 3)
```

The run exits `1` because two critical findings exist.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Score at or above the threshold and no critical findings. |
| `1` | A critical finding exists, or the score is below `--fail-under`. |
| `2` | The policy or the inventory could not be read. |

## Policy and inventory

`docs/tag-policy-model.md` documents every policy field, the CSV shape, each
finding code and the scoring rule. In short: rules can be scoped by resource
type and lifecycle state, values can be an enum, and case sensitivity defaults
to off because OCI treats namespace and key names as case insensitive.

## Terraform: the standard itself

`terraform/modules/tag_standard` creates the tag namespace and the key
definitions the policy expects, plus a tag default that blocks resource
creation in the compartment until a cost center is set:

- `oci_identity_tag_namespace` for `Operations`
- `oci_identity_tag` `CostCenter` with an `ENUM` validator and cost tracking on
- `oci_identity_tag` `Owner` with the default validator (free text)
- `oci_identity_tag_default` that applies the configured cost center and is
  required unless `require_cost_center = false`

`terraform/environments/dev` wires the module for a tenancy and holds the tests.

## Tests

```bash
python3 -m unittest discover -s tests -v     # 61 tests
cd terraform/environments/dev
terraform init -backend=false
terraform test                                # 4 runs, 7 assertions, 2 expected failures
```

The Python suite covers the parsers, every finding code, scoring, the
compartment summary, the loaders' error paths and the CLI's exit codes and
output formats. The Terraform tests run against `mock_provider "oci"`, so they
plan the resources and assert on the planned values without credentials.

## Deployment status

**Not deployed.** Nothing in this repository has been applied to a live OCI
tenancy. The Terraform has been through `terraform fmt -check`, `terraform
validate` and `terraform test` with a mocked provider only; the Python audit has
been run against the fixture inventory in `samples/`. The inventory is a
hand-written fixture, not an export from a real tenancy, and the findings in
the sample report describe that fixture. Wiring this to a real tenancy needs a
tenancy OCID, an API key or instance principal, and an inventory export step,
none of which are configured here.

## Layout

```
tag_compliance/        policy and inventory model, audit rules, rendering, CLI
samples/               twelve resource fixture and the policy it is audited against
docs/                  policy model and finding reference
terraform/modules/     tag namespace, key definitions and tag default
terraform/environments dev environment plus mocked tests
tests/                 unittest suite
```
