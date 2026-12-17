"""Tests for the audit rules, scoring and the sample inventory."""

import json
import os
import tempfile
import unittest

from tag_compliance.audit import (
    EMPTY_TAG_VALUE,
    FREEFORM_TAG_PRESENT,
    INVALID_TAG_VALUE,
    MALFORMED_TAG,
    MISSING_REQUIRED_TAG,
    UNDECLARED_TAG_KEY,
    UNKNOWN_TAG_NAMESPACE,
    audit,
    load_inventory,
    load_policy,
    summarise_by_compartment,
)
from tag_compliance.model import InventoryError, PolicyError, Resource, TagPolicy

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "samples")


def policy(**overrides):
    raw = {
        "version": 1,
        "case_sensitive": False,
        "freeform_allowed": False,
        "rules": [
            {
                "id": "cost-center",
                "keyspace": "Operations",
                "key": "CostCenter",
                "severity": "critical",
                "allowed_values": ["CC-100", "CC-200"],
            },
            {"id": "owner", "keyspace": "Operations", "key": "Owner", "severity": "high"},
        ],
    }
    raw.update(overrides)
    return TagPolicy.from_dict(raw)


def resource(**overrides):
    fields = {
        "resource_id": "ocid1.instance.oc1..a1",
        "resource_type": "compute_instance",
        "compartment": "platform-prod",
        "lifecycle_state": "ACTIVE",
        "defined_tags": {"Operations.CostCenter": "CC-100", "Operations.Owner": "payments"},
        "freeform_tags": {},
    }
    fields.update(overrides)
    return Resource(**fields)


def codes(result):
    return sorted(finding.code for finding in result.findings)


class AuditRulesTest(unittest.TestCase):
    def test_a_fully_tagged_resource_is_compliant(self):
        result = audit([resource()], policy())
        self.assertEqual(result.findings, ())
        self.assertEqual(result.score, 1.0)
        self.assertEqual(result.compliant_resources, 1)

    def test_missing_required_tag_is_reported_with_the_rule_severity(self):
        result = audit([resource(defined_tags={"Operations.Owner": "payments"})], policy())
        self.assertEqual(codes(result), [MISSING_REQUIRED_TAG])
        self.assertEqual(result.findings[0].severity, "critical")
        self.assertEqual(result.findings[0].rule_id, "cost-center")
        self.assertEqual(result.findings[0].tag, "Operations.CostCenter")

    def test_an_optional_tag_may_be_absent(self):
        built = policy(
            rules=[
                {"id": "owner", "keyspace": "Operations", "key": "Owner", "required": False},
            ]
        )
        result = audit([resource(defined_tags={})], built)
        self.assertEqual(result.findings, ())

    def test_invalid_value_is_reported_with_the_allowed_list(self):
        result = audit([resource(defined_tags={"Operations.CostCenter": "CC-999", "Operations.Owner": "payments"})], policy())
        self.assertEqual(codes(result), [INVALID_TAG_VALUE])
        self.assertIn("CC-100, CC-200", result.findings[0].detail)

    def test_values_are_matched_case_insensitively_by_default(self):
        result = audit([resource(defined_tags={"Operations.CostCenter": "cc-200", "Operations.Owner": "payments"})], policy())
        self.assertEqual(result.findings, ())

    def test_a_case_sensitive_policy_rejects_a_lowercase_value(self):
        built = policy(case_sensitive=True)
        result = audit([resource(defined_tags={"Operations.CostCenter": "cc-200", "Operations.Owner": "payments"})], built)
        self.assertEqual(codes(result), [INVALID_TAG_VALUE])

    def test_empty_value_is_reported(self):
        result = audit([resource(defined_tags={"Operations.CostCenter": "", "Operations.Owner": "payments"})], policy())
        self.assertEqual(codes(result), [EMPTY_TAG_VALUE])

    def test_undeclared_key_in_a_managed_namespace_is_medium(self):
        result = audit(
            [resource(defined_tags={"Operations.CostCenter": "CC-100", "Operations.Owner": "payments", "Operations.Team": "payments"})],
            policy(),
        )
        self.assertEqual(codes(result), [UNDECLARED_TAG_KEY])
        self.assertEqual(result.findings[0].severity, "medium")
        self.assertEqual(result.findings[0].tag, "Operations.Team")

    def test_unmanaged_namespace_is_low(self):
        result = audit(
            [resource(defined_tags={"Operations.CostCenter": "CC-100", "Operations.Owner": "payments", "Legacy.Code": "OLD-7"})],
            policy(),
        )
        self.assertEqual(codes(result), [UNKNOWN_TAG_NAMESPACE])
        self.assertEqual(result.findings[0].severity, "low")

    def test_freeform_tags_are_reported_when_not_allowed(self):
        result = audit([resource(freeform_tags={"team": "payments", "env": "prod"})], policy())
        self.assertEqual(codes(result), [FREEFORM_TAG_PRESENT])
        self.assertIn("env, team", result.findings[0].detail)

    def test_freeform_tags_pass_when_the_policy_allows_them(self):
        result = audit([resource(freeform_tags={"team": "payments"})], policy(freeform_allowed=True))
        self.assertEqual(result.findings, ())

    def test_malformed_entries_are_reported(self):
        result = audit([resource(malformed_defined_tags=("Operations.Owner",))], policy())
        self.assertEqual(codes(result), [MALFORMED_TAG])
        self.assertEqual(result.findings[0].severity, "high")


class ScoringTest(unittest.TestCase):
    def test_score_counts_only_clean_resources(self):
        resources = [
            resource(),
            resource(resource_id="ocid1.instance.oc1..a2", defined_tags={"Operations.Owner": "payments"}),
        ]
        result = audit(resources, policy())
        self.assertEqual(result.resources_total, 2)
        self.assertEqual(result.compliant_resources, 1)
        self.assertEqual(result.score, 0.5)

    def test_score_of_an_empty_inventory_is_one(self):
        self.assertEqual(audit([], policy()).score, 1.0)

    def test_critical_findings_block_even_at_a_high_score(self):
        resources = [resource() for _ in range(19)]
        resources.append(resource(resource_id="ocid1.instance.oc1..bad", defined_tags={"Operations.Owner": "payments"}))
        result = audit(resources, policy())
        self.assertGreater(result.score, 0.9)
        self.assertTrue(result.blocks(0.9))

    def test_score_below_the_threshold_blocks(self):
        resources = [
            resource(),
            resource(resource_id="ocid1.instance.oc1..a2", freeform_tags={"team": "payments"}),
        ]
        result = audit(resources, policy())
        self.assertEqual(result.severity_counts()["critical"], 0)
        self.assertTrue(result.blocks(0.9))
        self.assertFalse(result.blocks(0.4))

    def test_compartment_summary(self):
        resources = [
            resource(),
            resource(resource_id="ocid1.instance.oc1..a2", compartment="platform-dev", defined_tags={}),
        ]
        summary = summarise_by_compartment(audit(resources, policy()))
        self.assertEqual(summary["platform-prod"]["total"], 1)
        self.assertEqual(summary["platform-prod"]["flagged"], 0)
        self.assertEqual(summary["platform-dev"]["flagged"], 1)
        self.assertEqual(summary["platform-dev"]["score"], 0.0)


class SampleInventoryTest(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(os.path.join(SAMPLES, "policy.json"))
        self.resources = load_inventory(os.path.join(SAMPLES, "inventory.csv"))

    def test_the_sample_inventory_loads_twelve_resources(self):
        self.assertEqual(len(self.resources), 12)

    def test_the_sample_inventory_has_the_expected_failures(self):
        result = audit(self.resources, self.policy)
        flagged = sorted({finding.resource_id.split("..")[-1] for finding in result.findings})
        self.assertEqual(flagged, ["a10", "a11", "a2", "a3", "a4", "a6", "a7", "a9"])
        self.assertEqual(result.compliant_resources, 4)
        self.assertAlmostEqual(result.score, 4 / 12)

    def test_the_terminated_instance_is_exempt_from_the_active_only_rule(self):
        result = audit(self.resources, self.policy)
        a8 = [finding for finding in result.findings if finding.resource_id.endswith("a8")]
        self.assertEqual(a8, [])

    def test_case_differences_do_not_create_findings(self):
        result = audit(self.resources, self.policy)
        a12 = [finding for finding in result.findings if finding.resource_id.endswith("a12")]
        self.assertEqual(a12, [])


class LoaderTest(unittest.TestCase):
    def test_missing_policy_file_is_a_policy_error(self):
        with self.assertRaises(PolicyError):
            load_policy("/nonexistent/policy.json")

    def test_invalid_json_is_a_policy_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write("{not json")
        self.addCleanup(os.unlink, handle.name)
        with self.assertRaises(PolicyError):
            load_policy(handle.name)

    def test_missing_inventory_file_is_an_inventory_error(self):
        with self.assertRaises(InventoryError):
            load_inventory("/nonexistent/inventory.csv")

    def test_inventory_without_the_expected_columns_is_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as handle:
            handle.write("resource_id,resource_type\nocid1.instance.oc1..a1,compute_instance\n")
        self.addCleanup(os.unlink, handle.name)
        with self.assertRaises(InventoryError) as caught:
            load_inventory(handle.name)
        self.assertIn("compartment", str(caught.exception))

    def test_policy_document_round_trips_through_json(self):
        raw = {
            "version": 1,
            "rules": [{"id": "owner", "keyspace": "Operations", "key": "Owner"}],
        }
        self.assertEqual(TagPolicy.from_dict(json.loads(json.dumps(raw))).rules[0].key, "Owner")


if __name__ == "__main__":
    unittest.main()
