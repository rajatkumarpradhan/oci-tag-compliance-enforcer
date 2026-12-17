"""Tests for policy parsing, inventory parsing and the rule primitives."""

import unittest

from tag_compliance.model import (
    InventoryError,
    PolicyError,
    Resource,
    TagPolicy,
    TagRule,
    parse_defined_tags,
    parse_freeform_tags,
    resource_from_row,
)


def policy(**overrides):
    raw = {
        "version": 1,
        "case_sensitive": False,
        "freeform_allowed": False,
        "rules": [
            {"id": "cost-center", "keyspace": "Operations", "key": "CostCenter", "severity": "critical", "allowed_values": ["CC-100", "CC-200"]},
            {"id": "owner", "keyspace": "Operations", "key": "Owner", "severity": "high"},
        ],
    }
    raw.update(overrides)
    return TagPolicy.from_dict(raw)


class ParseDefinedTagsTest(unittest.TestCase):
    def test_reads_namespace_key_pairs(self):
        tags, malformed = parse_defined_tags("Operations.CostCenter=CC-100;Records.RetentionDays=90")
        self.assertEqual(tags, {"Operations.CostCenter": "CC-100", "Records.RetentionDays": "90"})
        self.assertEqual(malformed, ())

    def test_empty_string_yields_nothing(self):
        self.assertEqual(parse_defined_tags("   "), ({}, ()))

    def test_reports_entries_without_a_value(self):
        tags, malformed = parse_defined_tags("Operations.CostCenter;Operations.Owner=payments")
        self.assertEqual(tags, {"Operations.Owner": "payments"})
        self.assertEqual(malformed, ("Operations.CostCenter",))

    def test_reports_entries_without_a_namespace(self):
        tags, malformed = parse_defined_tags("CostCenter=CC-100")
        self.assertEqual(tags, {})
        self.assertEqual(malformed, ("CostCenter=CC-100",))

    def test_reports_entries_with_an_empty_value(self):
        tags, malformed = parse_defined_tags("Operations.Owner=")
        self.assertEqual(tags, {})
        self.assertEqual(malformed, ("Operations.Owner=",))

    def test_ignores_blank_chunks(self):
        tags, malformed = parse_defined_tags("Operations.Owner=payments;;")
        self.assertEqual(tags, {"Operations.Owner": "payments"})
        self.assertEqual(malformed, ())


class ParseFreeformTagsTest(unittest.TestCase):
    def test_reads_plain_pairs(self):
        self.assertEqual(parse_freeform_tags("team=payments;env=prod"), {"team": "payments", "env": "prod"})

    def test_skips_entries_without_a_separator(self):
        self.assertEqual(parse_freeform_tags("team=payments;broken"), {"team": "payments"})


class ResourceFromRowTest(unittest.TestCase):
    def test_builds_a_resource(self):
        resource = resource_from_row(
            {
                "resource_id": "ocid1.instance.oc1..a1",
                "resource_type": "compute_instance",
                "compartment": "platform-prod",
                "lifecycle_state": "ACTIVE",
                "defined_tags": "Operations.CostCenter=CC-100",
                "freeform_tags": "team=payments",
            }
        )
        self.assertEqual(resource.resource_id, "ocid1.instance.oc1..a1")
        self.assertEqual(resource.defined_tags, {"Operations.CostCenter": "CC-100"})
        self.assertEqual(resource.freeform_tags, {"team": "payments"})
        self.assertEqual(resource.malformed_defined_tags, ())

    def test_requires_the_identity_columns(self):
        with self.assertRaises(InventoryError) as caught:
            resource_from_row({"resource_id": "ocid1.instance.oc1..a1"})
        self.assertIn("resource_type", str(caught.exception))

    def test_keeps_malformed_entries_for_the_audit(self):
        resource = resource_from_row(
            {
                "resource_id": "ocid1.instance.oc1..a2",
                "resource_type": "compute_instance",
                "compartment": "platform-prod",
                "lifecycle_state": "ACTIVE",
                "defined_tags": "Operations.Owner",
            }
        )
        self.assertEqual(resource.malformed_defined_tags, ("Operations.Owner",))


class TagRuleTest(unittest.TestCase):
    def test_defaults(self):
        rule = TagRule.from_dict({"id": "owner", "keyspace": "Operations", "key": "Owner"})
        self.assertEqual(rule.severity, "high")
        self.assertTrue(rule.required)
        self.assertEqual(rule.allowed_values, ())
        self.assertEqual(rule.tag_name, "Operations.Owner")

    def test_rejects_an_unknown_severity(self):
        with self.assertRaises(PolicyError):
            TagRule.from_dict({"id": "x", "keyspace": "Operations", "key": "Owner", "severity": "urgent"})

    def test_rejects_a_non_boolean_required_flag(self):
        with self.assertRaises(PolicyError):
            TagRule.from_dict({"id": "x", "keyspace": "Operations", "key": "Owner", "required": "yes"})

    def test_rejects_a_missing_keyspace(self):
        with self.assertRaises(PolicyError):
            TagRule.from_dict({"id": "x", "key": "Owner"})

    def test_applies_to_resource_types(self):
        rule = TagRule.from_dict(
            {"id": "retention", "keyspace": "Records", "key": "RetentionDays", "applies_to": ["objectstorage_bucket"]}
        )
        bucket = Resource("b", "objectstorage_bucket", "data", "ACTIVE")
        instance = Resource("i", "compute_instance", "data", "ACTIVE")
        self.assertTrue(rule.applies(bucket))
        self.assertFalse(rule.applies(instance))

    def test_applies_to_lifecycle_states(self):
        rule = TagRule.from_dict(
            {"id": "reviewer", "keyspace": "Governance", "key": "Reviewer", "lifecycle_states": ["ACTIVE"]}
        )
        self.assertTrue(rule.applies(Resource("a", "compute_instance", "c", "active")))
        self.assertFalse(rule.applies(Resource("b", "compute_instance", "c", "TERMINATED")))

    def test_accepts_respects_case_sensitivity(self):
        rule = TagRule.from_dict(
            {"id": "cost", "keyspace": "Operations", "key": "CostCenter", "allowed_values": ["CC-100"]}
        )
        self.assertTrue(rule.accepts("cc-100", case_sensitive=False))
        self.assertFalse(rule.accepts("cc-100", case_sensitive=True))

    def test_accepts_anything_when_no_values_are_declared(self):
        rule = TagRule.from_dict({"id": "owner", "keyspace": "Operations", "key": "Owner"})
        self.assertTrue(rule.accepts("anything", case_sensitive=True))


class TagPolicyTest(unittest.TestCase):
    def test_indexes_keyspaces_and_keys(self):
        built = policy()
        self.assertEqual(built.keyspaces, frozenset({"operations"}))
        self.assertIn(("operations", "owner"), built.declared_keys)

    def test_rejects_a_duplicate_rule_id(self):
        with self.assertRaises(PolicyError):
            policy(
                rules=[
                    {"id": "dup", "keyspace": "Operations", "key": "CostCenter"},
                    {"id": "dup", "keyspace": "Operations", "key": "Owner"},
                ]
            )

    def test_rejects_two_rules_for_the_same_tag(self):
        with self.assertRaises(PolicyError):
            policy(
                rules=[
                    {"id": "a", "keyspace": "Operations", "key": "Owner"},
                    {"id": "b", "keyspace": "operations", "key": "owner"},
                ]
            )

    def test_rejects_an_unsupported_version(self):
        with self.assertRaises(PolicyError):
            policy(version=2)

    def test_rejects_an_empty_rule_list(self):
        with self.assertRaises(PolicyError):
            policy(rules=[])

    def test_rejects_a_non_boolean_case_sensitive_flag(self):
        with self.assertRaises(PolicyError):
            policy(case_sensitive="yes")


class DefinedValueTest(unittest.TestCase):
    def test_lookup_ignores_case_by_default(self):
        resource = Resource("a", "compute_instance", "c", "ACTIVE", defined_tags={"Operations.CostCenter": "CC-100"})
        self.assertEqual(resource.defined_value("operations", "costcenter"), "CC-100")

    def test_lookup_can_be_strict(self):
        resource = Resource("a", "compute_instance", "c", "ACTIVE", defined_tags={"Operations.CostCenter": "CC-100"})
        self.assertIsNone(resource.defined_value("operations", "costcenter", case_sensitive=True))


if __name__ == "__main__":
    unittest.main()
