"""Tests for the command line entry point and its exit codes."""

import contextlib
import io
import json
import os
import tempfile
import unittest

from tag_compliance.cli import EXIT_NONCOMPLIANT, EXIT_OK, EXIT_USAGE, main

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "samples")
INVENTORY = os.path.join(SAMPLES, "inventory.csv")
POLICY = os.path.join(SAMPLES, "policy.json")

CLEAN_INVENTORY = """resource_id,resource_type,compartment,lifecycle_state,defined_tags,freeform_tags
ocid1.instance.oc1..c1,compute_instance,platform-prod,ACTIVE,Operations.CostCenter=CC-100;Operations.Owner=payments;Operations.Environment=prod;Governance.Reviewer=secops,
"""


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_the_sample_inventory_fails_the_default_threshold(self):
        code, output, _ = run([INVENTORY, POLICY])
        self.assertEqual(code, EXIT_NONCOMPLIANT)
        self.assertIn("resources           12", output)
        self.assertIn("MISSING_REQUIRED_TAG", output)

    def test_a_clean_inventory_passes(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as handle:
            handle.write(CLEAN_INVENTORY)
        self.addCleanup(os.unlink, handle.name)
        code, output, _ = run([handle.name, POLICY])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("score               100.00%", output)

    def test_json_output_is_parseable(self):
        code, output, _ = run([INVENTORY, POLICY, "--format", "json"])
        self.assertEqual(code, EXIT_NONCOMPLIANT)
        payload = json.loads(output)
        self.assertEqual(payload["summary"]["resources"], 12)
        self.assertEqual(payload["summary"]["flagged"], 8)
        self.assertEqual(payload["summary"]["severity"]["critical"], 2)
        self.assertIn("platform-prod", payload["compartments"])

    def test_markdown_output_has_a_findings_table(self):
        _, output, _ = run([INVENTORY, POLICY, "--format", "markdown"])
        self.assertIn("# OCI tag compliance report", output)
        self.assertIn("| Severity | Code | Resource | Rule | Detail |", output)
        self.assertIn("## Score by compartment", output)

    def test_quiet_suppresses_the_report(self):
        code, output, _ = run([INVENTORY, POLICY, "--quiet"])
        self.assertEqual(code, EXIT_NONCOMPLIANT)
        self.assertEqual(output, "")

    def test_a_missing_policy_file_exits_with_usage(self):
        code, output, err = run([INVENTORY, "/nonexistent/policy.json"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(output, "")
        self.assertIn("policy file not found", err)

    def test_an_out_of_range_threshold_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                main([INVENTORY, POLICY, "--fail-under", "1.5"])
        self.assertEqual(caught.exception.code, EXIT_USAGE)

    def test_help_lists_the_three_formats(self):
        parser = __import__("tag_compliance.cli", fromlist=["build_parser"]).build_parser()
        help_text = parser.format_help()
        for fmt in ("text", "markdown", "json"):
            self.assertIn(fmt, help_text)


if __name__ == "__main__":
    unittest.main()
