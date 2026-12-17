"""Command line entry point: ``python -m tag_compliance.cli inventory.csv policy.json``."""

from __future__ import annotations

import argparse
import json
import sys

from .audit import audit, load_inventory, load_policy
from .model import InventoryError, PolicyError
from .render import render_markdown, render_text, to_dict

EXIT_OK = 0
EXIT_NONCOMPLIANT = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tag-compliance",
        description="Audit OCI resource tags against a declarative tagging standard.",
    )
    parser.add_argument("inventory", help="resource inventory CSV")
    parser.add_argument("policy", help="tagging policy JSON")
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-under",
        type=float,
        default=0.9,
        metavar="SCORE",
        help="fail when the compliance score is below this fraction (default: 0.9)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="suppress the report and rely on the exit code",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 0.0 <= args.fail_under <= 1.0:
        parser.error("--fail-under must be between 0 and 1")
    try:
        policy = load_policy(args.policy)
        resources = load_inventory(args.inventory)
    except (PolicyError, InventoryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    result = audit(resources, policy)
    if not args.quiet:
        if args.format == "json":
            print(json.dumps(to_dict(result), indent=2, sort_keys=True))
        elif args.format == "markdown":
            print(render_markdown(result))
        else:
            print(render_text(result))

    if result.blocks(args.fail_under):
        return EXIT_NONCOMPLIANT
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover - exercised through the CLI tests
    raise SystemExit(main())
