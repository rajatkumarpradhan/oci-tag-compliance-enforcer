"""Render audit results as text, Markdown or a JSON-ready mapping."""

from __future__ import annotations

from typing import Any

from .audit import AuditResult, summarise_by_compartment


def to_dict(result: AuditResult) -> dict[str, Any]:
    counts = result.severity_counts()
    return {
        "summary": {
            "resources": result.resources_total,
            "compliant": result.compliant_resources,
            "flagged": result.resources_with_findings,
            "score": round(result.score, 4),
            "findings": len(result.findings),
            "severity": counts,
        },
        "compartments": summarise_by_compartment(result),
        "findings": [
            {
                "resource_id": finding.resource_id,
                "code": finding.code,
                "severity": finding.severity,
                "rule_id": finding.rule_id,
                "tag": finding.tag,
                "detail": finding.detail,
            }
            for finding in result.findings
        ],
    }


def render_text(result: AuditResult) -> str:
    counts = result.severity_counts()
    lines = [
        f"resources           {result.resources_total}",
        f"compliant           {result.compliant_resources}",
        f"flagged             {result.resources_with_findings}",
        f"score               {result.score:.2%}",
        f"findings            {len(result.findings)} "
        f"(critical {counts['critical']}, high {counts['high']}, "
        f"medium {counts['medium']}, low {counts['low']})",
        "",
    ]
    for finding in result.findings:
        lines.append(f"[{finding.severity:>8}] {finding.code:<22} {finding.resource_id}  {finding.detail}")
    return "\n".join(lines)


def render_markdown(result: AuditResult) -> str:
    counts = result.severity_counts()
    lines = [
        "# OCI tag compliance report",
        "",
        f"- Resources audited: **{result.resources_total}**",
        f"- Compliant: **{result.compliant_resources}**",
        f"- Flagged: **{result.resources_with_findings}**",
        f"- Score: **{result.score:.2%}**",
        f"- Findings: **{len(result.findings)}** "
        f"(critical {counts['critical']}, high {counts['high']}, "
        f"medium {counts['medium']}, low {counts['low']})",
        "",
        "| Severity | Code | Resource | Rule | Detail |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in result.findings:
        detail = finding.detail.replace("|", "\\|")
        lines.append(
            f"| {finding.severity} | {finding.code} | {finding.resource_id} | "
            f"{finding.rule_id} | {detail} |"
        )
    if not result.findings:
        lines.append("| - | - | - | - | no findings |")
    lines.extend(["", "## Score by compartment", "", "| Compartment | Resources | Flagged | Score |", "| --- | --- | --- | --- |"])
    for compartment, bucket in sorted(summarise_by_compartment(result).items()):
        lines.append(
            f"| {compartment} | {bucket['total']} | {bucket['flagged']} | {bucket['score']:.2%} |"
        )
    return "\n".join(lines)
