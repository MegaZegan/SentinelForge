from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import load_config
from .engine import DetectionEngine, summarize_findings
from .parsers import load_events
from .report import render_html_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelforge",
        description="Analyze security logs with defensive SOC detection rules.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Analyze JSONL/CSV logs or directories.")
    scan.add_argument("paths", nargs="+", help="Input files or directories.")
    scan.add_argument("--config", help="Optional TOML tuning and IOC config.")
    scan.add_argument("--report", help="Write a static HTML report.")
    scan.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable findings instead of a table.",
    )
    scan.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Return exit code 1 when high or critical findings are present.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _scan(args)
    parser.error(f"Unsupported command: {args.command}")
    return 2


def _scan(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    events = load_events(args.paths)
    engine = DetectionEngine(config)
    findings = engine.analyze(events)

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(render_html_report(events, findings), encoding="utf-8")

    if args.json:
        print(json.dumps([_finding_to_dict(finding) for finding in findings], indent=2))
    else:
        _print_summary(events, findings)
        if args.report:
            print(f"\nHTML report written to {args.report}")

    if args.fail_on_high and any(finding.severity in {"critical", "high"} for finding in findings):
        return 1
    return 0


def _print_summary(events, findings) -> None:
    summary = summarize_findings(findings)
    print("SentinelForge Analysis")
    print("======================")
    print(f"Events analyzed: {len(events)}")
    print(
        "Findings: "
        f"{summary['total']} total | "
        f"{summary['critical']} critical | "
        f"{summary['high']} high | "
        f"{summary['medium']} medium | "
        f"{summary['low']} low"
    )
    print()

    for index, finding in enumerate(findings, start=1):
        entities = ", ".join(f"{key}={value}" for key, value in finding.entities.items() if value)
        print(
            f"{index:02d}. [{finding.severity.upper()}] {finding.title} "
            f"({finding.rule_id}, risk={finding.risk_score}, confidence={finding.confidence}%)"
        )
        if entities:
            print(f"    Entities: {entities}")
        print(f"    {finding.description}")
        print(f"    Response: {finding.recommendation}")
        print()


def _finding_to_dict(finding) -> dict:
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "risk_score": finding.risk_score,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "mitre": list(finding.mitre),
        "entities": finding.entities,
        "evidence": [
            {
                "timestamp": item.timestamp.isoformat(),
                "summary": item.summary,
                "fields": item.fields,
            }
            for item in finding.evidence
        ],
    }
