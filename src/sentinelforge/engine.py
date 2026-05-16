from __future__ import annotations

from collections import Counter

from .config import Config
from .models import Event, Finding
from .rules import Rule, built_in_rules


class DetectionEngine:
    def __init__(self, config: Config, rules: list[Rule] | None = None) -> None:
        self.config = config
        self.rules = rules or built_in_rules()

    def analyze(self, events: list[Event]) -> list[Finding]:
        findings: list[Finding] = []
        ordered_events = sorted(events, key=lambda event: event.timestamp)
        for rule in self.rules:
            findings.extend(rule.evaluate(ordered_events, self.config))
        return sorted(findings, key=lambda finding: finding.sort_key(), reverse=True)


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(finding.severity for finding in findings)
    return {
        "critical": counts["critical"],
        "high": counts["high"],
        "medium": counts["medium"],
        "low": counts["low"],
        "info": counts["info"],
        "total": len(findings),
    }
