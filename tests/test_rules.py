from __future__ import annotations

from sentinelforge.config import Config, IOCSet, Thresholds
from sentinelforge.engine import DetectionEngine
from sentinelforge.parsers import load_events


def test_sample_dataset_generates_expected_findings() -> None:
    events = load_events(["data/samples"])
    config = Config(
        thresholds=Thresholds(brute_force_failures=5, exfiltration_bytes=50_000_000),
        iocs=IOCSet(
            ips=frozenset({"203.0.113.66", "198.51.100.44"}),
            domains=frozenset({"dropbox-sync.example"}),
            user_agents=frozenset({"sqlmap", "evilbot"}),
        ),
    )

    findings = DetectionEngine(config).analyze(events)
    rule_ids = {finding.rule_id for finding in findings}

    assert "SF-AUTH-001" in rule_ids
    assert "SF-AUTH-002" in rule_ids
    assert "SF-CLOUD-001" in rule_ids
    assert "SF-WEB-001" in rule_ids
    assert "SF-TI-001" in rule_ids
    assert "SF-NET-001" in rule_ids


def test_default_engine_returns_ranked_findings() -> None:
    events = load_events(["data/samples"])
    findings = DetectionEngine(Config()).analyze(events)

    assert findings
    assert findings[0].risk_score >= findings[-1].risk_score


def test_tighter_exfiltration_threshold_changes_detection() -> None:
    events = load_events(["data/samples/cloud.jsonl"])
    high_threshold_findings = DetectionEngine(
        Config(thresholds=Thresholds(exfiltration_bytes=100_000_000))
    ).analyze(events)
    tuned_findings = DetectionEngine(
        Config(thresholds=Thresholds(exfiltration_bytes=10_000_000))
    ).analyze(events)

    assert "SF-NET-001" not in {finding.rule_id for finding in high_threshold_findings}
    assert "SF-NET-001" in {finding.rule_id for finding in tuned_findings}
