from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from typing import Iterable, Protocol

from .config import Config
from .models import Event, Evidence, Finding


class Rule(Protocol):
    rule_id: str
    name: str

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        ...


def built_in_rules() -> list[Rule]:
    return [
        BruteForceThenSuccessRule(),
        ImpossibleTravelRule(),
        PrivilegeEscalationRule(),
        WebExploitProbeRule(),
        IOCMatchRule(),
        DataExfiltrationRule(),
    ]


class BruteForceThenSuccessRule:
    rule_id = "SF-AUTH-001"
    name = "Brute force followed by success"

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        findings: list[Finding] = []
        by_identity: dict[tuple[str, str], list[Event]] = defaultdict(list)
        for event in events:
            if event.event_type in {"login_failed", "login_success"} and event.user and event.src_ip:
                by_identity[(event.user, event.src_ip)].append(event)

        window = timedelta(minutes=config.thresholds.brute_force_window_minutes)
        for (user, src_ip), identity_events in by_identity.items():
            failures: list[Event] = []
            for event in identity_events:
                if event.event_type == "login_failed":
                    failures.append(event)
                    failures = [item for item in failures if event.timestamp - item.timestamp <= window]
                elif event.event_type == "login_success":
                    recent_failures = [
                        item for item in failures if event.timestamp - item.timestamp <= window
                    ]
                    if len(recent_failures) >= config.thresholds.brute_force_failures:
                        evidence = tuple(
                            Evidence(
                                timestamp=item.timestamp,
                                summary=f"Failed login for {user} from {src_ip}",
                                fields={"source": item.source, "country": item.country},
                            )
                            for item in recent_failures[-5:]
                        ) + (
                            Evidence(
                                timestamp=event.timestamp,
                                summary=f"Successful login for {user} after failures",
                                fields={"source": event.source, "country": event.country},
                            ),
                        )
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                title="Brute force login likely succeeded",
                                severity="high",
                                confidence=88,
                                risk_score=min(100, 70 + len(recent_failures) * 3),
                                description=(
                                    f"{user} had {len(recent_failures)} failed logins from "
                                    f"{src_ip} followed by a success inside {window}."
                                ),
                                recommendation=(
                                    "Reset the account password, revoke active sessions, "
                                    "review MFA status, and block or challenge the source IP."
                                ),
                                mitre=("T1110", "T1078"),
                                entities={"user": user, "src_ip": src_ip},
                                evidence=evidence,
                            )
                        )
                        failures.clear()
        return findings


class ImpossibleTravelRule:
    rule_id = "SF-AUTH-002"
    name = "Impossible travel"

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        findings: list[Finding] = []
        by_user: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.event_type == "login_success" and event.user and event.country:
                by_user[event.user].append(event)

        max_delta = timedelta(minutes=config.thresholds.impossible_travel_minutes)
        for user, user_events in by_user.items():
            ordered = sorted(user_events, key=lambda event: event.timestamp)
            for previous, current in zip(ordered, ordered[1:]):
                if previous.country == current.country:
                    continue
                delta = current.timestamp - previous.timestamp
                if timedelta(seconds=0) <= delta <= max_delta:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Impossible travel login pattern",
                            severity="medium",
                            confidence=74,
                            risk_score=64,
                            description=(
                                f"{user} authenticated from {previous.country} and then "
                                f"{current.country} within {int(delta.total_seconds() // 60)} minutes."
                            ),
                            recommendation=(
                                "Validate with the user, inspect device fingerprints, and require "
                                "step-up authentication for the account."
                            ),
                            mitre=("T1078",),
                            entities={"user": user},
                            evidence=(
                                Evidence(
                                    timestamp=previous.timestamp,
                                    summary=f"Login from {previous.country}",
                                    fields={"src_ip": previous.src_ip},
                                ),
                                Evidence(
                                    timestamp=current.timestamp,
                                    summary=f"Login from {current.country}",
                                    fields={"src_ip": current.src_ip},
                                ),
                            ),
                        )
                    )
        return findings


class PrivilegeEscalationRule:
    rule_id = "SF-CLOUD-001"
    name = "Suspicious privilege escalation"

    ADMIN_TERMS = ("admin", "administrator", "owner", "root", "privileged")

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        findings: list[Finding] = []
        for event in events:
            raw_text = " ".join(str(value).lower() for value in event.raw.values())
            escalates = event.event_type in {
                "role_assigned",
                "policy_attached",
                "group_membership_added",
                "privilege_granted",
            }
            if escalates and any(term in raw_text for term in self.ADMIN_TERMS):
                actor = event.user or str(event.raw.get("actor", "unknown"))
                target = str(event.raw.get("target_user") or event.raw.get("target") or "unknown")
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Administrative privilege granted",
                        severity="high",
                        confidence=81,
                        risk_score=78,
                        description=(
                            f"{actor} granted an administrative permission or role to {target}."
                        ),
                        recommendation=(
                            "Confirm the change ticket, review the actor account, and remove "
                            "the privilege if the change was not approved."
                        ),
                        mitre=("T1098", "T1078"),
                        entities={"actor": actor, "target": target},
                        evidence=(
                            Evidence(
                                timestamp=event.timestamp,
                                summary=f"{event.event_type} event contains administrative role terms",
                                fields={
                                    "source": event.source,
                                    "src_ip": event.src_ip,
                                    "role": event.raw.get("role") or event.raw.get("policy"),
                                },
                            ),
                        ),
                    )
                )
        return findings


class WebExploitProbeRule:
    rule_id = "SF-WEB-001"
    name = "Web exploit probe"

    PATH_PATTERNS = tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"\.\./",
            r"/etc/passwd",
            r"union\s+select",
            r"wp-admin",
            r"phpmyadmin",
            r"%2e%2e",
            r"cmd=",
        )
    )
    BAD_AGENTS = ("sqlmap", "masscan", "nikto", "nuclei", "evilbot")

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        findings: list[Finding] = []
        suspicious_by_ip: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if not event.src_ip:
                continue
            url = event.url or ""
            user_agent = (event.user_agent or "").lower()
            path_hit = any(pattern.search(url) for pattern in self.PATH_PATTERNS)
            agent_hit = any(agent in user_agent for agent in self.BAD_AGENTS)
            if path_hit or agent_hit:
                suspicious_by_ip[event.src_ip].append(event)

        for src_ip, ip_events in suspicious_by_ip.items():
            sample = ip_events[:6]
            severity = "medium" if len(ip_events) < 5 else "high"
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Web exploit probing observed",
                    severity=severity,
                    confidence=85,
                    risk_score=min(95, 50 + len(ip_events) * 7),
                    description=(
                        f"{src_ip} generated {len(ip_events)} suspicious web requests "
                        "matching exploit probe patterns or automated scanner user agents."
                    ),
                    recommendation=(
                        "Review request context, block repeated abusive sources, and verify "
                        "that targeted routes are patched and monitored."
                    ),
                    mitre=("T1595", "T1190"),
                    entities={"src_ip": src_ip},
                    evidence=tuple(
                        Evidence(
                            timestamp=event.timestamp,
                            summary=f"{event.event_type} {event.url or ''}".strip(),
                            fields={"user_agent": event.user_agent, "status": event.status},
                        )
                        for event in sample
                    ),
                )
            )
        return findings


class IOCMatchRule:
    rule_id = "SF-TI-001"
    name = "Indicator of compromise match"

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        grouped: dict[tuple[str, ...], list[Event]] = defaultdict(list)
        grouped_matches: dict[tuple[str, ...], tuple[str, ...]] = {}

        for event in events:
            matches: list[str] = []
            if event.src_ip and event.src_ip.lower() in config.iocs.ips:
                matches.append(f"ip:{event.src_ip}")
            if event.dst_ip and event.dst_ip.lower() in config.iocs.ips:
                matches.append(f"ip:{event.dst_ip}")
            if event.domain and event.domain.lower() in config.iocs.domains:
                matches.append(f"domain:{event.domain}")
            user_agent = (event.user_agent or "").lower()
            for indicator in config.iocs.user_agents:
                if indicator in user_agent:
                    matches.append(f"user_agent:{indicator}")

            if matches:
                normalized_matches = tuple(sorted(set(matches)))
                key = (
                    event.identity,
                    event.src_ip or "",
                    event.dst_ip or "",
                    event.domain or "",
                    *normalized_matches,
                )
                grouped[key].append(event)
                grouped_matches[key] = normalized_matches

        findings: list[Finding] = []
        for key, matched_events in grouped.items():
            identity, src_ip, dst_ip, domain, *_ = key
            matches = grouped_matches[key]
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Threat intelligence indicator matched",
                    severity="high",
                    confidence=90,
                    risk_score=min(92, 76 + len(matched_events) * 2),
                    description=(
                        f"{len(matched_events)} event(s) for {identity} matched configured "
                        f"IOCs: {', '.join(matches)}."
                    ),
                    recommendation=(
                        "Pivot on the indicator across logs, isolate affected assets if "
                        "needed, and document the source and freshness of the IOC."
                    ),
                    mitre=("T1071", "T1105"),
                    entities={
                        "identity": identity,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "domain": domain,
                    },
                    evidence=tuple(
                        Evidence(
                            timestamp=event.timestamp,
                            summary=f"IOC match in {event.source}",
                            fields={"matches": matches, "event_type": event.event_type},
                        )
                        for event in matched_events[:5]
                    ),
                )
            )
        return findings


class DataExfiltrationRule:
    rule_id = "SF-NET-001"
    name = "Potential data exfiltration"

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        findings: list[Finding] = []
        by_identity_domain: dict[tuple[str, str], int] = defaultdict(int)
        evidence_events: dict[tuple[str, str], list[Event]] = defaultdict(list)

        for event in events:
            if event.bytes_out <= 0:
                continue
            identity = event.user or event.host or event.src_ip or "unknown"
            domain = event.domain or event.dst_ip or "unknown"
            key = (identity, domain)
            by_identity_domain[key] += event.bytes_out
            evidence_events[key].append(event)

        for (identity, domain), total_bytes in by_identity_domain.items():
            if total_bytes < config.thresholds.exfiltration_bytes:
                continue
            events_for_key = evidence_events[(identity, domain)]
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Large outbound transfer detected",
                    severity="medium",
                    confidence=69,
                    risk_score=min(90, 55 + total_bytes // config.thresholds.exfiltration_bytes * 10),
                    description=(
                        f"{identity} transferred {total_bytes:,} bytes to {domain}, exceeding "
                        f"the configured threshold of {config.thresholds.exfiltration_bytes:,} bytes."
                    ),
                    recommendation=(
                        "Validate the business reason for the transfer, inspect destination "
                        "reputation, and review nearby authentication and file access events."
                    ),
                    mitre=("T1041",),
                    entities={"identity": identity, "destination": domain},
                    evidence=tuple(
                        Evidence(
                            timestamp=event.timestamp,
                            summary=f"Outbound transfer of {event.bytes_out:,} bytes",
                            fields={"src_ip": event.src_ip, "dst_ip": event.dst_ip, "domain": event.domain},
                        )
                        for event in events_for_key[:5]
                    ),
                )
            )
        return findings
