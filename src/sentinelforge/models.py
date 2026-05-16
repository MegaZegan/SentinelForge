from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def parse_timestamp(value: Any) -> datetime:
    """Parse common timestamp strings into timezone-aware UTC datetimes."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        parsed = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str):
        cleaned = value.strip()
        if cleaned.endswith("Z"):
            cleaned = f"{cleaned[:-1]}+00:00"
        parsed = datetime.fromisoformat(cleaned)
    else:
        raise ValueError(f"Unsupported timestamp value: {value!r}")

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    source: str
    event_type: str
    raw: dict[str, Any]
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    country: str | None = None
    host: str | None = None
    url: str | None = None
    domain: str | None = None
    user_agent: str | None = None
    status: str | None = None
    bytes_out: int = 0

    @property
    def identity(self) -> str:
        return self.user or self.src_ip or self.host or "unknown"


@dataclass(frozen=True)
class Evidence:
    timestamp: datetime
    summary: str
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: int
    risk_score: int
    description: str
    recommendation: str
    mitre: tuple[str, ...]
    entities: dict[str, str]
    evidence: tuple[Evidence, ...]

    def sort_key(self) -> tuple[int, int, str]:
        severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        return (severity_rank.get(self.severity, 0), self.risk_score, self.title)
