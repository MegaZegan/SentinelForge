from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]


@dataclass(frozen=True)
class Thresholds:
    brute_force_failures: int = 5
    brute_force_window_minutes: int = 10
    impossible_travel_minutes: int = 45
    exfiltration_bytes: int = 50_000_000


@dataclass(frozen=True)
class IOCSet:
    ips: frozenset[str] = field(default_factory=frozenset)
    domains: frozenset[str] = field(default_factory=frozenset)
    user_agents: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class Config:
    thresholds: Thresholds = field(default_factory=Thresholds)
    iocs: IOCSet = field(default_factory=IOCSet)


def load_config(path: str | Path | None) -> Config:
    if path is None:
        return Config()

    with Path(path).open("rb") as handle:
        data = tomllib.load(handle)

    thresholds_data: dict[str, Any] = data.get("thresholds", {})
    ioc_data: dict[str, Any] = data.get("iocs", {})

    thresholds = Thresholds(
        brute_force_failures=int(
            thresholds_data.get("brute_force_failures", Thresholds.brute_force_failures)
        ),
        brute_force_window_minutes=int(
            thresholds_data.get(
                "brute_force_window_minutes", Thresholds.brute_force_window_minutes
            )
        ),
        impossible_travel_minutes=int(
            thresholds_data.get(
                "impossible_travel_minutes", Thresholds.impossible_travel_minutes
            )
        ),
        exfiltration_bytes=int(
            thresholds_data.get("exfiltration_bytes", Thresholds.exfiltration_bytes)
        ),
    )
    iocs = IOCSet(
        ips=frozenset(str(item).lower() for item in ioc_data.get("ips", [])),
        domains=frozenset(str(item).lower() for item in ioc_data.get("domains", [])),
        user_agents=frozenset(str(item).lower() for item in ioc_data.get("user_agents", [])),
    )
    return Config(thresholds=thresholds, iocs=iocs)
