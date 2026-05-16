from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Iterable

from .models import Event, parse_timestamp

FIELD_ALIASES = {
    "timestamp": ("timestamp", "time", "@timestamp", "event_time"),
    "source": ("source", "log_type", "dataset", "service"),
    "event_type": ("event_type", "action", "event", "event_name"),
    "user": ("user", "username", "actor", "principal"),
    "src_ip": ("src_ip", "source_ip", "client_ip", "ip"),
    "dst_ip": ("dst_ip", "destination_ip", "server_ip"),
    "country": ("country", "geo_country", "src_country"),
    "host": ("host", "hostname", "device_name"),
    "url": ("url", "path", "request_uri"),
    "domain": ("domain", "fqdn", "host_domain"),
    "user_agent": ("user_agent", "ua", "http_user_agent"),
    "status": ("status", "outcome", "result"),
    "bytes_out": ("bytes_out", "sent_bytes", "egress_bytes"),
}


def _first(record: dict[str, Any], names: Iterable[str], default: Any = None) -> Any:
    for name in names:
        if name in record and record[name] not in ("", None):
            return record[name]
    return default


def normalize_record(record: dict[str, Any], fallback_source: str) -> Event:
    timestamp = parse_timestamp(_first(record, FIELD_ALIASES["timestamp"]))
    bytes_out = _first(record, FIELD_ALIASES["bytes_out"], 0)
    try:
        bytes_out_int = int(bytes_out)
    except (TypeError, ValueError):
        bytes_out_int = 0

    return Event(
        timestamp=timestamp,
        source=str(_first(record, FIELD_ALIASES["source"], fallback_source)),
        event_type=str(_first(record, FIELD_ALIASES["event_type"], "unknown")).lower(),
        raw=record,
        user=_string_or_none(_first(record, FIELD_ALIASES["user"])),
        src_ip=_string_or_none(_first(record, FIELD_ALIASES["src_ip"])),
        dst_ip=_string_or_none(_first(record, FIELD_ALIASES["dst_ip"])),
        country=_string_or_none(_first(record, FIELD_ALIASES["country"])),
        host=_string_or_none(_first(record, FIELD_ALIASES["host"])),
        url=_string_or_none(_first(record, FIELD_ALIASES["url"])),
        domain=_string_or_none(_first(record, FIELD_ALIASES["domain"])),
        user_agent=_string_or_none(_first(record, FIELD_ALIASES["user_agent"])),
        status=_string_or_none(_first(record, FIELD_ALIASES["status"])),
        bytes_out=bytes_out_int,
    )


def load_events(paths: Iterable[str | Path]) -> list[Event]:
    events: list[Event] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            child_paths = sorted(
                child for child in path.rglob("*") if child.suffix.lower() in {".jsonl", ".csv"}
            )
            events.extend(load_events(child_paths))
        elif path.suffix.lower() == ".jsonl":
            events.extend(_load_jsonl(path))
        elif path.suffix.lower() == ".csv":
            events.extend(_load_csv(path))
        else:
            raise ValueError(f"Unsupported input file: {path}")
    return sorted(events, key=lambda event: event.timestamp)


def _load_jsonl(path: Path) -> list[Event]:
    events: list[Event] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in {path}:{line_number}: {exc}") from exc
            events.append(normalize_record(record, path.stem))
    return events


def _load_csv(path: Path) -> list[Event]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return [normalize_record(dict(record), path.stem) for record in csv.DictReader(handle)]


def _string_or_none(value: Any) -> str | None:
    if value in ("", None):
        return None
    return str(value)
