from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

log = logging.getLogger("wildbot.core.helpers.scan_diff")

DEFAULT_DIFF_EVENT_TYPES: tuple[str, ...] = (
    "DNS_NAME",
    "IP_ADDRESS",
    "OPEN_TCP_PORT",
    "URL",
    "TECHNOLOGY",
    "FINDING",
    "VULNERABILITY",
    "STORAGE_BUCKET",
    "EMAIL_ADDRESS",
    "SOCIAL",
    "CODE_REPOSITORY",
    "WAF",
)

IGNORED_EVENT_TYPES: frozenset[str] = frozenset({"SCAN", "FINISHED"})

_CASE_INSENSITIVE_STR_TYPES: frozenset[str] = frozenset(
    {
        "DNS_NAME",
        "DNS_NAME_UNRESOLVED",
        "EMAIL_ADDRESS",
        "IP_ADDRESS",
        "OPEN_TCP_PORT",
    }
)


@dataclass(frozen=True)
class DiffRecord:
    """Normalized, comparable representation of a single WildBot event."""

    event_type: str
    key: str
    display: str
    data: Any
    tags: tuple[str, ...] = ()
    module: str = ""
    host: str = ""
    scope_distance: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.event_type,
            "key": self.key,
            "display": self.display,
            "data": self.data,
            "tags": list(self.tags),
            "module": self.module,
            "host": self.host,
            "scope_distance": self.scope_distance,
        }


@dataclass(frozen=True)
class ChangedRecord:
    """Represents an asset present in both scans whose tags changed."""

    event_type: str
    key: str
    display: str
    baseline_tags: tuple[str, ...]
    current_tags: tuple[str, ...]
    added_tags: tuple[str, ...]
    removed_tags: tuple[str, ...]
    record: DiffRecord

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.event_type,
            "key": self.key,
            "display": self.display,
            "data": self.record.data,
            "baseline_tags": list(self.baseline_tags),
            "current_tags": list(self.current_tags),
            "added_tags": list(self.added_tags),
            "removed_tags": list(self.removed_tags),
            "module": self.record.module,
            "host": self.record.host,
        }


@dataclass
class ScanDiff:
    """Structured diff between a baseline scan and a current scan."""

    baseline_label: str = ""
    current_label: str = ""
    added: list[DiffRecord] = field(default_factory=list)
    removed: list[DiffRecord] = field(default_factory=list)
    changed: list[ChangedRecord] = field(default_factory=list)
    unchanged_count: int = 0
    summary_by_type: dict[str, dict[str, int]] = field(default_factory=dict)

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    def one_line_summary(self) -> str:
        if not self.has_changes:
            return "No attack surface changes detected"
        parts: list[str] = []
        for event_type in sorted(self.summary_by_type):
            counts = self.summary_by_type[event_type]
            deltas: list[str] = []
            if counts["added"]:
                deltas.append(f"+{counts['added']}")
            if counts["removed"]:
                deltas.append(f"-{counts['removed']}")
            if counts["changed"]:
                deltas.append(f"~{counts['changed']}")
            if deltas:
                parts.append(f"{'/'.join(deltas)} {event_type}")
        return ", ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline": self.baseline_label,
            "current": self.current_label,
            "has_changes": self.has_changes,
            "totals": {
                "added": len(self.added),
                "removed": len(self.removed),
                "changed": len(self.changed),
                "unchanged": self.unchanged_count,
            },
            "summary_by_type": self.summary_by_type,
            "added": [r.to_dict() for r in self.added],
            "removed": [r.to_dict() for r in self.removed],
            "changed": [c.to_dict() for c in self.changed],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    def to_markdown(self) -> str:
        lines: list[str] = ["# WildBot Attack Surface Diff", ""]
        if self.baseline_label or self.current_label:
            lines.append(f"- **Baseline:** `{self.baseline_label or 'none'}`")
            lines.append(f"- **Current:** `{self.current_label or 'current'}`")
        lines.append(
            f"- **Summary:** +{len(self.added)} added, -{len(self.removed)} removed, "
            f"~{len(self.changed)} changed, {self.unchanged_count} unchanged"
        )
        lines.append("")

        if not self.has_changes:
            lines.append("_No attack surface changes detected._")
            return "\n".join(lines) + "\n"

        if self.summary_by_type:
            lines.extend(
                [
                    "## Summary by Event Type",
                    "",
                    "| Event Type | Added | Removed | Changed | Unchanged |",
                    "| --- | ---: | ---: | ---: | ---: |",
                ]
            )
            for et in sorted(self.summary_by_type):
                c = self.summary_by_type[et]
                lines.append(f"| `{et}` | {c['added']} | {c['removed']} | {c['changed']} | {c['unchanged']} |")
            lines.append("")

        if self.added:
            lines.extend(["## Added", ""])
            by_type = _group_by_type(self.added)
            for et in sorted(by_type):
                lines.append(f"### {et} (+{len(by_type[et])})")
                for rec in by_type[et]:
                    tag_str = f" `[{', '.join(rec.tags)}]`" if rec.tags else ""
                    lines.append(f"- `{rec.display}`{tag_str}")
                lines.append("")

        if self.removed:
            lines.extend(["## Removed", ""])
            by_type = _group_by_type(self.removed)
            for et in sorted(by_type):
                lines.append(f"### {et} (-{len(by_type[et])})")
                for rec in by_type[et]:
                    tag_str = f" `[{', '.join(rec.tags)}]`" if rec.tags else ""
                    lines.append(f"- `{rec.display}`{tag_str}")
                lines.append("")

        if self.changed:
            lines.extend(["## Changed", ""])
            for ch in self.changed:
                delta_parts: list[str] = []
                if ch.added_tags:
                    delta_parts.append("+" + ", +".join(ch.added_tags))
                if ch.removed_tags:
                    delta_parts.append("-" + ", -".join(ch.removed_tags))
                lines.append(f"- `[{ch.event_type}]` `{ch.display}` ({', '.join(delta_parts)})")
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"

    def to_text(self) -> str:
        lines: list[str] = []
        if self.baseline_label or self.current_label:
            lines.append(f"Baseline: {self.baseline_label}")
            lines.append(f"Current:  {self.current_label}")
        lines.append(
            f"Totals:   +{len(self.added)} added, -{len(self.removed)} removed, "
            f"~{len(self.changed)} changed, {self.unchanged_count} unchanged"
        )
        if not self.has_changes:
            lines.append("\nNo attack surface changes detected.")
            return "\n".join(lines)

        if self.added:
            lines.append("\nAdded:")
            for rec in self.added:
                tag_str = f" ({', '.join(rec.tags)})" if rec.tags else ""
                lines.append(f"  + [{rec.event_type}] {rec.display}{tag_str}")

        if self.removed:
            lines.append("\nRemoved:")
            for rec in self.removed:
                tag_str = f" ({', '.join(rec.tags)})" if rec.tags else ""
                lines.append(f"  - [{rec.event_type}] {rec.display}{tag_str}")

        if self.changed:
            lines.append("\nChanged:")
            for ch in self.changed:
                deltas: list[str] = []
                if ch.added_tags:
                    deltas.append("+" + ", +".join(ch.added_tags))
                if ch.removed_tags:
                    deltas.append("-" + ", -".join(ch.removed_tags))
                lines.append(f"  ~ [{ch.event_type}] {ch.display} ({', '.join(deltas)})")

        return "\n".join(lines)


def _group_by_type(records: Iterable[DiffRecord]) -> dict[str, list[DiffRecord]]:
    grouped: dict[str, list[DiffRecord]] = defaultdict(list)
    for rec in records:
        grouped[rec.event_type].append(rec)
    return grouped


def _canonical_key(event_type: str, data: Any) -> str:
    if isinstance(data, str):
        cleaned = data.strip()
        if event_type in _CASE_INSENSITIVE_STR_TYPES:
            return cleaned.lower()
        return cleaned
    if isinstance(data, (dict, list)):
        return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    return str(data).strip()


def _display_value(raw: Mapping[str, Any], data: Any) -> str:
    if isinstance(data, str):
        return data.strip()
    data_human = raw.get("data_human")
    if isinstance(data_human, str) and data_human.strip():
        return data_human.strip()
    if isinstance(data, Mapping):
        ev_type = str(raw.get("type", "")).upper()
        if ev_type == "URL" and data.get("url"):
            title = str(data.get("http_title") or "").strip()
            return f"{data['url']} ({title})" if title else str(data["url"])
        if ev_type == "TECHNOLOGY" and data.get("technology"):
            host = str(data.get("host") or raw.get("host") or "")
            return f"{data['technology']} ({host})" if host else str(data["technology"])
        if ev_type in ("FINDING", "VULNERABILITY"):
            sev = str(data.get("severity") or "").upper()
            name = str(data.get("name") or "")
            desc = str(data.get("description") or "")
            prefix = f"[{sev}] " if sev else ""
            if name and desc and name.lower() not in desc.lower():
                return f"{prefix}{name}: {desc}"
            return f"{prefix}{desc or name}"
        if ev_type == "STORAGE_BUCKET" and data.get("url"):
            return str(data["url"])
        parts = [f"{k}={v}" for k, v in sorted(data.items()) if v not in (None, "", [])]
        return ", ".join(parts) if parts else json.dumps(data, sort_keys=True, default=str)
    return str(data)


def normalize_event(event_or_dict: Any) -> DiffRecord | None:
    """Convert a WildBot BaseEvent or NDJSON dict into a normalized DiffRecord."""
    if hasattr(event_or_dict, "json") and callable(event_or_dict.json):
        raw: Mapping[str, Any] = event_or_dict.json()
    elif isinstance(event_or_dict, Mapping):
        raw = event_or_dict
    else:
        return None

    event_type = str(raw.get("type", "")).strip().upper()
    if not event_type or event_type in IGNORED_EVENT_TYPES:
        return None

    # WildBot NDJSON stores string events in "data" and dict events (URL, FINDING, TECHNOLOGY, etc.) in "data_json"
    data = raw.get("data")
    if data is None:
        data = raw.get("data_json")
    if data is None:
        return None

    key = _canonical_key(event_type, data)
    display = _display_value(raw, data)
    raw_tags = raw.get("tags") or []
    tags = tuple(sorted({str(t).strip() for t in raw_tags if str(t).strip()}))
    module = str(raw.get("module") or "")
    host = str(raw.get("host") or "")
    scope_distance = raw.get("scope_distance")
    if not isinstance(scope_distance, int):
        scope_distance = None

    return DiffRecord(
        event_type=event_type,
        key=key,
        display=display,
        data=data,
        tags=tags,
        module=module,
        host=host,
        scope_distance=scope_distance,
    )


def _merge_record(existing: DiffRecord, incoming: DiffRecord) -> DiffRecord:
    merged_tags = tuple(sorted(set(existing.tags) | set(incoming.tags)))
    return DiffRecord(
        event_type=existing.event_type,
        key=existing.key,
        display=existing.display or incoming.display,
        data=existing.data,
        tags=merged_tags,
        module=existing.module or incoming.module,
        host=existing.host or incoming.host,
        scope_distance=existing.scope_distance if existing.scope_distance is not None else incoming.scope_distance,
    )


def _allowed_types(event_types: Iterable[str] | None) -> set[str] | None:
    if event_types is None:
        return None
    normalized = {str(t).strip().upper() for t in event_types if str(t).strip()}
    if not normalized or "*" in normalized:
        return None
    return normalized


def collect_records(
    events: Iterable[Any],
    event_types: Iterable[str] | None = None,
) -> dict[tuple[str, str], DiffRecord]:
    """Normalize and deduplicate an iterable of events or event dicts."""
    allowed = _allowed_types(event_types)
    records: dict[tuple[str, str], DiffRecord] = {}
    for item in events:
        rec = item if isinstance(item, DiffRecord) else normalize_event(item)
        if rec is None:
            continue
        if allowed is not None and rec.event_type not in allowed:
            continue
        rec_id = (rec.event_type, rec.key)
        if rec_id in records:
            records[rec_id] = _merge_record(records[rec_id], rec)
        else:
            records[rec_id] = rec
    return records


def resolve_scan_json(path_or_dir: str | Path) -> Path:
    """Resolve either a scan output directory or a direct NDJSON file path."""
    path = Path(path_or_dir).expanduser()
    if path.is_dir():
        return path / "output.json"
    return path


def load_events_from_ndjson(
    path_or_dir: str | Path,
    event_types: Iterable[str] | None = None,
) -> dict[tuple[str, str], DiffRecord]:
    """Load and normalize events from a WildBot output.json NDJSON file."""
    json_path = resolve_scan_json(path_or_dir)
    if not json_path.is_file():
        raise FileNotFoundError(f"Scan JSON file not found: {json_path}")

    parsed: list[dict[str, Any]] = []
    with json_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line_no, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                log.warning(f"Skipping invalid JSON on line {line_no} of {json_path}: {exc}")
                continue
            if isinstance(obj, dict):
                parsed.append(obj)
    return collect_records(parsed, event_types=event_types)


def extract_scan_targets(path_or_dir: str | Path) -> tuple[str, ...]:
    """Extract normalized target strings from the SCAN event of a saved output.json."""
    json_path = resolve_scan_json(path_or_dir)
    if not json_path.is_file():
        return ()
    with json_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and obj.get("type") == "SCAN":
                data_json = obj.get("data_json") or obj.get("data") or {}
                if isinstance(data_json, dict):
                    target = data_json.get("target") or {}
                    if isinstance(target, dict):
                        targets = target.get("target") or target.get("seeds") or []
                        if isinstance(targets, list):
                            return tuple(sorted(str(t).strip().lower() for t in targets if str(t).strip()))
    return ()


def find_latest_baseline(
    scans_dir: str | Path,
    current_scan_dir: str | Path | None = None,
    targets: Iterable[str] | None = None,
) -> Path | None:
    """
    Find the most recent prior scan's output.json in `scans_dir`.

    If `targets` is provided, only scans matching those targets are considered
    (falling back to directory prefix matching when SCAN target metadata is absent).
    """
    root = Path(scans_dir).expanduser()
    if not root.is_dir():
        return None

    current_resolved = Path(current_scan_dir).expanduser().resolve() if current_scan_dir else None
    wanted_targets = tuple(sorted({str(t).strip().lower() for t in (targets or []) if str(t).strip()}))

    candidates: list[tuple[float, Path]] = []
    for entry in root.iterdir():
        if not entry.is_dir():
            continue
        if current_resolved is not None and entry.resolve() == current_resolved:
            continue
        json_file = entry / "output.json"
        if not json_file.is_file():
            continue
        if wanted_targets:
            scan_targets = extract_scan_targets(json_file)
            if scan_targets:
                if scan_targets != wanted_targets:
                    continue
            else:
                # Fallback: match directory name prefix against first target
                first_slug = wanted_targets[0].replace("://", "_").replace("/", "_")
                if not entry.name.lower().startswith(first_slug):
                    continue
        try:
            mtime = json_file.stat().st_mtime
        except OSError:
            continue
        candidates.append((mtime, json_file))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def compute_scan_diff(
    baseline: Mapping[tuple[str, str], DiffRecord],
    current: Mapping[tuple[str, str], DiffRecord],
    baseline_label: str = "",
    current_label: str = "",
) -> ScanDiff:
    """Compare two normalized event maps and return a structured ScanDiff."""
    added: list[DiffRecord] = []
    removed: list[DiffRecord] = []
    changed: list[ChangedRecord] = []
    unchanged_count = 0

    summary: dict[str, dict[str, int]] = defaultdict(lambda: {"added": 0, "removed": 0, "changed": 0, "unchanged": 0})

    all_keys = sorted(set(baseline.keys()) | set(current.keys()))
    for rec_id in all_keys:
        in_base = rec_id in baseline
        in_curr = rec_id in current
        event_type = rec_id[0]

        if in_curr and not in_base:
            rec = current[rec_id]
            added.append(rec)
            summary[event_type]["added"] += 1
        elif in_base and not in_curr:
            rec = baseline[rec_id]
            removed.append(rec)
            summary[event_type]["removed"] += 1
        else:
            base_rec = baseline[rec_id]
            curr_rec = current[rec_id]
            if base_rec.tags != curr_rec.tags:
                base_set = set(base_rec.tags)
                curr_set = set(curr_rec.tags)
                changed.append(
                    ChangedRecord(
                        event_type=event_type,
                        key=curr_rec.key,
                        display=curr_rec.display,
                        baseline_tags=base_rec.tags,
                        current_tags=curr_rec.tags,
                        added_tags=tuple(sorted(curr_set - base_set)),
                        removed_tags=tuple(sorted(base_set - curr_set)),
                        record=curr_rec,
                    )
                )
                summary[event_type]["changed"] += 1
            else:
                unchanged_count += 1
                summary[event_type]["unchanged"] += 1

    return ScanDiff(
        baseline_label=baseline_label,
        current_label=current_label,
        added=added,
        removed=removed,
        changed=changed,
        unchanged_count=unchanged_count,
        summary_by_type=dict(sorted(summary.items())),
    )
