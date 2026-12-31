from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

import yaml

log = logging.getLogger("wildbot.core.helpers.correlator")

DEFAULT_RULES_DIR = Path(__file__).resolve().parents[2] / "presets" / "correlations"


@dataclass(frozen=True)
class CorrelationRule:
    id: str
    title: str
    severity: str
    description: str
    remediation: str = ""
    group_by: str = "host"  # "host" or "domain"
    match_all_types: tuple[str, ...] = ()
    match_any_tags: tuple[str, ...] = ()
    min_events: int = 2


@dataclass
class CorrelatedFinding:
    rule_id: str
    title: str
    severity: str
    scope_key: str
    description: str
    remediation: str
    matched_events: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "scope_key": self.scope_key,
            "description": self.description,
            "remediation": self.remediation,
            "matched_count": len(self.matched_events),
            "matched_events": self.matched_events,
        }


def _extract_domain(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return ""
    parts = cleaned.split(".")
    if len(parts) <= 2:
        return cleaned
    # Handle common two-part TLDs like .co.uk, .com.np, .org.au
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def load_correlation_rules(rules_dir: str | Path | None = None) -> list[CorrelationRule]:
    directory = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
    if not directory.is_dir():
        return []

    rules: list[CorrelationRule] = []
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as exc:
            log.warning(f"Failed to parse correlation rule {path}: {exc}")
            continue
        if not isinstance(raw, Mapping):
            continue
        rule_id = str(raw.get("id") or path.stem).strip()
        title = str(raw.get("title") or rule_id).strip()
        severity = str(raw.get("severity") or "MEDIUM").strip().upper()
        description = str(raw.get("description") or title).strip()
        remediation = str(raw.get("remediation") or "").strip()
        group_by = str(raw.get("group_by") or "host").strip().lower()
        match_all_types = tuple(str(t).strip().upper() for t in (raw.get("match_all_types") or []) if str(t).strip())
        match_any_tags = tuple(str(t).strip().lower() for t in (raw.get("match_any_tags") or []) if str(t).strip())
        min_events = int(raw.get("min_events") or max(1, len(match_all_types)))
        rules.append(
            CorrelationRule(
                id=rule_id,
                title=title,
                severity=severity,
                description=description,
                remediation=remediation,
                group_by=group_by,
                match_all_types=match_all_types,
                match_any_tags=match_any_tags,
                min_events=min_events,
            )
        )
    return rules


def _event_scope_key(event_dict: Mapping[str, Any], group_by: str) -> str:
    host = str(event_dict.get("host") or "").strip().lower()
    if not host:
        data = event_dict.get("data")
        if data is None:
            data = event_dict.get("data_json")
        if isinstance(data, Mapping):
            host = str(data.get("host") or "").strip().lower()
        elif isinstance(data, str) and "@" in data:
            host = data.split("@", 1)[1].strip().lower()
        elif isinstance(data, str):
            host = data.strip().lower()
    if not host:
        return ""
    if group_by == "domain":
        return _extract_domain(host)
    return host


def evaluate_correlations(
    events: Iterable[Mapping[str, Any]],
    rules: Iterable[CorrelationRule] | None = None,
) -> list[CorrelatedFinding]:
    """Evaluate correlation rules against a collection of WildBot event dicts."""
    rule_list = list(rules) if rules is not None else load_correlation_rules()
    if not rule_list:
        return []

    event_list = [
        dict(e)
        for e in events
        if isinstance(e, Mapping) and str(e.get("type", "")).upper() not in ("SCAN", "FINISHED")
    ]
    findings: list[CorrelatedFinding] = []

    for rule in rule_list:
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ev in event_list:
            key = _event_scope_key(ev, rule.group_by)
            if key:
                grouped[key].append(ev)

        for scope_key in sorted(grouped):
            bucket = grouped[scope_key]
            present_types = {str(e.get("type", "")).upper() for e in bucket}
            if rule.match_all_types and not set(rule.match_all_types).issubset(present_types):
                continue

            present_tags = {str(t).lower() for e in bucket for t in (e.get("tags") or [])}
            if rule.match_any_tags and not (set(rule.match_any_tags) & present_tags):
                continue

            relevant = [
                {
                    "type": str(e.get("type", "")).upper(),
                    "data": e.get("data") if e.get("data") is not None else e.get("data_json"),
                    "host": str(e.get("host") or ""),
                    "module": str(e.get("module") or ""),
                    "tags": sorted(str(t) for t in (e.get("tags") or [])),
                }
                for e in bucket
                if not rule.match_all_types or str(e.get("type", "")).upper() in rule.match_all_types
            ]
            if len(relevant) < rule.min_events:
                continue

            findings.append(
                CorrelatedFinding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    scope_key=scope_key,
                    description=rule.description.replace("{scope}", scope_key),
                    remediation=rule.remediation,
                    matched_events=relevant[:25],
                )
            )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 99), f.rule_id, f.scope_key))
    return findings


def correlations_to_json(findings: Iterable[CorrelatedFinding], scan_name: str = "") -> str:
    items = [f.to_dict() for f in findings]
    return json.dumps(
        {
            "scan": scan_name,
            "total": len(items),
            "correlations": items,
        },
        indent=2,
        default=str,
    )


def correlations_to_markdown(findings: Iterable[CorrelatedFinding], scan_name: str = "") -> str:
    items = list(findings)
    lines = ["# WildBot Correlated Security Findings", ""]
    if scan_name:
        lines.append(f"- **Scan:** `{scan_name}`")
    lines.append(f"- **Correlated alerts:** {len(items)}")
    lines.append("")
    if not items:
        lines.append("_No correlated high-risk patterns detected._")
        return "\n".join(lines) + "\n"

    for item in items:
        lines.append(f"## [{item.severity}] {item.title} — `{item.scope_key}`")
        lines.append("")
        lines.append(f"- **Rule:** `{item.rule_id}`")
        lines.append(f"- **Summary:** {item.description}")
        if item.remediation:
            lines.append(f"- **Remediation:** {item.remediation}")
        lines.append(f"- **Evidence ({len(item.matched_events)} events):**")
        for ev in item.matched_events[:10]:
            lines.append(f"  - `[{ev['type']}]` `{ev['data']}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
