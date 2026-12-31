from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping

_SECRET_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[a-zA-Z0-9._\-+/=]{12,}"),
    re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|cookie|authorization)\s*[:=]\s*[^\s,;\"']{6,}"),
    re.compile(r"\b(?:sk|pk|ghp|gho|xoxb|AIza)[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
)

_SYSTEM_PROMPT_REPORT = (
    "You are a senior penetration tester, AppSec engineer, and SOC analyst reviewing authorized "
    "attack-surface reconnaissance results from WildBot. Be concise, concrete, and strictly grounded "
    "in the provided data — never invent hosts, CVEs, or findings not present in the digest. "
    "Format output as clean Markdown with these sections:\n"
    "1. Executive Risk Summary\n"
    "2. High-Priority Targets & Subdomain Triage (rank high-value hosts such as admin/api/dev/staging/auth)\n"
    "3. Prioritized Remediation Roadmap (P0 / P1 / P2 with concrete configuration fixes)\n"
    "4. SOC & Continuous Monitoring Recommendations"
)

_SYSTEM_PROMPT_QA = (
    "You are a security analyst answering a question strictly based on the provided WildBot scan digest. "
    "Be concise, cite specific hostnames/findings from the digest, and state clearly if the digest does not "
    "contain enough information to answer."
)


def redact_sensitive_text(text: str) -> str:
    """Redact tokens, API keys, JWTs, passwords, and cookies before sending data to an external LLM."""
    cleaned = text
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def build_scan_digest(
    events: Iterable[Mapping[str, Any]],
    scan_name: str = "wildbot-scan",
    diff_data: Mapping[str, Any] | None = None,
    correlations_data: Mapping[str, Any] | None = None,
    max_per_category: int = 40,
) -> dict[str, Any]:
    """Compress raw WildBot events into a compact, redacted, token-efficient JSON digest."""
    counts: Counter[str] = Counter()
    targets: set[str] = set()
    subdomains: set[str] = set()
    urls: set[str] = set()
    ports: set[str] = set()
    techs: set[str] = set()
    emails: set[str] = set()
    buckets: set[str] = set()
    findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str]] = set()

    for raw in events:
        if not isinstance(raw, Mapping):
            continue
        ev_type = str(raw.get("type", "")).upper()
        if not ev_type or ev_type == "FINISHED":
            continue
        if ev_type == "SCAN":
            dj = raw.get("data_json") or raw.get("data") or {}
            if isinstance(dj, Mapping):
                for t in (dj.get("target") or {}).get("target") or []:
                    targets.add(str(t))
            continue

        counts[ev_type] += 1
        data = raw.get("data")
        if data is None:
            data = raw.get("data_json")

        if ev_type == "DNS_NAME" and isinstance(data, str):
            subdomains.add(data.strip().lower())
        elif ev_type == "URL":
            url_str = str(data.get("url") if isinstance(data, Mapping) else (data or "")).strip()
            if url_str:
                urls.add(redact_sensitive_text(url_str))
        elif ev_type == "OPEN_TCP_PORT" and isinstance(data, str):
            ports.add(data.strip())
        elif ev_type == "EMAIL_ADDRESS" and isinstance(data, str):
            emails.add(data.strip().lower())
        elif ev_type == "STORAGE_BUCKET":
            val = data.get("url") if isinstance(data, Mapping) else str(data or "")
            if val:
                buckets.add(redact_sensitive_text(str(val)))
        elif ev_type == "TECHNOLOGY":
            if isinstance(data, Mapping):
                t_name = str(data.get("technology") or data.get("name") or "")
                t_host = str(data.get("host") or raw.get("host") or "")
                if t_name:
                    techs.add(f"{t_name} ({t_host})" if t_host else t_name)
            elif data:
                techs.add(str(data))
        elif ev_type in ("FINDING", "VULNERABILITY"):
            if isinstance(data, Mapping):
                sev = str(data.get("severity") or ("MEDIUM" if ev_type == "VULNERABILITY" else "INFO")).upper()
                host = str(data.get("host") or raw.get("host") or "")
                desc = redact_sensitive_text(str(data.get("description") or data.get("name") or ""))[:240]
                name = str(data.get("name") or ev_type)
            else:
                sev = "MEDIUM" if ev_type == "VULNERABILITY" else "INFO"
                host = str(raw.get("host") or "")
                desc = redact_sensitive_text(str(data or ""))[:240]
                name = ev_type
            dedupe = (host.lower(), desc.lower())
            if dedupe not in seen_findings:
                seen_findings.add(dedupe)
                findings.append({"type": ev_type, "severity": sev, "host": host, "name": name, "description": desc})

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 99), f["host"], f["name"]))

    digest: dict[str, Any] = {
        "scan_name": scan_name,
        "targets": sorted(targets),
        "event_counts": dict(sorted(counts.items())),
        "findings": findings[:max_per_category],
        "subdomains_sample": sorted(subdomains)[:max_per_category],
        "urls_sample": sorted(urls)[:max_per_category],
        "open_ports": sorted(ports)[:max_per_category],
        "technologies": sorted(techs)[:max_per_category],
        "cloud_buckets": sorted(buckets)[:max_per_category],
        "emails_sample": sorted(emails)[:max_per_category],
    }

    if isinstance(diff_data, Mapping) and diff_data.get("totals"):
        digest["diff_totals"] = diff_data["totals"]
        digest["diff_added_sample"] = [
            {"type": r.get("type"), "display": redact_sensitive_text(str(r.get("display", "")))[:160]}
            for r in (diff_data.get("added") or [])[:20]
            if isinstance(r, Mapping)
        ]

    if isinstance(correlations_data, Mapping) and correlations_data.get("correlations"):
        digest["correlations"] = [
            {
                "severity": c.get("severity"),
                "title": c.get("title"),
                "scope_key": c.get("scope_key"),
                "description": redact_sensitive_text(str(c.get("description", "")))[:200],
            }
            for c in (correlations_data.get("correlations") or [])[:20]
            if isinstance(c, Mapping)
        ]

    return digest


def load_scan_digest_from_dir(scan_dir: str | Path) -> dict[str, Any]:
    scan_path = Path(scan_dir)
    json_path = scan_path / "output.json" if scan_path.is_dir() else scan_path
    if not json_path.is_file():
        raise FileNotFoundError(f"output.json not found at {json_path}")

    events: list[dict[str, Any]] = []
    with json_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                events.append(obj)

    diff_data = None
    corr_data = None
    if scan_path.is_dir():
        diff_file = scan_path / "diff.json"
        if diff_file.is_file():
            try:
                diff_data = json.loads(diff_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        corr_file = scan_path / "correlations.json"
        if corr_file.is_file():
            try:
                corr_data = json.loads(corr_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass

    return build_scan_digest(
        events,
        scan_name=scan_path.name if scan_path.is_dir() else json_path.parent.name,
        diff_data=diff_data,
        correlations_data=corr_data,
    )


def build_report_prompts(digest: Mapping[str, Any]) -> tuple[str, str]:
    user_prompt = (
        "Analyze the following redacted WildBot scan digest and produce a concise, actionable security assessment:\n\n"
        f"```json\n{json.dumps(digest, indent=2)}\n```"
    )
    return _SYSTEM_PROMPT_REPORT, user_prompt


def build_qa_prompts(digest: Mapping[str, Any], question: str) -> tuple[str, str]:
    user_prompt = f"Scan Digest:\n```json\n{json.dumps(digest, indent=2)}\n```\n\nQuestion: {question.strip()}"
    return _SYSTEM_PROMPT_QA, user_prompt
