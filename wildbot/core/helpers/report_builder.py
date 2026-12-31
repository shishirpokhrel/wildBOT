from __future__ import annotations

import datetime as dt
import html
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_WEIGHTS = {
    "CRITICAL": 25.0,
    "HIGH": 12.0,
    "MEDIUM": 5.0,
    "LOW": 2.0,
    "INFO": 0.5,
}


def _raw_data(event_dict: Mapping[str, Any]) -> Any:
    data = event_dict.get("data")
    return data if data is not None else event_dict.get("data_json")


def _extract_severity(event_dict: Mapping[str, Any]) -> str:
    ev_type = str(event_dict.get("type", "")).upper()
    data = _raw_data(event_dict)
    if isinstance(data, Mapping):
        sev = str(data.get("severity", "")).strip().upper()
        if sev in SEVERITY_WEIGHTS:
            return sev
    tags = [str(t).lower() for t in (event_dict.get("tags") or [])]
    for sev in SEVERITY_ORDER:
        if sev.lower() in tags or f"severity-{sev.lower()}" in tags:
            return sev
    if ev_type == "VULNERABILITY":
        return "MEDIUM"
    if ev_type == "FINDING":
        return "INFO"
    return ""


def compute_risk_score(severity_counts: Mapping[str, int]) -> tuple[int, str]:
    raw = sum(severity_counts.get(sev, 0) * weight for sev, weight in SEVERITY_WEIGHTS.items())
    score = min(100, int(round(raw)))
    if score >= 75 or severity_counts.get("CRITICAL", 0) > 0:
        rating = "CRITICAL"
    elif score >= 45 or severity_counts.get("HIGH", 0) > 0:
        rating = "HIGH"
    elif score >= 20 or severity_counts.get("MEDIUM", 0) > 0:
        rating = "MEDIUM"
    elif score > 0:
        rating = "LOW"
    else:
        rating = "MINIMAL"
    return score, rating


def _stringify_data(event_dict: Mapping[str, Any]) -> str:
    data = _raw_data(event_dict)
    if isinstance(data, str):
        return data
    human = event_dict.get("data_human")
    if isinstance(human, str) and human.strip():
        return human
    if isinstance(data, Mapping):
        ev_type = str(event_dict.get("type", "")).upper()
        if ev_type == "URL" and data.get("url"):
            title = str(data.get("http_title") or "").strip()
            return f"{data['url']} — {title}" if title else str(data["url"])
        for key in ("description", "url", "technology", "name", "host"):
            if data.get(key):
                parts = []
                if data.get("host"):
                    parts.append(str(data["host"]))
                if data.get("technology"):
                    parts.append(str(data["technology"]))
                if data.get("description"):
                    parts.append(str(data["description"]))
                elif data.get("url"):
                    parts.append(str(data["url"]))
                if parts:
                    return " — ".join(dict.fromkeys(parts))
        return json.dumps(data, sort_keys=True, default=str)
    return str(data)


def _safe_json_for_script(obj: Any) -> str:
    # Prevent </script> injection inside inline <script> blocks
    return json.dumps(obj, default=str).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def build_html_report(
    events: Iterable[Mapping[str, Any]],
    scan_name: str = "wildbot-scan",
    targets: Iterable[str] | None = None,
    diff_data: Mapping[str, Any] | None = None,
) -> str:
    """Build a self-contained, offline interactive HTML pentest & executive report."""
    normalized_events: list[dict[str, Any]] = []
    type_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    discovered_targets: set[str] = {str(t) for t in (targets or []) if str(t).strip()}

    added_keys: set[tuple[str, str]] = set()
    if isinstance(diff_data, Mapping):
        for rec in diff_data.get("added") or []:
            if isinstance(rec, Mapping):
                added_keys.add((str(rec.get("type", "")).upper(), str(rec.get("key", "")).lower()))

    seen: set[tuple[str, str]] = set()
    for raw in events:
        if not isinstance(raw, Mapping):
            continue
        ev_type = str(raw.get("type", "")).upper()
        if not ev_type or ev_type == "FINISHED":
            continue
        if ev_type == "SCAN":
            data_json = raw.get("data_json") or raw.get("data") or {}
            if isinstance(data_json, Mapping):
                t = (data_json.get("target") or {}).get("target") or []
                for item in t:
                    discovered_targets.add(str(item))
            continue

        display = _stringify_data(raw)
        dedupe_key = (ev_type, display.lower())
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        sev = _extract_severity(raw)
        if sev:
            severity_counts[sev] += 1
        type_counts[ev_type] += 1

        data = _raw_data(raw)
        url_val = ""
        desc_val = display
        if isinstance(data, Mapping):
            url_val = str(data.get("url") or "")
            if data.get("description"):
                desc_val = str(data["description"])

        is_new = (ev_type, display.lower()) in added_keys
        normalized_events.append(
            {
                "type": ev_type,
                "display": display,
                "description": desc_val,
                "host": str(raw.get("host") or ""),
                "url": url_val,
                "severity": sev,
                "module": str(raw.get("module") or ""),
                "tags": sorted(str(t) for t in (raw.get("tags") or [])),
                "discovery_context": str(raw.get("discovery_context") or ""),
                "is_new": is_new,
            }
        )

    risk_score, risk_rating = compute_risk_score(severity_counts)
    generated_at = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target_list = sorted(discovered_targets)

    # Group findings/vulns first by severity
    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    normalized_events.sort(
        key=lambda e: (
            0 if e["type"] in ("VULNERABILITY", "FINDING") else 1,
            sev_rank.get(e["severity"], 99),
            e["type"],
            e["display"].lower(),
        )
    )

    payload = {
        "scan_name": scan_name,
        "generated_at": generated_at,
        "targets": target_list,
        "risk_score": risk_score,
        "risk_rating": risk_rating,
        "severity_counts": {s: severity_counts.get(s, 0) for s in SEVERITY_ORDER},
        "type_counts": dict(sorted(type_counts.items())),
        "total_events": len(normalized_events),
        "diff_totals": (diff_data.get("totals") if isinstance(diff_data, Mapping) else None),
        "events": normalized_events,
    }

    esc_scan = html.escape(scan_name)
    esc_targets = html.escape(", ".join(target_list) if target_list else "N/A")
    data_blob = _safe_json_for_script(payload)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>WildBot Security Report — {esc_scan}</title>
<style>
  :root {{
    --bg: #0f172a; --panel: #1e293b; --panel-2: #162033; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #f97316;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #38bdf8; --info: #94a3b8; --ok: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  header {{ background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%); border-bottom: 1px solid var(--border); padding: 24px 32px; }}
  header h1 {{ margin: 0 0 6px; font-size: 22px; color: #fff; }}
  header .meta {{ color: var(--muted); font-size: 13px; display: flex; flex-wrap: wrap; gap: 18px; }}
  main {{ max-width: 1360px; margin: 0 auto; padding: 24px 32px 64px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }}
  .card .label {{ font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }}
  .card .value {{ font-size: 28px; font-weight: 700; margin-top: 4px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: .04em; }}
  .sev-CRITICAL {{ background: rgba(239,68,68,.18); color: var(--crit); border: 1px solid rgba(239,68,68,.4); }}
  .sev-HIGH {{ background: rgba(249,115,22,.18); color: var(--high); border: 1px solid rgba(249,115,22,.4); }}
  .sev-MEDIUM {{ background: rgba(234,179,8,.18); color: var(--med); border: 1px solid rgba(234,179,8,.4); }}
  .sev-LOW {{ background: rgba(56,189,248,.18); color: var(--low); border: 1px solid rgba(56,189,248,.4); }}
  .sev-INFO, .sev-MINIMAL {{ background: rgba(148,163,184,.16); color: var(--info); border: 1px solid rgba(148,163,184,.35); }}
  .badge-new {{ background: rgba(34,197,94,.2); color: var(--ok); border: 1px solid rgba(34,197,94,.45); margin-left: 6px; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 16px; }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }}
  .tab {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 7px 14px; border-radius: 8px; cursor: pointer; font-size: 13px; }}
  .tab.active {{ background: var(--accent); color: #0f172a; border-color: var(--accent); font-weight: 700; }}
  input[type="search"], select {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  input[type="search"] {{ flex: 1; min-width: 240px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--panel); border-radius: 10px; overflow: hidden; border: 1px solid var(--border); }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); font-size: 13px; vertical-align: top; }}
  th {{ background: var(--panel-2); color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .05em; }}
  tr:hover td {{ background: rgba(255,255,255,.02); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }}
  .tags {{ display: flex; flex-wrap: wrap; gap: 4px; }}
  .tag {{ background: #0f172a; border: 1px solid var(--border); color: var(--muted); font-size: 11px; padding: 1px 6px; border-radius: 6px; }}
  .empty {{ padding: 32px; text-align: center; color: var(--muted); }}
  .ctx {{ color: var(--muted); font-size: 11px; margin-top: 4px; }}
</style>
</head>
<body>
<header>
  <h1>WildBot Security &amp; Attack Surface Report</h1>
  <div class="meta">
    <span><strong>Scan:</strong> {esc_scan}</span>
    <span><strong>Targets:</strong> {esc_targets}</span>
    <span><strong>Generated:</strong> {html.escape(generated_at)}</span>
  </div>
</header>
<main>
  <section class="cards" id="summary-cards"></section>
  <div class="tabs" id="tabs"></div>
  <div class="controls">
    <input type="search" id="search" placeholder="Search host, URL, technology, finding, tag, module..." />
    <select id="severity-filter">
      <option value="">All Severities</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="LOW">LOW</option>
      <option value="INFO">INFO</option>
    </select>
    <span id="row-count" style="color:var(--muted);font-size:13px;"></span>
  </div>
  <table>
    <thead>
      <tr>
        <th style="width:140px;">Type</th>
        <th style="width:105px;">Severity</th>
        <th>Asset / Finding</th>
        <th style="width:130px;">Module</th>
        <th style="width:220px;">Tags</th>
      </tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
</main>
<script>
const REPORT = {data_blob};
const TABS = [
  {{ id: "findings", label: "Findings & Vulns", types: ["VULNERABILITY", "FINDING"] }},
  {{ id: "subdomains", label: "Subdomains", types: ["DNS_NAME", "DNS_NAME_UNRESOLVED"] }},
  {{ id: "ports", label: "Open Ports & IPs", types: ["OPEN_TCP_PORT", "IP_ADDRESS"] }},
  {{ id: "web", label: "Web & Tech", types: ["URL", "TECHNOLOGY", "WAF"] }},
  {{ id: "cloud", label: "Cloud & Code", types: ["STORAGE_BUCKET", "CODE_REPOSITORY"] }},
  {{ id: "emails", label: "Emails & Social", types: ["EMAIL_ADDRESS", "SOCIAL"] }},
  {{ id: "all", label: "All Events", types: null }}
];
let activeTab = REPORT.events.some(e => e.type === "VULNERABILITY" || e.type === "FINDING") ? "findings" : "all";

function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}})[c]);
}}

function renderCards() {{
  const sc = REPORT.severity_counts;
  const tc = REPORT.type_counts;
  const cards = [
    {{ label: "Risk Score", value: `${{REPORT.risk_score}}/100`, extra: `<span class="badge sev-${{esc(REPORT.risk_rating)}}">${{esc(REPORT.risk_rating)}}</span>` }},
    {{ label: "Critical / High", value: `${{sc.CRITICAL || 0}} / ${{sc.HIGH || 0}}`, extra: "" }},
    {{ label: "Medium / Low", value: `${{sc.MEDIUM || 0}} / ${{sc.LOW || 0}}`, extra: "" }},
    {{ label: "Subdomains", value: tc.DNS_NAME || 0, extra: "" }},
    {{ label: "Open Ports", value: tc.OPEN_TCP_PORT || 0, extra: "" }},
    {{ label: "Total Assets", value: REPORT.total_events, extra: "" }}
  ];
  document.getElementById("summary-cards").innerHTML = cards.map(c =>
    `<div class="card"><div class="label">${{c.label}}</div><div class="value">${{c.value}} ${{c.extra}}</div></div>`
  ).join("");
}}

function renderTabs() {{
  const el = document.getElementById("tabs");
  el.innerHTML = TABS.map(t => {{
    const count = t.types ? REPORT.events.filter(e => t.types.includes(e.type)).length : REPORT.events.length;
    return `<button class="tab ${{activeTab === t.id ? "active" : ""}}" data-tab="${{t.id}}">${{t.label}} (${{count}})</button>`;
  }}).join("");
  el.querySelectorAll("button").forEach(btn => btn.addEventListener("click", () => {{
    activeTab = btn.dataset.tab;
    renderTabs();
    renderTable();
  }}));
}}

function renderTable() {{
  const q = document.getElementById("search").value.trim().toLowerCase();
  const sev = document.getElementById("severity-filter").value;
  const tab = TABS.find(t => t.id === activeTab);
  const filtered = REPORT.events.filter(e => {{
    if (tab && tab.types && !tab.types.includes(e.type)) return false;
    if (sev && e.severity !== sev) return false;
    if (q) {{
      const hay = `${{e.type}} ${{e.display}} ${{e.description}} ${{e.host}} ${{e.module}} ${{e.tags.join(" ")}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  document.getElementById("row-count").textContent = `Showing ${{filtered.length}} of ${{REPORT.events.length}}`;
  const tbody = document.getElementById("rows");
  if (!filtered.length) {{
    tbody.innerHTML = `<tr><td colspan="5" class="empty">No matching events.</td></tr>`;
    return;
  }}
  tbody.innerHTML = filtered.map(e => {{
    const sevHtml = e.severity ? `<span class="badge sev-${{esc(e.severity)}}">${{esc(e.severity)}}</span>` : `<span style="color:var(--muted)">—</span>`;
    const newBadge = e.is_new ? `<span class="badge badge-new">NEW</span>` : "";
    const ctxHtml = e.discovery_context ? `<div class="ctx">${{esc(e.discovery_context)}}</div>` : "";
    const tagsHtml = e.tags.map(t => `<span class="tag">${{esc(t)}}</span>`).join("");
    return `<tr>
      <td><code>${{esc(e.type)}}</code></td>
      <td>${{sevHtml}}</td>
      <td><code>${{esc(e.display)}}</code>${{newBadge}}${{ctxHtml}}</td>
      <td><code>${{esc(e.module)}}</code></td>
      <td><div class="tags">${{tagsHtml}}</div></td>
    </tr>`;
  }}).join("");
}}

document.getElementById("search").addEventListener("input", renderTable);
document.getElementById("severity-filter").addEventListener("change", renderTable);
renderCards();
renderTabs();
renderTable();
</script>
</body>
</html>
"""


def build_html_report_from_scan_dir(scan_dir: str | Path) -> Path | None:
    """Generate report.html from a saved scan directory containing output.json."""
    scan_path = Path(scan_dir)
    json_path = scan_path / "output.json"
    if not json_path.is_file():
        return None
    events: list[dict[str, Any]] = []
    with json_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                events.append(obj)

    diff_data = None
    diff_file = scan_path / "diff.json"
    if diff_file.is_file():
        try:
            diff_data = json.loads(diff_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            diff_data = None

    report_html = build_html_report(events, scan_name=scan_path.name, diff_data=diff_data)
    out_path = scan_path / "report.html"
    out_path.write_text(report_html, encoding="utf-8")
    return out_path
