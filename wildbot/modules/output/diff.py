from pathlib import Path

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.core.helpers.scan_diff import (
    DEFAULT_DIFF_EVENT_TYPES,
    compute_scan_diff,
    find_latest_baseline,
    load_events_from_ndjson,
    normalize_event,
    resolve_scan_json,
)
from wildbot.modules.output.base import BaseOutputModule


class Diff(BaseOutputModule):
    watched_events = ["*"]
    meta = {
        "description": "Compare scan results against a previous baseline and report attack surface changes",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        baseline: str = Field(
            "auto",
            description="Path to baseline output.json or scan directory, or 'auto' to locate the latest prior scan",
        )
        output_file: str = Field("", description="Output JSON file path (defaults to diff.json in scan directory)")
        write_markdown: bool = Field(True, description="Also write a Markdown diff report alongside the JSON diff")
        event_types: list[str] = Field(
            [],
            description="Event types to compare (empty uses default attack surface types; '*' includes all)",
        )
        alert_webhook: str = Field(
            "",
            description="Optional webhook URL to POST a JSON alert only when attack surface drift is detected",
            sensitive=True,
        )
        alert_on_types: list[str] = Field(
            [],
            description="Only send drift alert when added/changed events include these types (empty = any change)",
        )

    async def setup(self):
        self._prep_output_dir("diff.json")
        self.write_markdown = bool(self.config.get("write_markdown", True))
        self.alert_webhook = str(self.config.get("alert_webhook", "") or "").strip()
        raw_alert_types = self.config.get("alert_on_types") or []
        self.alert_on_types = {str(t).strip().upper() for t in raw_alert_types if str(t).strip()}
        raw_types = self.config.get("event_types") or list(DEFAULT_DIFF_EVENT_TYPES)
        normalized_types = {str(t).strip().upper() for t in raw_types if str(t).strip()}
        self.allowed_types = None if (not normalized_types or "*" in normalized_types) else normalized_types

        self.current_records = {}
        self.baseline_records = {}
        self.baseline_path = None
        self.baseline_label = ""

        baseline_cfg = str(self.config.get("baseline", "auto") or "auto").strip()
        if baseline_cfg.lower() == "auto":
            target_inputs = sorted(getattr(self.scan.target.target, "inputs", []))
            found = find_latest_baseline(
                self.scan.home.parent,
                current_scan_dir=self.scan.home,
                targets=target_inputs,
            )
            if found is not None:
                self.baseline_path = found
                self.baseline_label = found.parent.name
            else:
                self.info("No previous baseline scan found; current scan will be recorded as initial baseline")
                return True
        else:
            candidate = resolve_scan_json(baseline_cfg)
            if not candidate.is_file():
                return False, f"Baseline scan JSON file not found: {candidate}"
            self.baseline_path = candidate
            self.baseline_label = candidate.parent.name if candidate.name == "output.json" else str(candidate)

        try:
            self.baseline_records = load_events_from_ndjson(
                self.baseline_path,
                event_types=self.allowed_types,
            )
        except Exception as e:
            return False, f"Failed to load baseline {self.baseline_path}: {e}"

        self.info(f"Loaded {len(self.baseline_records):,} baseline events from {self.baseline_path}")
        return True

    async def handle_event(self, event):
        rec = normalize_event(event)
        if rec is None:
            return
        if self.allowed_types is not None and rec.event_type not in self.allowed_types:
            return
        rec_id = (rec.event_type, rec.key)
        existing = self.current_records.get(rec_id)
        if existing is not None:
            merged_tags = tuple(sorted(set(existing.tags) | set(rec.tags)))
            rec = rec.__class__(
                event_type=existing.event_type,
                key=existing.key,
                display=existing.display or rec.display,
                data=existing.data,
                tags=merged_tags,
                module=existing.module or rec.module,
                host=existing.host or rec.host,
                scope_distance=(
                    existing.scope_distance if existing.scope_distance is not None else rec.scope_distance
                ),
            )
        self.current_records[rec_id] = rec

    async def report(self):
        scan_diff = compute_scan_diff(
            self.baseline_records,
            self.current_records,
            baseline_label=self.baseline_label or "(none)",
            current_label=self.scan.name,
        )

        self.output_file.parent.mkdir(parents=True, exist_ok=True)
        self.output_file.write_text(scan_diff.to_json() + "\n", encoding="utf-8")
        self.info(f"Saved scan diff JSON to {self.output_file}")

        if self.write_markdown:
            md_path = Path(self.output_file).with_suffix(".md")
            md_path.write_text(scan_diff.to_markdown(), encoding="utf-8")
            self.info(f"Saved scan diff report to {md_path}")

        summary = scan_diff.one_line_summary()
        if scan_diff.has_changes:
            self.hugeinfo(f"Attack surface diff ({self.baseline_label or 'initial'} -> {self.scan.name}): {summary}")
        else:
            self.info(f"Attack surface diff ({self.baseline_label or 'initial'} -> {self.scan.name}): {summary}")

        if self.alert_webhook and scan_diff.has_changes:
            should_alert = True
            if self.alert_on_types:
                changed_types = {r.event_type for r in scan_diff.added} | {c.event_type for c in scan_diff.changed}
                should_alert = bool(changed_types & self.alert_on_types)
            if should_alert:
                payload = {
                    "event": "wildbot.attack_surface_drift",
                    "scan": self.scan.name,
                    "baseline": self.baseline_label or "(none)",
                    "summary": summary,
                    "diff": scan_diff.to_dict(),
                }
                resp = await self.helpers.request(
                    self.alert_webhook,
                    method="POST",
                    json=payload,
                    raise_error=False,
                )
                status = getattr(resp, "status_code", None)
                if status and 200 <= status < 300:
                    self.info(f"Sent drift alert webhook to {self.alert_webhook} (HTTP {status})")
                else:
                    self.warning(f"Failed to deliver drift alert webhook to {self.alert_webhook} (status={status})")
