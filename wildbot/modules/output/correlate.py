from pathlib import Path

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.core.helpers.correlator import (
    correlations_to_json,
    correlations_to_markdown,
    evaluate_correlations,
    load_correlation_rules,
)
from wildbot.modules.output.base import BaseOutputModule


class correlate(BaseOutputModule):
    watched_events = ["*"]
    meta = {
        "description": "Run SpiderFoot-style YAML correlation rules across scan events to surface compound risks",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        rules_dir: str = Field("", description="Optional custom directory of YAML correlation rules")
        output_file: str = Field("", description="Output JSON file path (defaults to correlations.json)")
        write_markdown: bool = Field(True, description="Also write correlations.md alongside correlations.json")

    async def setup(self):
        self._prep_output_dir("correlations.json")
        self.write_markdown = bool(self.config.get("write_markdown", True))
        custom_dir = str(self.config.get("rules_dir", "") or "").strip()
        self.rules = load_correlation_rules(custom_dir or None)
        self.events_collected = []
        self.info(f"Loaded {len(self.rules):,} correlation rules")
        return True

    async def handle_event(self, event):
        if event.type in ("SCAN", "FINISHED"):
            return
        self.events_collected.append(event.json())

    async def report(self):
        findings = evaluate_correlations(self.events_collected, rules=self.rules)
        self.output_file.parent.mkdir(parents=True, exist_ok=True)
        self.output_file.write_text(correlations_to_json(findings, scan_name=self.scan.name) + "\n", encoding="utf-8")
        self.info(f"Saved {len(findings):,} correlated findings to {self.output_file}")

        if self.write_markdown:
            md_path = Path(self.output_file).with_suffix(".md")
            md_path.write_text(correlations_to_markdown(findings, scan_name=self.scan.name), encoding="utf-8")
            self.info(f"Saved correlation report to {md_path}")

        for item in findings:
            self.hugeinfo(f"Correlated [{item.severity}] {item.title} ({item.scope_key})")
