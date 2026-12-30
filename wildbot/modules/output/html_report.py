import json

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.core.helpers.report_builder import build_html_report
from wildbot.modules.output.base import BaseOutputModule


class html_report(BaseOutputModule):
    watched_events = ["*"]
    meta = {
        "description": "Generate an interactive, offline single-file HTML pentest and executive report",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        output_file: str = Field("", description="Output HTML file path (defaults to report.html in scan directory)")

    async def setup(self):
        self._prep_output_dir("report.html")
        self.events_collected = []
        return True

    async def handle_event(self, event):
        if event.type in ("FINISHED",):
            return
        self.events_collected.append(event.json())

    async def report(self):
        diff_data = None
        diff_path = self.scan.home / "diff.json"
        if diff_path.is_file():
            try:
                diff_data = json.loads(diff_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                diff_data = None

        targets = sorted(getattr(self.scan.target.target, "inputs", []))
        rendered = build_html_report(
            self.events_collected,
            scan_name=self.scan.name,
            targets=targets,
            diff_data=diff_data,
        )
        self.output_file.parent.mkdir(parents=True, exist_ok=True)
        self.output_file.write_text(rendered, encoding="utf-8")
        self.info(f"Saved interactive HTML report to {self.output_file}")
