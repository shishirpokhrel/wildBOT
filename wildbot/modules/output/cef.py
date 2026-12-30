from contextlib import suppress

from wildbot import __version__
from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.modules.output.base import BaseOutputModule

_CEF_SEVERITY = {
    "CRITICAL": 10,
    "HIGH": 8,
    "MEDIUM": 5,
    "LOW": 3,
    "INFO": 1,
}


def _escape_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _escape_ext(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


class CEF(BaseOutputModule):
    watched_events = [
        "VULNERABILITY",
        "FINDING",
        "DNS_NAME",
        "IP_ADDRESS",
        "OPEN_TCP_PORT",
        "URL",
        "STORAGE_BUCKET",
        "TECHNOLOGY",
        "EMAIL_ADDRESS",
    ]
    meta = {
        "description": "Output scan events in ArcSight Common Event Format (CEF) for SIEM ingestion",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        output_file: str = Field("", description="Output CEF file path (defaults to output.cef in scan directory)")

    async def setup(self):
        self._prep_output_dir("output.cef")
        self._written = 0
        return True

    def _event_severity(self, event) -> int:
        if isinstance(event.data, dict):
            sev = str(event.data.get("severity", "")).strip().upper()
            if sev in _CEF_SEVERITY:
                return _CEF_SEVERITY[sev]
        for tag in getattr(event, "tags", []):
            t = str(tag).upper().replace("SEVERITY-", "")
            if t in _CEF_SEVERITY:
                return _CEF_SEVERITY[t]
        if event.type == "VULNERABILITY":
            return 6
        if event.type == "FINDING":
            return 4
        return 1

    def format_cef(self, event) -> str:
        sig_id = _escape_header(str(event.type))
        name = _escape_header(f"WildBot {event.type} ({event.module})")
        severity = self._event_severity(event)

        ext_parts = [
            f"dhost={_escape_ext(str(getattr(event, 'host', '') or ''))}",
            f"msg={_escape_ext(str(event.pretty_string))}",
            f"cs1={_escape_ext(str(getattr(event, 'module', '') or ''))}",
            "cs1Label=WildBotModule",
            f"cs2={_escape_ext(self.scan.name)}",
            "cs2Label=ScanName",
        ]
        tags = sorted(str(t) for t in getattr(event, "tags", []))
        if tags:
            ext_parts.append(f"cs3={_escape_ext(','.join(tags))}")
            ext_parts.append("cs3Label=Tags")
        if isinstance(event.data, dict) and event.data.get("url"):
            ext_parts.append(f"request={_escape_ext(str(event.data['url']))}")

        header = f"CEF:0|WildBot|WildBot|{_escape_header(__version__)}|{sig_id}|{name}|{severity}"
        return f"{header}|{' '.join(ext_parts)}"

    async def handle_event(self, event):
        if event.type not in self.watched_events:
            return
        line = self.format_cef(event)
        if self.file is not None:
            self.file.write(line + "\n")
            self.file.flush()
            self._written += 1

    async def cleanup(self):
        if getattr(self, "_file", None) is not None:
            with suppress(Exception):
                self.file.close()

    async def report(self):
        if getattr(self, "_file", None) is not None:
            self.info(f"Saved {self._written:,} CEF events to {self.output_file}")
