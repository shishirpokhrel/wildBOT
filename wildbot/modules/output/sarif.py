import hashlib
import json
import re

from wildbot import __version__
from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.modules.output.base import BaseOutputModule

_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

_SECURITY_SEVERITY = {
    "CRITICAL": "9.0",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "3.0",
    "INFO": "1.0",
}


class SARIF(BaseOutputModule):
    watched_events = ["VULNERABILITY", "FINDING"]
    meta = {
        "description": "Output VULNERABILITY and FINDING events as SARIF 2.1.0 for CI/CD and GitHub Code Scanning",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        output_file: str = Field("", description="Output SARIF file path (defaults to output.sarif in scan directory)")

    async def setup(self):
        self._prep_output_dir("output.sarif")
        self._rules = {}
        self._results = []
        self._seen = set()
        return True

    def _rule_id(self, event, data):
        module_name = str(getattr(event, "module", "") or "wildbot")
        raw_name = ""
        if isinstance(data, dict):
            raw_name = str(data.get("name") or "")
        slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", raw_name).strip("-").lower()
        if slug:
            return f"wildbot/{module_name}/{slug}"[:120]
        return f"wildbot/{module_name}/{event.type.lower()}"

    def _severity(self, event, data):
        if isinstance(data, dict):
            sev = str(data.get("severity", "")).strip().upper()
            if sev in _SARIF_LEVEL:
                return sev
        for tag in getattr(event, "tags", []):
            t = str(tag).upper().replace("SEVERITY-", "")
            if t in _SARIF_LEVEL:
                return t
        return "MEDIUM" if event.type == "VULNERABILITY" else "INFO"

    async def handle_event(self, event):
        if event.type not in ("VULNERABILITY", "FINDING"):
            return
        data = event.data if isinstance(event.data, dict) else {"description": str(event.data)}
        rule_id = self._rule_id(event, data)
        severity = self._severity(event, data)
        level = _SARIF_LEVEL[severity]
        description = str(data.get("description") or event.pretty_string)
        uri = str(data.get("url") or data.get("host") or getattr(event, "host", "") or "unknown")

        dedupe_key = (rule_id, uri, description)
        if dedupe_key in self._seen:
            return
        self._seen.add(dedupe_key)

        if rule_id not in self._rules:
            rule_name = str(data.get("name") or f"{event.module} {event.type.title()}")
            self._rules[rule_id] = {
                "id": rule_id,
                "name": rule_name,
                "shortDescription": {"text": rule_name},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": _SECURITY_SEVERITY[severity],
                    "tags": ["security", "wildbot", event.type.lower()],
                },
            }

        fingerprint = hashlib.sha256(f"{rule_id}|{uri}|{description}".encode("utf-8")).hexdigest()[:32]
        self._results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": description},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "properties": {
                    "severity": severity,
                    "event_type": event.type,
                    "host": str(data.get("host") or getattr(event, "host", "") or ""),
                    "module": str(getattr(event, "module", "")),
                    "tags": sorted(str(t) for t in getattr(event, "tags", [])),
                },
            }
        )

    async def report(self):
        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "WildBot",
                            "version": __version__,
                            "informationUri": "https://github.com/blacklanternsecurity/wildbot",
                            "rules": list(self._rules.values()),
                        }
                    },
                    "results": self._results,
                }
            ],
        }
        self.output_file.parent.mkdir(parents=True, exist_ok=True)
        self.output_file.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
        self.info(f"Saved {len(self._results):,} SARIF results to {self.output_file}")
