import os
import sys
import json
from typing import Literal

from wildbot.modules.output.base import BaseOutputModule
from pydantic import Field, field_validator
from wildbot.core.config.models import BaseModuleConfig


class Stdout(BaseOutputModule):
    watched_events = ["*"]
    meta = {"description": "Output to text", "created_date": "2024-04-03", "author": "@TheTechromancer"}

    class Config(BaseModuleConfig):
        format: Literal["text", "json"] = Field("text", description="Which text format to display, choices: text,json")
        event_types: list = Field([], description="Which events to display, default all event types")
        event_fields: list = Field([], description="Which event fields to display")
        in_scope_only: bool = Field(False, description="Whether to only show in-scope events")
        accept_dupes: bool = Field(True, description="Whether to show duplicate events, default True")

        @field_validator("format", mode="before")
        @classmethod
        def _normalize_case(cls, v):
            return v.strip().lower() if isinstance(v, str) else v

    vuln_severity_map = {
        "INFO": "HUGEINFO",
        "LOW": "HUGEWARNING",
        "MEDIUM": "HUGEWARNING",
        "HIGH": "CRITICAL",
        "CRITICAL": "CRITICAL",
    }

    # WildBot 256-color palette per event type for rich terminal readability
    event_type_colors = {
        "DNS_NAME": 51,  # bright cyan
        "DNS_NAME_UNRESOLVED": 245,  # muted grey
        "IP_ADDRESS": 75,  # sky blue
        "OPEN_TCP_PORT": 220,  # gold / yellow
        "URL": 82,  # bright emerald green
        "URL_UNVERIFIED": 114,  # soft green
        "EMAIL_ADDRESS": 207,  # bright magenta
        "TECHNOLOGY": 141,  # violet
        "STORAGE_BUCKET": 208,  # orange
        "CODE_REPOSITORY": 43,  # teal
        "VULNERABILITY": 196,  # bright red
        "SOCIAL": 212,  # pink
        "ORG_STUB": 117,  # light blue
        "WAF": 214,  # amber
        "AZURE_TENANT": 39,  # azure blue
        "SCAN": 45,  # cyan-blue
    }

    async def setup(self):
        self.text_format = self.config.get("format", "text").strip().lower()
        # guard the unvalidated programmatic path (Scanner(config=...) skips validation),
        # otherwise an unknown format silently drops every event in handle_event
        if self.text_format not in ("text", "json"):
            return False, f"Invalid format {self.text_format!r}; must be 'text' or 'json'"
        self.accept_event_types = [str(s).upper() for s in self.config.get("event_types", [])]
        self.show_event_fields = [str(s) for s in self.config.get("event_fields", [])]
        self.in_scope_only = self.config.get("in_scope_only", False)
        self.accept_dupes = self.config.get("accept_dupes", False)
        # honor the NO_COLOR convention (https://no-color.org) and skip color when not writing to a terminal
        self.use_color = sys.stdout.isatty() and not os.environ.get("NO_COLOR", "")
        return True

    async def filter_event(self, event):
        if self.accept_event_types:
            if event.type not in self.accept_event_types:
                return False, f'Event type "{event.type}" is not in the allowed event_types'
        return True

    async def handle_event(self, event):
        json_mode = "human" if self.text_format == "text" else "json"
        event_json = event.json(mode=json_mode)

        if self.show_event_fields:
            event_json = {k: str(event_json.get(k, "")) for k in self.show_event_fields}

        if self.text_format == "text":
            await self.handle_text(event, event_json)
        elif self.text_format == "json":
            await self.handle_json(event, event_json)

    async def handle_text(self, event, event_json):
        if self.show_event_fields:
            event_str = "\t".join([str(s) for s in event_json.values()])
            event_str = self.helpers.make_printable(event_str)
        elif self.use_color and event.type == "FINDING" and isinstance(event.data, dict):
            event_str = self.helpers.make_printable(self.human_event_str(event))
            event_str = self._colorize_finding(event_str, event)
        elif self.use_color:
            event_str = self._colorize_event(event)
        else:
            event_str = self.helpers.make_printable(self.human_event_str(event))

        print(event_str)

    def _colorize_event(self, event):
        reset = "\033[0m"
        type_color = self.event_type_colors.get(event.type, 15)
        raw_type = f"[{event.type}]"
        padded_type = f"{raw_type:<20}"
        colored_type = f"\033[1;38;5;{type_color}m{padded_type}{reset}"

        data_str = self.helpers.make_printable(str(event.data_human))
        colored_data = f"\033[97m{data_str}{reset}"

        mod_str = self.helpers.make_printable(str(event.module_sequence))
        colored_mod = f"\033[38;5;73m{mod_str}{reset}"

        tags = sorted(getattr(event, "tags", []) or [])
        if tags:
            tag_str = self.helpers.make_printable(f"({', '.join(tags)})")
            colored_tags = f"\t\033[38;5;245m{tag_str}{reset}"
        else:
            colored_tags = ""

        return f"{colored_type}\t{colored_data}\t{colored_mod}{colored_tags}"

    def _colorize_finding(self, event_str, event):
        severity = str(event.data.get("severity", "INFO")).upper()
        confidence = str(event.data.get("confidence", "UNKNOWN")).upper()
        r, g, b = event.severity_colors_rgb.get(severity, event.severity_colors_rgb["INFO"])
        mult = event.confidence_brightness.get(confidence, event.confidence_brightness["UNKNOWN"])
        r, g, b = int(r * mult), int(g * mult), int(b * mult)
        bold = "1;" if confidence == "CONFIRMED" else ""
        return f"\033[{bold}38;2;{r};{g};{b}m{event_str}\033[0m"

    async def handle_json(self, event, event_json):
        print(json.dumps(event_json))
