import datetime as dt
import ipaddress
import json
import uuid

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.modules.output.base import BaseOutputModule

_STIX_NAMESPACE = uuid.UUID("7f3b9f56-3d7b-4f16-9b40-1a85d4c9c3a1")


def _stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_STIX_NAMESPACE, f'{stix_type}:{seed}')}"


class STIX(BaseOutputModule):
    watched_events = [
        "DNS_NAME",
        "IP_ADDRESS",
        "URL",
        "EMAIL_ADDRESS",
        "VULNERABILITY",
        "FINDING",
        "STORAGE_BUCKET",
        "OPEN_TCP_PORT",
    ]
    meta = {
        "description": "Export discovered assets and findings as a STIX 2.1 threat intelligence bundle",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        output_file: str = Field("", description="Output STIX 2.1 bundle path (defaults to output.stix.json)")

    async def setup(self):
        self._prep_output_dir("output.stix.json")
        self._objects = {}
        self._now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        return True

    def _add_obj(self, obj: dict):
        self._objects[obj["id"]] = obj

    async def handle_event(self, event):
        ev_type = event.type
        tags = sorted(str(t) for t in getattr(event, "tags", []))

        if ev_type == "DNS_NAME":
            val = str(event.data).strip().lower()
            self._add_obj(
                {
                    "type": "domain-name",
                    "spec_version": "2.1",
                    "id": _stix_id("domain-name", val),
                    "value": val,
                }
            )
        elif ev_type == "IP_ADDRESS":
            val = str(event.data).strip()
            try:
                ip_obj = ipaddress.ip_address(val)
                stix_type = "ipv6-addr" if ip_obj.version == 6 else "ipv4-addr"
            except ValueError:
                stix_type = "ipv4-addr"
            self._add_obj(
                {
                    "type": stix_type,
                    "spec_version": "2.1",
                    "id": _stix_id(stix_type, val),
                    "value": val,
                }
            )
        elif ev_type in ("URL", "STORAGE_BUCKET"):
            val = str(event.data.get("url") if isinstance(event.data, dict) else event.data).strip()
            if val:
                self._add_obj(
                    {
                        "type": "url",
                        "spec_version": "2.1",
                        "id": _stix_id("url", val),
                        "value": val,
                    }
                )
        elif ev_type == "EMAIL_ADDRESS":
            val = str(event.data).strip().lower()
            self._add_obj(
                {
                    "type": "email-addr",
                    "spec_version": "2.1",
                    "id": _stix_id("email-addr", val),
                    "value": val,
                }
            )
        elif ev_type == "VULNERABILITY":
            data = event.data if isinstance(event.data, dict) else {"description": str(event.data)}
            desc = str(data.get("description") or event.pretty_string)
            host = str(data.get("host") or getattr(event, "host", "") or "")
            sev = str(data.get("severity") or "MEDIUM").upper()
            name = str(data.get("name") or f"WildBot Vulnerability ({sev}) on {host}")
            self._add_obj(
                {
                    "type": "vulnerability",
                    "spec_version": "2.1",
                    "id": _stix_id("vulnerability", f"{host}|{sev}|{desc}"),
                    "created": self._now,
                    "modified": self._now,
                    "name": name,
                    "description": desc,
                    "labels": sorted(set(tags + [f"severity:{sev.lower()}"])),
                }
            )
        elif ev_type in ("FINDING", "OPEN_TCP_PORT"):
            data = event.data if isinstance(event.data, dict) else {"description": str(event.data)}
            desc = str(data.get("description") or event.pretty_string)
            host = str(data.get("host") or getattr(event, "host", "") or "")
            self._add_obj(
                {
                    "type": "note",
                    "spec_version": "2.1",
                    "id": _stix_id("note", f"{ev_type}|{host}|{desc}"),
                    "created": self._now,
                    "modified": self._now,
                    "abstract": f"[{ev_type}] {host or desc}",
                    "content": desc,
                    "object_refs": [_stix_id("domain-name", host.lower())] if host else [],
                    "labels": tags,
                }
            )

    async def report(self):
        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": list(self._objects.values()),
        }
        self.output_file.parent.mkdir(parents=True, exist_ok=True)
        self.output_file.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        self.info(f"Saved STIX 2.1 bundle with {len(self._objects):,} objects to {self.output_file}")
