import re

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.core.helpers.dns.helpers import record_to_text, service_record
from wildbot.core.helpers.regexes import email_regex
from wildbot.modules.base import BaseModule

_DMARC_POLICY_RE = re.compile(r"\bp\s*=\s*([a-zA-Z]+)", re.I)


class email_auth_audit(BaseModule):
    watched_events = ["DNS_NAME"]
    produced_events = ["FINDING", "EMAIL_ADDRESS"]
    flags = ["passive", "safe", "email-enum"]
    meta = {
        "description": "Audit domains for missing or weak SPF and DMARC email authentication policies",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        check_spf: bool = Field(True, description="Audit SPF TXT records for missing or permissive policies")
        check_dmarc: bool = Field(True, description="Audit _dmarc TXT records for missing or p=none policies")

    async def setup(self):
        self.check_spf = bool(self.config.get("check_spf", True))
        self.check_dmarc = bool(self.config.get("check_dmarc", True))
        return True

    def _incoming_dedup_hash(self, event):
        domain = self.helpers.parent_domain(str(event.host)).lower()
        return hash(domain), f"already audited email auth for {domain}"

    async def filter_event(self, event):
        host = str(event.host)
        if "_wildcard" in host.split("."):
            return False, "event is wildcard"
        if service_record(host) is True:
            return False, "service record detected"
        return True

    async def _resolve_txt(self, hostname: str) -> list[str]:
        response = await self.helpers.dns.resolve_full(hostname, "TXT")
        answers = getattr(getattr(response, "response", None), "answers", None) or []
        return [record_to_text(ans) for ans in answers]

    async def handle_event(self, event):
        domain = self.helpers.parent_domain(str(event.host)).lower()

        if self.check_spf:
            txt_records = await self._resolve_txt(domain)
            spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
            if not spf_records:
                await self.emit_event(
                    {
                        "name": "Missing SPF Record",
                        "severity": "LOW",
                        "confidence": "HIGH",
                        "host": domain,
                        "description": f"Missing SPF record on {domain}: domain may be vulnerable to email spoofing",
                    },
                    "FINDING",
                    parent=event,
                    tags=["severity-low", "spf-missing"],
                    context="{module} found no SPF TXT record on {event.host}",
                )
            else:
                for spf in spf_records:
                    if "+all" in spf.lower().split():
                        await self.emit_event(
                            {
                                "name": "Permissive SPF Record (+all)",
                                "severity": "HIGH",
                                "confidence": "HIGH",
                                "host": domain,
                                "description": (
                                    f"Overly permissive SPF record on {domain} ('+all' allows any sender): {spf}"
                                ),
                            },
                            "FINDING",
                            parent=event,
                            tags=["severity-high", "spf-permissive"],
                            context="{module} detected permissive '+all' SPF policy on {event.host}",
                        )

        if self.check_dmarc:
            dmarc_host = f"_dmarc.{domain}"
            dmarc_records = [r for r in await self._resolve_txt(dmarc_host) if r.lower().startswith("v=dmarc1")]
            if not dmarc_records:
                await self.emit_event(
                    {
                        "name": "Missing DMARC Record",
                        "severity": "MEDIUM",
                        "confidence": "HIGH",
                        "host": domain,
                        "description": (
                            f"Missing DMARC record at {dmarc_host}: no spoofing enforcement policy configured"
                        ),
                    },
                    "FINDING",
                    parent=event,
                    tags=["severity-medium", "dmarc-missing"],
                    context="{module} found no DMARC TXT record on {event.host}",
                )
            else:
                for dmarc in dmarc_records:
                    for match in email_regex.finditer(dmarc):
                        await self.emit_event(
                            match.group(0).strip().lower(),
                            "EMAIL_ADDRESS",
                            parent=event,
                            tags=["dmarc-record"],
                            context=f"{{module}} extracted reporting email from DMARC record on {dmarc_host}",
                        )
                    match = _DMARC_POLICY_RE.search(dmarc)
                    policy = match.group(1).lower() if match else ""
                    if policy == "none":
                        await self.emit_event(
                            {
                                "name": "Unenforced DMARC Policy (p=none)",
                                "severity": "LOW",
                                "confidence": "HIGH",
                                "host": domain,
                                "description": (
                                    f"DMARC policy on {dmarc_host} is set to p=none (monitoring only, not enforced): {dmarc}"
                                ),
                            },
                            "FINDING",
                            parent=event,
                            tags=["severity-low", "dmarc-monitoring-only"],
                            context="{module} detected unenforced DMARC p=none policy on {event.host}",
                        )
