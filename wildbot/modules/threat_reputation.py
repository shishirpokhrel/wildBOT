import ipaddress

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.core.helpers.dns.helpers import record_to_text, service_record
from wildbot.modules.base import BaseModule


class threat_reputation(BaseModule):
    watched_events = ["IP_ADDRESS", "DNS_NAME"]
    produced_events = ["FINDING"]
    flags = ["passive", "safe"]
    meta = {
        "description": "Check IPs and domains against keyless DNSBL threat reputation blocklists",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        ip_dnsbls: list[str] = Field(
            ["zen.spamhaus.org", "b.barracudacentral.org"],
            description="DNSBL zones to query for IPv4 addresses",
        )
        domain_dnsbls: list[str] = Field(
            ["dbl.spamhaus.org"],
            description="DNSBL zones to query for domain names",
        )
        include_private_ips: bool = Field(False, description="Also check private/loopback IPs (useful for tests)")

    async def setup(self):
        self.ip_dnsbls = [str(z).strip().rstrip(".") for z in (self.config.get("ip_dnsbls") or []) if str(z).strip()]
        self.domain_dnsbls = [
            str(z).strip().rstrip(".") for z in (self.config.get("domain_dnsbls") or []) if str(z).strip()
        ]
        self.include_private_ips = bool(self.config.get("include_private_ips", False))
        return True

    def _incoming_dedup_hash(self, event):
        if event.type == "DNS_NAME":
            domain = self.helpers.parent_domain(str(event.host)).lower()
            return hash(("dnsbl-domain", domain)), f"already checked DNSBL for {domain}"
        return hash(("dnsbl-ip", str(event.data))), f"already checked DNSBL for {event.data}"

    async def filter_event(self, event):
        if event.type == "IP_ADDRESS":
            try:
                ip_obj = ipaddress.ip_address(str(event.data))
                if ip_obj.version != 4:
                    return False, "DNSBL checks only support IPv4"
                if not self.include_private_ips and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
                    return False, "skipping private/loopback IP"
            except ValueError:
                return False, "invalid IP address"
        elif event.type == "DNS_NAME":
            host = str(event.host)
            if "_wildcard" in host.split(".") or service_record(host) is True:
                return False, "skipping wildcard or service record"
        return True

    async def _query_dnsbl(self, lookup_host: str) -> list[str]:
        response = await self.helpers.dns.resolve_full(lookup_host, "A")
        answers = getattr(getattr(response, "response", None), "answers", None) or []
        hits = []
        for ans in answers:
            ip_str = record_to_text(ans).strip()
            # Ignore Spamhaus error/query-refused return codes (127.255.255.*)
            if ip_str.startswith("127.") and not ip_str.startswith("127.255.255."):
                hits.append(ip_str)
        return hits

    async def handle_event(self, event):
        if event.type == "IP_ADDRESS":
            ip_str = str(event.data).strip()
            reversed_ip = ".".join(reversed(ip_str.split(".")))
            for zone in self.ip_dnsbls:
                hits = await self._query_dnsbl(f"{reversed_ip}.{zone}")
                if hits:
                    await self.emit_event(
                        {
                            "name": f"IP Blocklisted ({zone})",
                            "severity": "HIGH",
                            "confidence": "HIGH",
                            "host": ip_str,
                            "description": (
                                f"IP {ip_str} is listed on DNSBL {zone} (return code(s): {', '.join(hits)})"
                            ),
                        },
                        "FINDING",
                        parent=event,
                        tags=["severity-high", "blocklisted", "threat-reputation"],
                        context=f"{{module}} found {{event.host}} listed on {zone}",
                    )
        elif event.type == "DNS_NAME":
            domain = self.helpers.parent_domain(str(event.host)).lower()
            for zone in self.domain_dnsbls:
                hits = await self._query_dnsbl(f"{domain}.{zone}")
                if hits:
                    await self.emit_event(
                        {
                            "name": f"Domain Blocklisted ({zone})",
                            "severity": "HIGH",
                            "confidence": "HIGH",
                            "host": domain,
                            "description": (
                                f"Domain {domain} is listed on DNSBL {zone} (return code(s): {', '.join(hits)})"
                            ),
                        },
                        "FINDING",
                        parent=event,
                        tags=["severity-high", "blocklisted", "threat-reputation"],
                        context=f"{{module}} found {{event.host}} listed on {zone}",
                    )
