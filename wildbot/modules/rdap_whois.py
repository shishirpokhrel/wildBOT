import datetime as dt
import ipaddress

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.modules.base import BaseModule


def _parse_iso_dt(value: str) -> dt.datetime | None:
    if not value:
        return None
    cleaned = value.strip().replace("Z", "+00:00")
    try:
        parsed = dt.datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except ValueError:
        return None


def _extract_vcard_fields(vcard_array) -> tuple[list[str], list[str]]:
    emails: list[str] = []
    orgs: list[str] = []
    if not isinstance(vcard_array, list) or len(vcard_array) < 2 or not isinstance(vcard_array[1], list):
        return emails, orgs
    for entry in vcard_array[1]:
        if not isinstance(entry, list) or len(entry) < 4:
            continue
        prop = str(entry[0]).lower()
        val = entry[3]
        if prop == "email" and isinstance(val, str) and "@" in val:
            emails.append(val.strip().lower())
        elif prop in ("fn", "org") and isinstance(val, str) and val.strip():
            orgs.append(val.strip())
    return emails, orgs


class rdap_whois(BaseModule):
    watched_events = ["DNS_NAME", "IP_ADDRESS"]
    produced_events = ["EMAIL_ADDRESS", "ORG_STUB", "DNS_NAME", "FINDING"]
    flags = ["passive", "safe", "subdomain-enum", "email-enum"]
    meta = {
        "description": "Query keyless RDAP/WHOIS endpoints for registrant contacts, orgs, nameservers, and expiry risks",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        rdap_base_url: str = Field("https://rdap.org", description="Base RDAP server URL")
        expiry_warn_days: int = Field(30, description="Emit a FINDING if a domain expires within this many days")
        include_private_ips: bool = Field(False, description="Also query private/loopback IP addresses")

    async def setup(self):
        self.rdap_base_url = str(self.config.get("rdap_base_url", "https://rdap.org")).rstrip("/")
        self.expiry_warn_days = int(self.config.get("expiry_warn_days", 30))
        self.include_private_ips = bool(self.config.get("include_private_ips", False))
        return True

    def _incoming_dedup_hash(self, event):
        if event.type == "DNS_NAME":
            domain = self.helpers.parent_domain(str(event.host)).lower()
            return hash(("domain", domain)), f"already queried RDAP for {domain}"
        return hash(("ip", str(event.data))), f"already queried RDAP for {event.data}"

    async def filter_event(self, event):
        if event.type == "IP_ADDRESS" and not self.include_private_ips:
            try:
                ip_obj = ipaddress.ip_address(str(event.data))
                if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
                    return False, "skipping private/loopback IP for RDAP"
            except ValueError:
                return False, "invalid IP address"
        return True

    async def handle_event(self, event):
        if event.type == "DNS_NAME":
            query = self.helpers.parent_domain(str(event.host)).lower()
            url = f"{self.rdap_base_url}/domain/{query}"
        else:
            query = str(event.data).strip()
            url = f"{self.rdap_base_url}/ip/{query}"

        resp = await self.helpers.request(url, raise_error=False)
        if resp is None or getattr(resp, "status_code", 0) != 200:
            return
        try:
            data = resp.json()
        except Exception:
            return
        if not isinstance(data, dict):
            return

        # Extract entities (registrant / admin / abuse emails & orgs)
        for entity in data.get("entities") or []:
            if not isinstance(entity, dict):
                continue
            emails, orgs = _extract_vcard_fields(entity.get("vcardArray"))
            for email in sorted(set(emails)):
                await self.emit_event(
                    email,
                    "EMAIL_ADDRESS",
                    parent=event,
                    tags=["rdap-contact"],
                    context=f"{{module}} extracted RDAP contact email for {query}",
                )
            for org in sorted(set(orgs)):
                await self.emit_event(
                    org,
                    "ORG_STUB",
                    parent=event,
                    tags=["rdap-org"],
                    context=f"{{module}} extracted RDAP organization for {query}",
                )

        if event.type != "DNS_NAME":
            return

        # Nameservers
        for ns in data.get("nameservers") or []:
            if isinstance(ns, dict) and ns.get("ldhName"):
                await self.emit_event(
                    str(ns["ldhName"]).strip().rstrip(".").lower(),
                    "DNS_NAME",
                    parent=event,
                    tags=["ns-record", "rdap-nameserver"],
                    context=f"{{module}} discovered nameserver via RDAP for {query}",
                )

        # Check registrar transfer lock status
        statuses = [str(s).lower().replace(" ", "") for s in (data.get("status") or [])]
        if statuses and "clienttransferprohibited" not in statuses and "servertransferprohibited" not in statuses:
            await self.emit_event(
                {
                    "name": "Missing Domain Transfer Lock",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "host": query,
                    "description": (
                        f"Domain {query} does not report clientTransferProhibited/serverTransferProhibited "
                        f"in RDAP status ({', '.join(data.get('status') or [])})"
                    ),
                },
                "FINDING",
                parent=event,
                tags=["severity-medium", "domain-transfer-unlocked"],
                context="{module} detected missing registrar transfer lock on {event.host}",
            )

        # Check upcoming domain expiration
        now = dt.datetime.now(dt.timezone.utc)
        for ev in data.get("events") or []:
            if not isinstance(ev, dict):
                continue
            if str(ev.get("eventAction", "")).lower() == "expiration":
                exp_dt = _parse_iso_dt(str(ev.get("eventDate", "")))
                if exp_dt is not None:
                    days_left = (exp_dt - now).days
                    if days_left <= self.expiry_warn_days:
                        await self.emit_event(
                            {
                                "name": "Domain Expiring Soon",
                                "severity": "HIGH",
                                "confidence": "HIGH",
                                "host": query,
                                "description": (
                                    f"Domain {query} expires in {days_left} days ({exp_dt.date().isoformat()})"
                                ),
                            },
                            "FINDING",
                            parent=event,
                            tags=["severity-high", "domain-expiring"],
                            context="{module} detected imminent domain expiration on {event.host}",
                        )
