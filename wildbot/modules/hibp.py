from urllib.parse import quote

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.modules.base import BaseModule


class hibp(BaseModule):
    watched_events = ["EMAIL_ADDRESS"]
    produced_events = ["FINDING"]
    flags = ["passive", "safe", "email-enum"]
    meta = {
        "description": "Check discovered email addresses against Have I Been Pwned (HIBP) public data breaches",
        "created_date": "2026-12-30",
        "author": "@wildbot",
        "auth_required": True,
    }

    class Config(BaseModuleConfig):
        api_key: str = Field("", description="Have I Been Pwned v3 API key", sensitive=True)
        api_url: str = Field(
            "https://haveibeenpwned.com/api/v3",
            description="Base HIBP API URL",
        )

    async def setup(self):
        self.api_key = str(self.config.get("api_key", "") or "").strip()
        self.api_url = str(self.config.get("api_url", "https://haveibeenpwned.com/api/v3")).rstrip("/")
        if not self.api_key:
            return False, "No HIBP API key configured (modules.hibp.api_key)"
        return True

    async def handle_event(self, event):
        email = str(event.data).strip().lower()
        if "@" not in email:
            return
        url = f"{self.api_url}/breachedaccount/{quote(email, safe='')}?truncateResponse=false"
        headers = {
            "hibp-api-key": self.api_key,
            "User-Agent": "WildBot-OSINT-Scanner",
        }
        resp = await self.helpers.request(url, headers=headers, raise_error=False)
        if resp is None or getattr(resp, "status_code", 0) != 200:
            return
        try:
            breaches = resp.json()
        except Exception:
            return
        if not isinstance(breaches, list) or not breaches:
            return

        breach_names = [str(b.get("Name") or b.get("Title") or "Unknown") for b in breaches if isinstance(b, dict)]
        domain = email.split("@", 1)[1]
        await self.emit_event(
            {
                "name": "Breached Corporate Email Address",
                "severity": "HIGH",
                "confidence": "HIGH",
                "host": domain,
                "description": (
                    f"Email {email} appeared in {len(breach_names)} public data breach(es): "
                    f"{', '.join(breach_names[:10])}"
                ),
            },
            "FINDING",
            parent=event,
            tags=["severity-high", "data-breach", "credential-exposure"],
            context="{module} found breached email address on {event.host}",
        )
