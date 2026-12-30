from urllib.parse import urlparse

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.modules.base import BaseModule


class http_security_audit(BaseModule):
    watched_events = ["HTTP_RESPONSE"]
    produced_events = ["FINDING"]
    flags = ["passive", "safe", "web-basic"]
    meta = {
        "description": "Passively audit HTTP responses for missing security headers, dangerous CORS, and insecure cookies",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        check_headers: bool = Field(True, description="Report missing baseline security headers")
        check_cors: bool = Field(True, description="Report dangerous CORS configurations")
        check_cookies: bool = Field(True, description="Report cookies missing HttpOnly/Secure/SameSite flags")

    async def setup(self):
        self.check_headers = bool(self.config.get("check_headers", True))
        self.check_cors = bool(self.config.get("check_cors", True))
        self.check_cookies = bool(self.config.get("check_cookies", True))
        return True

    def _incoming_dedup_hash(self, event):
        url = str(event.data.get("url") or "")
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}".lower() if parsed.netloc else str(event.host).lower()
        return hash(origin), f"already audited HTTP security for {origin}"

    async def handle_event(self, event):
        url = str(event.data.get("url") or "")
        parsed = urlparse(url)
        is_https = parsed.scheme.lower() == "https"
        raw_headers = event.data.get("header-dict") or {}
        headers = {
            str(k).lower(): [str(v) for v in (vals if isinstance(vals, list) else [vals])]
            for k, vals in raw_headers.items()
        }

        if self.check_cors:
            acao = [v.strip() for v in headers.get("access-control-allow-origin", [])]
            acac = [v.strip().lower() for v in headers.get("access-control-allow-credentials", [])]
            if "*" in acao and "true" in acac:
                await self.emit_event(
                    {
                        "name": "Dangerous CORS Policy",
                        "severity": "HIGH",
                        "confidence": "HIGH",
                        "host": str(event.host),
                        "url": url,
                        "description": (
                            f"Dangerous CORS policy on {url}: Access-Control-Allow-Origin: * "
                            f"combined with Access-Control-Allow-Credentials: true"
                        ),
                    },
                    "FINDING",
                    parent=event,
                    tags=["severity-high", "cors-misconfiguration"],
                    context="{module} detected dangerous CORS headers on {event.host}",
                )

        if self.check_headers:
            missing = []
            if is_https and "strict-transport-security" not in headers:
                missing.append("Strict-Transport-Security")
            if "content-security-policy" not in headers:
                missing.append("Content-Security-Policy")
            if (
                "x-frame-options" not in headers
                and "frame-ancestors" not in " ".join(headers.get("content-security-policy", [])).lower()
            ):
                missing.append("X-Frame-Options")
            if "x-content-type-options" not in headers:
                missing.append("X-Content-Type-Options")

            if missing:
                await self.emit_event(
                    {
                        "name": "Missing HTTP Security Headers",
                        "severity": "LOW",
                        "confidence": "HIGH",
                        "host": str(event.host),
                        "url": url,
                        "description": f"Missing HTTP security headers on {url}: {', '.join(missing)}",
                    },
                    "FINDING",
                    parent=event,
                    tags=["severity-low", "missing-security-headers"],
                    context="{module} identified missing HTTP security headers on {event.host}",
                )

        if self.check_cookies:
            cookies = headers.get("set-cookie", [])
            weak_cookies = []
            for cookie in cookies:
                cookie_name = cookie.split("=", 1)[0].strip()
                lower = cookie.lower()
                missing_flags = []
                if "httponly" not in lower:
                    missing_flags.append("HttpOnly")
                if is_https and "secure" not in lower:
                    missing_flags.append("Secure")
                if "samesite" not in lower:
                    missing_flags.append("SameSite")
                if missing_flags:
                    weak_cookies.append(f"{cookie_name} (missing {', '.join(missing_flags)})")

            if weak_cookies:
                await self.emit_event(
                    {
                        "name": "Insecure Cookie Attributes",
                        "severity": "LOW",
                        "confidence": "HIGH",
                        "host": str(event.host),
                        "url": url,
                        "description": f"Insecure cookie attributes on {url}: {'; '.join(weak_cookies[:5])}",
                    },
                    "FINDING",
                    parent=event,
                    tags=["severity-low", "insecure-cookies"],
                    context="{module} identified cookies missing security flags on {event.host}",
                )
