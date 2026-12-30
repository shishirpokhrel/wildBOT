import html
import re
from urllib.parse import quote, unquote

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.core.helpers.regexes import email_regex
from wildbot.modules.base import BaseModule

_DEFAULT_PATHS = (
    "/",
    "/contact",
    "/contact-us",
    "/about",
    "/about-us",
    "/support",
    "/help",
    "/privacy",
    "/privacy-policy",
    "/terms",
    "/terms-and-conditions",
    "/careers",
    "/.well-known/security.txt",
)

_CONTENT_SUBDOMAINS = ("", "www", "blog", "support", "help", "career", "careers")

_HREF_RE = re.compile(r'href=["\'](https?://[^"\'#\s]+|/[^"\'#\s]+)["\']', re.I)
_LINK_KEYWORDS = (
    "contact",
    "about",
    "support",
    "help",
    "career",
    "blog",
    "team",
    "privacy",
    "terms",
    "press",
    "security",
    "branch",
    "office",
    "location",
)

_MAILTO_RE = re.compile(r"mailto:([^\"'<>?\s]+)", re.I)
_OBFUSCATED_EMAIL_RE = re.compile(
    r"\b([a-zA-Z0-9._%+-]+)\s*(?:\[at\]|\(at\)|\sat\s)\s*([a-zA-Z0-9.-]+(?:\s*(?:\[dot\]|\(dot\)|\sdot\s)\s*[a-zA-Z]{2,})+)\b",
    re.I,
)
_DOT_TOKEN_RE = re.compile(r"\s*(?:\[dot\]|\(dot\)|\sdot\s)\s*", re.I)


def extract_emails_from_text(text: str, domain: str | None = None) -> set[str]:
    """Extract standard, mailto:, and [at]/[dot] obfuscated emails from HTML or plain text."""
    if not text:
        return set()
    decoded = html.unescape(unquote(text))
    found: set[str] = set()

    for match in email_regex.finditer(decoded):
        found.add(match.group(0).strip().rstrip(".,;:").lower())

    for match in _MAILTO_RE.finditer(decoded):
        candidate = match.group(1).strip().rstrip(".,;:").lower()
        if "@" in candidate and "." in candidate.split("@", 1)[1]:
            found.add(candidate)

    for match in _OBFUSCATED_EMAIL_RE.finditer(decoded):
        local = match.group(1).strip().lower()
        dom = _DOT_TOKEN_RE.sub(".", match.group(2).strip().lower())
        if local and "." in dom:
            found.add(f"{local}@{dom}")

    if domain:
        dom_lower = domain.strip().lower()
        found = {e for e in found if e.endswith(f"@{dom_lower}") or e.split("@", 1)[-1].endswith(f".{dom_lower}")}
    return found


def _extract_relevant_links(body: str, base_url: str, domain: str, limit: int = 25) -> list[str]:
    from urllib.parse import urljoin, urlparse

    links: list[str] = []
    seen: set[str] = set()
    dom_lower = domain.lower()
    for match in _HREF_RE.finditer(body or ""):
        raw = html.unescape(match.group(1)).strip()
        full = urljoin(base_url, raw)
        parsed = urlparse(full)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or not (host == dom_lower or host.endswith(f".{dom_lower}")):
            continue
        low = full.lower()
        if any(kw in low for kw in _LINK_KEYWORDS) and full not in seen:
            seen.add(full)
            links.append(full)
            if len(links) >= limit:
                break
    return links


class email_harvester(BaseModule):
    watched_events = ["DNS_NAME"]
    produced_events = ["EMAIL_ADDRESS"]
    flags = ["safe", "email-enum"]
    meta = {
        "description": "Harvest emails from target contact/about pages, security.txt, and keyless search-engine dorking",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        crawl_site: bool = Field(True, description="Crawl common contact/about/support pages on the target domain")
        search_engines: bool = Field(True, description="Query DuckDuckGo HTML for publicly indexed @domain emails")
        strict_domain: bool = Field(True, description="Only emit emails belonging to the target domain or subdomains")
        site_base_url: str = Field("", description="Optional base URL override for site crawling (used in tests)")
        search_url: str = Field(
            "https://html.duckduckgo.com/html/",
            description="Search engine HTML endpoint for keyless email dorking",
        )

    async def setup(self):
        self.crawl_site = bool(self.config.get("crawl_site", True))
        self.search_engines = bool(self.config.get("search_engines", True))
        self.strict_domain = bool(self.config.get("strict_domain", True))
        self.site_base_url = str(self.config.get("site_base_url", "") or "").rstrip("/")
        self.search_url = str(self.config.get("search_url", "https://html.duckduckgo.com/html/") or "").strip()
        return True

    def _incoming_dedup_hash(self, event):
        domain = self.helpers.parent_domain(str(event.host)).lower()
        return hash(domain), f"already harvested emails for {domain}"

    async def _emit_found(self, emails: set[str], event, source_label: str):
        for email in sorted(emails):
            await self.emit_event(
                email,
                "EMAIL_ADDRESS",
                parent=event,
                tags=["email-harvester"],
                context=f"{{module}} harvested {{event.type}} from {source_label}",
            )

    async def handle_event(self, event):
        domain = self.helpers.parent_domain(str(event.host)).lower()
        filter_domain = domain if self.strict_domain else None

        if self.crawl_site:
            if self.site_base_url:
                bases = [self.site_base_url]
            else:
                bases = [f"https://{sub}.{domain}" if sub else f"https://{domain}" for sub in _CONTENT_SUBDOMAINS]

            urls = [f"{base}{path}" for base in bases for path in _DEFAULT_PATHS]
            site_emails: set[str] = set()
            discovered_links: list[str] = []
            seen_urls = set(urls)

            async for url, resp in self.helpers.request_batch_stream(urls, threads=15, raise_error=False):
                if resp is None or getattr(resp, "status_code", 0) != 200:
                    continue
                body = getattr(resp, "text", "") or ""
                site_emails.update(extract_emails_from_text(body, domain=filter_domain))
                for link in _extract_relevant_links(body, url, domain):
                    if link not in seen_urls and len(discovered_links) < 30:
                        seen_urls.add(link)
                        discovered_links.append(link)

            # Follow 1-hop relevant contact/about/blog/terms links found on the pages above
            if discovered_links:
                async for _, resp in self.helpers.request_batch_stream(
                    discovered_links, threads=15, raise_error=False
                ):
                    if resp is None or getattr(resp, "status_code", 0) != 200:
                        continue
                    body = getattr(resp, "text", "") or ""
                    site_emails.update(extract_emails_from_text(body, domain=filter_domain))

                for link in _extract_relevant_links(body, url, domain):
                    if link not in seen_urls and len(discovered_links) < 30:
                        seen_urls.add(link)
                        discovered_links.append(link)

            # Follow 1-hop relevant contact/about/blog/terms links found on the pages above
            if discovered_links:
                async for _, resp in self.helpers.request_batch_stream(discovered_links, threads=15, raise_error=False):
                    if resp is None or getattr(resp, "status_code", 0) != 200:
                        continue
                    body = getattr(resp, "text", "") or ""
                    site_emails.update(extract_emails_from_text(body, domain=filter_domain))

            if site_emails:
                await self._emit_found(site_emails, event, f"website pages on {domain}")

        if self.search_engines and self.search_url:
            query = quote(f'"@{domain}"')
            sep = "&" if "?" in self.search_url else "?"
            dork_url = f"{self.search_url}{sep}q={query}"
            headers = {
                "User-Agent": (
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
                )
            }
            resp = await self.helpers.request(dork_url, headers=headers, raise_error=False)
            if resp is not None and getattr(resp, "status_code", 0) == 200:
                body = getattr(resp, "text", "") or ""
                search_emails = extract_emails_from_text(body, domain=filter_domain)
                if search_emails:
                    await self._emit_found(search_emails, event, f"search dork for @{domain}")
