import asyncio
from contextlib import suppress

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.modules.base import BaseModule

DEFAULT_COMMON_PORTS = "21,22,25,53,80,443,445,1433,3306,3389,5432,6379,8000,8080,8443,9200"


def parse_port_spec(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in str(spec or "").split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            bounds = token.split("-", 1)
            try:
                start, end = int(bounds[0]), int(bounds[1])
            except ValueError:
                continue
            for p in range(max(1, start), min(65535, end) + 1):
                ports.add(p)
        else:
            try:
                p = int(token)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                continue
    return sorted(ports)


class tcp_portscan(BaseModule):
    watched_events = ["DNS_NAME", "IP_ADDRESS"]
    produced_events = ["OPEN_TCP_PORT"]
    flags = ["active", "safe", "portscan"]
    meta = {
        "description": "Fast pure-Python async TCP connect port scanner (no root or masscan required)",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    _module_threads = 10

    class Config(BaseModuleConfig):
        ports: str = Field(
            DEFAULT_COMMON_PORTS,
            description="Comma-separated ports or ranges to scan (e.g. '80,443,8000-8010')",
        )
        timeout: float = Field(0.8, description="TCP connect timeout in seconds per port")
        concurrency: int = Field(50, description="Maximum concurrent TCP probes per host")

    async def setup(self):
        self.ports = parse_port_spec(self.config.get("ports", DEFAULT_COMMON_PORTS))
        if not self.ports:
            self.ports = parse_port_spec(DEFAULT_COMMON_PORTS)
        self.timeout = float(self.config.get("timeout", 0.8))
        self.concurrency = max(1, int(self.config.get("concurrency", 50)))
        return True

    def _incoming_dedup_hash(self, event):
        host = str(event.host).strip().lower()
        return hash(host), f"already TCP port-scanned {host}"

    async def _probe_port(self, sem: asyncio.Semaphore, host: str, port: int) -> int | None:
        async with sem:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=self.timeout)
                writer.close()
                with suppress(Exception):
                    await writer.wait_closed()
                return port
            except (OSError, asyncio.TimeoutError):
                return None

    async def handle_event(self, event):
        host = str(event.host).strip()
        if not host:
            return

        sem = asyncio.Semaphore(self.concurrency)
        results = await asyncio.gather(*(self._probe_port(sem, host, p) for p in self.ports))
        open_ports = sorted(p for p in results if p is not None)

        for port in open_ports:
            await self.emit_event(
                f"{host}:{port}",
                "OPEN_TCP_PORT",
                parent=event,
                tags=["open-port", "tcp-portscan"],
                context=f"{{module}} confirmed open TCP port {port} on {host}",
            )
