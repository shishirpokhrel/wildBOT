from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_name TEXT PRIMARY KEY,
    scan_path TEXT NOT NULL,
    targets TEXT NOT NULL DEFAULT '',
    ingested_at TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS assets (
    event_type TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    display TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    module TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    last_scan TEXT NOT NULL,
    PRIMARY KEY (event_type, asset_key)
);

CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(event_type);
CREATE INDEX IF NOT EXISTS idx_assets_host ON assets(host);
CREATE INDEX IF NOT EXISTS idx_assets_severity ON assets(severity);
"""

_IGNORED_TYPES = {"SCAN", "FINISHED"}
_CASE_INSENSITIVE = {"DNS_NAME", "DNS_NAME_UNRESOLVED", "EMAIL_ADDRESS", "IP_ADDRESS", "OPEN_TCP_PORT"}


def sanitize_workspace_name(name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", name.strip()).strip("_")
    if not cleaned:
        raise ValueError("Workspace name must contain at least one alphanumeric character")
    return cleaned


class WorkspaceStore:
    """Recon-ng-style persistent SQLite workspace for multi-scan asset tracking and querying."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _canonical_key(event_type: str, data: Any) -> tuple[str, str]:
        if isinstance(data, str):
            disp = data.strip()
            key = disp.lower() if event_type in _CASE_INSENSITIVE else disp
            return key, disp
        if isinstance(data, dict):
            key = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
            disp = str(data.get("description") or data.get("url") or data.get("technology") or key)
            return key, disp
        disp = str(data).strip()
        return disp, disp

    @staticmethod
    def _extract_severity(raw: dict[str, Any]) -> str:
        data = raw.get("data") if raw.get("data") is not None else raw.get("data_json")
        if isinstance(data, dict) and data.get("severity"):
            return str(data["severity"]).strip().upper()
        for tag in raw.get("tags") or []:
            t = str(tag).upper()
            if t.startswith("SEVERITY-"):
                return t.split("-", 1)[1]
        return ""

    def ingest_scan_dir(self, scan_dir: str | Path) -> dict[str, int]:
        scan_path = Path(scan_dir)
        json_path = scan_path / "output.json" if scan_path.is_dir() else scan_path
        if not json_path.is_file():
            raise FileNotFoundError(f"output.json not found at {json_path}")

        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        scan_name = scan_path.name if scan_path.is_dir() else json_path.parent.name
        targets: list[str] = []
        ingested = 0
        new_assets = 0

        with self._connect() as conn:
            with json_path.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        obj = json.loads(stripped)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    ev_type = str(obj.get("type", "")).upper()
                    if ev_type == "SCAN":
                        dj = obj.get("data_json") or obj.get("data") or {}
                        if isinstance(dj, dict):
                            t = (dj.get("target") or {}).get("target") or []
                            targets = sorted({str(x) for x in t})
                        continue
                    raw_data = obj.get("data") if obj.get("data") is not None else obj.get("data_json")
                    if not ev_type or ev_type in _IGNORED_TYPES or raw_data is None:
                        continue

                    asset_key, display = self._canonical_key(ev_type, raw_data)
                    host = str(obj.get("host") or "")
                    module = str(obj.get("module") or "")
                    severity = self._extract_severity(obj)
                    tags_list = sorted({str(t) for t in (obj.get("tags") or []) if str(t).strip()})

                    existing = conn.execute(
                        "SELECT tags, seen_count FROM assets WHERE event_type = ? AND asset_key = ?",
                        (ev_type, asset_key),
                    ).fetchone()

                    if existing is None:
                        conn.execute(
                            """
                            INSERT INTO assets
                                (event_type, asset_key, display, host, module, severity, tags, first_seen, last_seen, seen_count, last_scan)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                            """,
                            (
                                ev_type,
                                asset_key,
                                display,
                                host,
                                module,
                                severity,
                                json.dumps(tags_list),
                                now,
                                now,
                                scan_name,
                            ),
                        )
                        new_assets += 1
                    else:
                        old_tags = set(json.loads(existing["tags"] or "[]"))
                        merged_tags = sorted(old_tags | set(tags_list))
                        conn.execute(
                            """
                            UPDATE assets
                            SET display = ?, host = COALESCE(NULLIF(?, ''), host),
                                severity = COALESCE(NULLIF(?, ''), severity),
                                tags = ?, last_seen = ?, seen_count = seen_count + 1, last_scan = ?
                            WHERE event_type = ? AND asset_key = ?
                            """,
                            (display, host, severity, json.dumps(merged_tags), now, scan_name, ev_type, asset_key),
                        )
                    ingested += 1

            conn.execute(
                """
                INSERT INTO scans (scan_name, scan_path, targets, ingested_at, event_count)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scan_name) DO UPDATE SET
                    scan_path = excluded.scan_path,
                    targets = excluded.targets,
                    ingested_at = excluded.ingested_at,
                    event_count = excluded.event_count
                """,
                (scan_name, str(scan_path), ", ".join(targets), now, ingested),
            )
            conn.commit()

        return {"ingested": ingested, "new_assets": new_assets}

    def query_assets(
        self,
        event_type: str | None = None,
        host: str | None = None,
        search: str | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.strip().upper())
        if host:
            clauses.append("LOWER(host) LIKE ?")
            params.append(f"%{host.strip().lower()}%")
        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().upper())
        if search:
            clauses.append("(LOWER(display) LIKE ? OR LOWER(host) LIKE ? OR LOWER(tags) LIKE ?)")
            needle = f"%{search.strip().lower()}%"
            params.extend([needle, needle, needle])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM assets {where} ORDER BY last_seen DESC, event_type ASC LIMIT ?"
        params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            {
                "event_type": r["event_type"],
                "key": r["asset_key"],
                "display": r["display"],
                "host": r["host"],
                "module": r["module"],
                "severity": r["severity"],
                "tags": json.loads(r["tags"] or "[]"),
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
                "seen_count": r["seen_count"],
                "last_scan": r["last_scan"],
            }
            for r in rows
        ]

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            scans = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
            total_assets = conn.execute("SELECT COUNT(*) AS c FROM assets").fetchone()["c"]
            by_type = {
                r["event_type"]: r["c"]
                for r in conn.execute(
                    "SELECT event_type, COUNT(*) AS c FROM assets GROUP BY event_type ORDER BY c DESC"
                ).fetchall()
            }
            by_sev = {
                r["severity"]: r["c"]
                for r in conn.execute(
                    "SELECT severity, COUNT(*) AS c FROM assets WHERE severity != '' GROUP BY severity ORDER BY c DESC"
                ).fetchall()
            }
        return {
            "workspace": self.db_path.stem,
            "db_path": str(self.db_path),
            "scans": scans,
            "total_assets": total_assets,
            "by_type": by_type,
            "by_severity": by_sev,
        }


def list_workspaces(workspaces_dir: str | Path) -> list[dict[str, Any]]:
    root = Path(workspaces_dir)
    if not root.is_dir():
        return []
    result: list[dict[str, Any]] = []
    for db_file in sorted(root.glob("*.db")):
        try:
            result.append(WorkspaceStore(db_file).stats())
        except sqlite3.Error:
            continue
    return result
