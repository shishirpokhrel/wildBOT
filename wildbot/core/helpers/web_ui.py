from __future__ import annotations

import html
import importlib.util
import json
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

HELPERS_DIR = Path(__file__).resolve().parent


def _load_sibling(name: str, filename: str):
    if name in sys.modules:
        return sys.modules[name]
    path = HELPERS_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load helper {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _scan_dirs(results_dir: Path, legacy_scans_dir: Path) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    for base in (results_dir, legacy_scans_dir):
        if not base.is_dir():
            continue
        for entry in base.iterdir():
            if not entry.is_dir() or entry.name == "workspaces":
                continue
            files = sorted(f.name for f in entry.iterdir() if f.is_file())
            if not files:
                continue
            subs_count = 0
            subs_file = entry / "subdomains.txt"
            if subs_file.is_file():
                subs_count = sum(1 for ln in subs_file.read_text(errors="ignore").splitlines() if ln.strip())
            runs.append(
                {
                    "id": f"{base.name}/{entry.name}",
                    "location": base.name,
                    "name": entry.name,
                    "mtime": entry.stat().st_mtime,
                    "has_json": (entry / "output.json").is_file(),
                    "has_report": (entry / "report.html").is_file(),
                    "has_diff": (entry / "diff.json").is_file(),
                    "subdomains": subs_count,
                    "files": files,
                }
            )
    runs.sort(key=lambda r: r["mtime"], reverse=True)
    return runs


def _resolve_safe_scan_dir(scan_ref: str, results_dir: Path, legacy_scans_dir: Path) -> Path | None:
    parts = [p for p in scan_ref.strip("/").split("/") if p]
    if len(parts) != 2:
        return None
    loc, name = parts
    allowed_roots = {
        results_dir.name: results_dir.resolve(),
        legacy_scans_dir.name: legacy_scans_dir.resolve(),
    }
    root = allowed_roots.get(loc)
    if root is None:
        return None
    candidate = (root / name).resolve()
    if not candidate.is_relative_to(root) or candidate == root or not candidate.is_dir():
        return None
    return candidate


def _index_html() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>WildBot Local Dashboard</title>
<style>
  :root { --bg:#0f172a; --panel:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --accent:#f97316; --accent-hover:#fb923c; --ok:#22c55e; --bad:#ef4444; }
  * { box-sizing: border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  header { padding:20px 32px; border-bottom:1px solid var(--border); background:#162033; display:flex; justify-content:space-between; align-items:center; gap:16px; }
  header h1 { margin:0; font-size:20px; color:#fff; }
  header span { color:var(--muted); font-size:13px; white-space:nowrap; }
  main { max-width:1320px; margin:0 auto; padding:24px 32px 64px; display:grid; gap:24px; }
  section { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:20px 22px; overflow:hidden; }
  h2 { margin:0 0 14px; font-size:16px; color:#fff; }
  .table-wrap { width:100%; overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:13px; table-layout:auto; }
  th, td { text-align:left; padding:12px 14px; border-bottom:1px solid var(--border); vertical-align:middle; }
  th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.05em; white-space:nowrap; }
  tbody tr:last-child td { border-bottom:none; }
  tbody tr:hover td { background:rgba(255,255,255,0.025); }
  td.col-scan { white-space:nowrap; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; }
  th.col-num, td.col-num { text-align:center; white-space:nowrap; width:110px; }
  td.col-files { color:var(--muted); font-size:12px; line-height:1.55; }
  th.col-action, td.col-action { text-align:right; white-space:nowrap; width:130px; }
  a.btn, button { display:inline-flex; align-items:center; justify-content:center; white-space:nowrap; background:var(--accent); color:#0f172a; border:none; border-radius:6px; padding:7px 14px; font-size:12px; font-weight:700; line-height:1.2; text-decoration:none; cursor:pointer; transition:background 0.15s ease; }
  a.btn:hover, button:hover { background:var(--accent-hover); }
  select { background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 12px; font-size:13px; max-width:100%; }
  .row { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:12px; }
  pre { background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:14px; overflow:auto; font-size:12px; max-height:360px; margin:0; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; }
  .card { background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:14px; }
  .muted { color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<header>
  <h1>WildBot Local OSINT &amp; Security Dashboard</h1>
  <span>127.0.0.1 &bull; Offline Local UI</span>
</header>
<main>
  <section>
    <h2>Saved Scan Results</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Scan</th>
            <th class="col-num">Subdomains</th>
            <th>Files</th>
            <th class="col-action">Action</th>
          </tr>
        </thead>
        <tbody id="scans-body"><tr><td colspan="4" class="muted">Loading scans...</td></tr></tbody>
      </table>
    </div>
  </section>
  <section>
    <h2>Attack Surface Diff</h2>
    <div class="row">
      <select id="diff-base"></select>
      <span class="muted">vs.</span>
      <select id="diff-curr"></select>
      <button id="diff-btn">Compare Scans</button>
    </div>
    <pre id="diff-out" class="muted">Select two scans with output.json and click Compare Scans.</pre>
  </section>
  <section>
    <h2>Workspaces</h2>
    <div class="cards" id="ws-cards"><div class="muted">Loading workspaces...</div></div>
  </section>
</main>
<script>
function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]); }
async function init() {
  const scans = await (await fetch("/api/scans")).json();
  const tbody = document.getElementById("scans-body");
  if (!scans.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="muted">No saved scans yet. Run ./run-wildbot to create one.</td></tr>';
  } else {
    tbody.innerHTML = scans.map(s => `<tr>
      <td class="col-scan">${esc(s.id)}</td>
      <td class="col-num">${s.subdomains}</td>
      <td class="col-files">${esc(s.files.join(", "))}</td>
      <td class="col-action">${s.has_json || s.has_report ? `<a class="btn" target="_blank" href="/scan/${encodeURIComponent(s.location)}/${encodeURIComponent(s.name)}/report">Open Report</a>` : '<span class="muted">No JSON</span>'}</td>
    </tr>`).join("");
  }
  const jsonScans = scans.filter(s => s.has_json);
  const opts = jsonScans.map(s => `<option value="${esc(s.id)}">${esc(s.id)}</option>`).join("");
  document.getElementById("diff-base").innerHTML = opts;
  document.getElementById("diff-curr").innerHTML = opts;
  if (jsonScans.length >= 2) {
    document.getElementById("diff-base").selectedIndex = 1;
    document.getElementById("diff-curr").selectedIndex = 0;
  }

  const ws = await (await fetch("/api/workspaces")).json();
  const wsEl = document.getElementById("ws-cards");
  if (!ws.length) {
    wsEl.innerHTML = '<div class="muted">No workspaces yet. Use <code>./run-wildbot workspace create &lt;name&gt;</code>.</div>';
  } else {
    wsEl.innerHTML = ws.map(w => `<div class="card">
      <strong>${esc(w.workspace)}</strong>
      <div class="muted">Scans: ${w.scans} &bull; Assets: ${w.total_assets}</div>
    </div>`).join("");
  }
}
document.getElementById("diff-btn").addEventListener("click", async () => {
  const base = document.getElementById("diff-base").value;
  const curr = document.getElementById("diff-curr").value;
  if (!base || !curr) return;
  const resp = await fetch(`/api/diff?base=${encodeURIComponent(base)}&curr=${encodeURIComponent(curr)}`);
  const data = await resp.json();
  document.getElementById("diff-out").textContent = data.text || JSON.stringify(data, null, 2);
});
init();
</script>
</body>
</html>
"""


def create_web_ui_server(
    results_dir: str | Path,
    legacy_scans_dir: str | Path,
    host: str = "127.0.0.1",
    port: int = 8080,
) -> ThreadingHTTPServer:
    res_path = Path(results_dir).resolve()
    scans_path = Path(legacy_scans_dir).resolve()
    workspaces_dir = res_path / "workspaces"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, obj: Any, status: int = HTTPStatus.OK):
            body = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, content: str, status: int = HTTPStatus.OK):
            body = content.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/":
                self._send_html(_index_html())
                return

            if path == "/api/scans":
                self._send_json(_scan_dirs(res_path, scans_path))
                return

            if path == "/api/workspaces":
                ws_mod = _load_sibling("wildbot_workspace_helper", "workspace.py")
                self._send_json(ws_mod.list_workspaces(workspaces_dir))
                return

            if path == "/api/diff":
                qs = parse_qs(parsed.query)
                base_ref = (qs.get("base") or [""])[0]
                curr_ref = (qs.get("curr") or [""])[0]
                base_dir = _resolve_safe_scan_dir(base_ref, res_path, scans_path)
                curr_dir = _resolve_safe_scan_dir(curr_ref, res_path, scans_path)
                if base_dir is None or curr_dir is None:
                    self._send_json({"error": "Invalid scan reference"}, status=HTTPStatus.BAD_REQUEST)
                    return
                diff_mod = _load_sibling("wildbot_scan_diff", "scan_diff.py")
                try:
                    b_rec = diff_mod.load_events_from_ndjson(base_dir)
                    c_rec = diff_mod.load_events_from_ndjson(curr_dir)
                except FileNotFoundError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                    return
                diff_res = diff_mod.compute_scan_diff(b_rec, c_rec, baseline_label=base_ref, current_label=curr_ref)
                payload = diff_res.to_dict()
                payload["text"] = diff_res.to_text()
                self._send_json(payload)
                return

            if path.startswith("/scan/") and path.endswith("/report"):
                middle = unquote(path[len("/scan/") : -len("/report")])
                scan_dir = _resolve_safe_scan_dir(middle, res_path, scans_path)
                if scan_dir is None:
                    self._send_html("<h1>404 Scan Not Found</h1>", status=HTTPStatus.NOT_FOUND)
                    return
                report_file = scan_dir / "report.html"
                if not report_file.is_file():
                    rb_mod = _load_sibling("wildbot_report_builder", "report_builder.py")
                    generated = rb_mod.build_html_report_from_scan_dir(scan_dir)
                    if generated is None:
                        self._send_html(
                            f"<h1>No report or output.json in {html.escape(scan_dir.name)}</h1>",
                            status=HTTPStatus.NOT_FOUND,
                        )
                        return
                    report_file = generated
                self._send_html(report_file.read_text(encoding="utf-8", errors="ignore"))
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    return _ReusableThreadingHTTPServer((host, int(port)), Handler)
