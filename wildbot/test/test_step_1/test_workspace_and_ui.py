import json
import threading
import urllib.error
import urllib.request

from wildbot.core.helpers.web_ui import create_web_ui_server
from wildbot.core.helpers.workspace import WorkspaceStore, list_workspaces


def _write_scan(scan_dir, events):
    scan_dir.mkdir(parents=True, exist_ok=True)
    with (scan_dir / "output.json").open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")


def test_workspace_store_ingest_and_query(tmp_path):
    ws_dir = tmp_path / "workspaces"
    store = WorkspaceStore(ws_dir / "acme.db")

    scan1 = tmp_path / "acme_run1"
    scan2 = tmp_path / "acme_run2"
    _write_scan(
        scan1,
        [
            {"type": "SCAN", "data": "s1", "data_json": {"target": {"target": ["acme.com"]}}},
            {"type": "DNS_NAME", "data": "www.acme.com", "host": "www.acme.com", "tags": ["in-scope"]},
            {
                "type": "FINDING",
                "data": {"host": "www.acme.com", "severity": "HIGH", "description": "CORS wildcard"},
                "host": "www.acme.com",
                "tags": ["severity-high"],
            },
        ],
    )
    _write_scan(
        scan2,
        [
            {"type": "SCAN", "data": "s2", "data_json": {"target": {"target": ["acme.com"]}}},
            {"type": "DNS_NAME", "data": "www.acme.com", "host": "www.acme.com", "tags": ["in-scope", "cdn"]},
            {"type": "DNS_NAME", "data": "api.acme.com", "host": "api.acme.com", "tags": ["in-scope"]},
        ],
    )

    r1 = store.ingest_scan_dir(scan1)
    assert r1 == {"ingested": 2, "new_assets": 2}
    r2 = store.ingest_scan_dir(scan2)
    assert r2 == {"ingested": 2, "new_assets": 1}

    st = store.stats()
    assert st["scans"] == 2
    assert st["total_assets"] == 3
    assert st["by_type"]["DNS_NAME"] == 2
    assert st["by_severity"]["HIGH"] == 1

    dns_rows = store.query_assets(event_type="DNS_NAME")
    by_key = {r["key"]: r for r in dns_rows}
    assert by_key["www.acme.com"]["seen_count"] == 2
    assert "cdn" in by_key["www.acme.com"]["tags"]

    high_findings = store.query_assets(severity="HIGH", search="cors")
    assert len(high_findings) == 1

    all_ws = list_workspaces(ws_dir)
    assert len(all_ws) == 1
    assert all_ws[0]["workspace"] == "acme"


def test_web_ui_server_endpoints_and_path_traversal_guard(tmp_path):
    results_dir = tmp_path / "results"
    scans_dir = tmp_path / "scans"
    _write_scan(
        results_dir / "acme_1",
        [{"type": "DNS_NAME", "data": "old.acme.com", "host": "old.acme.com", "tags": ["in-scope"]}],
    )
    _write_scan(
        results_dir / "acme_2",
        [
            {"type": "DNS_NAME", "data": "old.acme.com", "host": "old.acme.com", "tags": ["in-scope"]},
            {"type": "DNS_NAME", "data": "new.acme.com", "host": "new.acme.com", "tags": ["in-scope"]},
        ],
    )

    server = create_web_ui_server(results_dir, scans_dir, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/") as resp:
            assert resp.status == 200
            assert "WildBot Local OSINT" in resp.read().decode("utf-8")

        with urllib.request.urlopen(f"{base}/api/scans") as resp:
            scans = json.loads(resp.read().decode("utf-8"))
            assert {s["name"] for s in scans} == {"acme_1", "acme_2"}

        with urllib.request.urlopen(f"{base}/api/diff?base=results/acme_1&curr=results/acme_2") as resp:
            diff_data = json.loads(resp.read().decode("utf-8"))
            assert diff_data["totals"]["added"] == 1

        with urllib.request.urlopen(f"{base}/scan/results/acme_2/report") as resp:
            report_html = resp.read().decode("utf-8")
            assert "<!DOCTYPE html>" in report_html
            assert "new.acme.com" in report_html

        # Path traversal must be rejected
        try:
            urllib.request.urlopen(f"{base}/api/diff?base=results/../etc&curr=results/acme_2")
            assert False, "Expected HTTP 400 for path traversal"
        except urllib.error.HTTPError as err:
            assert err.code == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
