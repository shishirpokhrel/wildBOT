import json
from pathlib import Path

from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL, WILDBOT_TEST_DIR

BASELINE_FILE = Path(WILDBOT_TEST_DIR) / "diff_test_baseline.json"


class TestDiff(ModuleTestBase):
    targets = ["blacklanternsecurity.com"]
    config_overrides = {
        "modules": {
            "diff": {
                "baseline": str(BASELINE_FILE),
                "write_markdown": True,
            }
        }
    }

    async def setup_before_prep(self, module_test):
        BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)
        baseline_events = [
            {
                "type": "SCAN",
                "data": "baseline_scan",
                "data_json": {"target": {"target": ["blacklanternsecurity.com"]}},
            },
            {
                "type": "DNS_NAME",
                "data": "removed.blacklanternsecurity.com",
                "tags": ["a-record", "in-scope"],
            },
        ]
        with BASELINE_FILE.open("w", encoding="utf-8") as fh:
            for ev in baseline_events:
                fh.write(json.dumps(ev) + "\n")

    def check(self, module_test, events):
        diff_json_file = module_test.scan.home / "diff.json"
        diff_md_file = module_test.scan.home / "diff.md"

        assert diff_json_file.is_file(), "diff.json was not created"
        assert diff_md_file.is_file(), "diff.md was not created"

        data = json.loads(diff_json_file.read_text(encoding="utf-8"))
        assert data["has_changes"] is True

        added_dns = [r["key"] for r in data["added"] if r["type"] == "DNS_NAME"]
        removed_dns = [r["key"] for r in data["removed"] if r["type"] == "DNS_NAME"]

        assert "blacklanternsecurity.com" in added_dns
        assert "removed.blacklanternsecurity.com" in removed_dns

        md_text = diff_md_file.read_text(encoding="utf-8")
        assert "blacklanternsecurity.com" in md_text
        assert "removed.blacklanternsecurity.com" in md_text


class TestDiffAutoNoBaseline(ModuleTestBase):
    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["diff"]
    config_overrides = {
        "modules": {
            "diff": {
                "baseline": "auto",
                "write_markdown": False,
            }
        }
    }

    def check(self, module_test, events):
        diff_json_file = module_test.scan.home / "diff.json"
        diff_md_file = module_test.scan.home / "diff.md"

        assert diff_json_file.is_file(), "diff.json was not created"
        assert not diff_md_file.exists(), "diff.md should not be created when write_markdown=False"

        data = json.loads(diff_json_file.read_text(encoding="utf-8"))
        assert data["totals"]["removed"] == 0
        added_dns = [r["key"] for r in data["added"] if r["type"] == "DNS_NAME"]
        assert "blacklanternsecurity.com" in added_dns


class TestDiffDriftWebhook(ModuleTestBase):
    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["diff"]
    config_overrides = {
        "modules": {
            "diff": {
                "baseline": "auto",
                "write_markdown": False,
                "alert_webhook": f"{HTTPSERVER_URL}/drift-alert",
                "alert_on_types": ["DNS_NAME"],
            }
        }
    }

    async def setup_after_prep(self, module_test):
        self.received_payloads = []

        def _handler(request):
            self.received_payloads.append(json.loads(request.get_data(as_text=True)))
            from werkzeug.wrappers import Response

            return Response('{"ok": true}', status=200, mimetype="application/json")

        module_test.httpserver.expect_request("/drift-alert", method="POST").respond_with_handler(_handler)

    def check(self, module_test, events):
        assert len(self.received_payloads) == 1, "Expected exactly one drift alert webhook POST"
        payload = self.received_payloads[0]
        assert payload["event"] == "wildbot.attack_surface_drift"
        assert payload["diff"]["has_changes"] is True
