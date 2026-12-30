import json

from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL


class TestCorrelate(ModuleTestBase):
    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "http_security_audit", "correlate"]

    async def setup_after_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/"},
            respond_args={
                "response_data": "<html><body>correlate</body></html>",
                "headers": {
                    "Content-Type": "text/html",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            },
        )

    def check(self, module_test, events):
        corr_json = module_test.scan.home / "correlations.json"
        corr_md = module_test.scan.home / "correlations.md"
        assert corr_json.is_file(), "correlations.json was not created"
        assert corr_md.is_file(), "correlations.md was not created"

        data = json.loads(corr_json.read_text(encoding="utf-8"))
        assert data["total"] >= 1
        assert any(c["rule_id"] == "high_risk_web_surface" for c in data["correlations"])
