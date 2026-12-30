import json

from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL


class TestSARIF(ModuleTestBase):
    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "http_security_audit", "sarif"]

    async def setup_after_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/"},
            respond_args={
                "response_data": "<html><body>hello</body></html>",
                "headers": {
                    "Content-Type": "text/html",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            },
        )

    def check(self, module_test, events):
        sarif_file = module_test.scan.home / "output.sarif"
        assert sarif_file.is_file(), "output.sarif was not created"
        doc = json.loads(sarif_file.read_text(encoding="utf-8"))
        assert doc["version"] == "2.1.0"
        assert len(doc["runs"]) == 1
        results = doc["runs"][0]["results"]
        assert len(results) >= 1
        assert any("CORS" in r["message"]["text"] and r["level"] == "error" for r in results)
