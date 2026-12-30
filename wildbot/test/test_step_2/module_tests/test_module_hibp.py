import json

from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL


class TestHIBP(ModuleTestBase):
    targets = ["ceo@breached.notreal"]
    modules_overrides = ["hibp"]
    config_overrides = {
        "modules": {
            "hibp": {
                "api_key": "test-hibp-key",
                "api_url": HTTPSERVER_URL,
            }
        }
    }

    async def setup_after_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={
                "method": "GET",
                "uri": "/breachedaccount/ceo@breached.notreal",
                "query_string": "truncateResponse=false",
            },
            respond_args={
                "response_data": json.dumps([{"Name": "AcmeBreach2025"}, {"Name": "MegaLeak"}]),
                "headers": {"Content-Type": "application/json"},
            },
        )

    def check(self, module_test, events):
        findings = [e for e in events if e.type == "FINDING"]
        descs = [str(e.data.get("description", "")) for e in findings]
        assert any("AcmeBreach2025" in d and "ceo@breached.notreal" in d for d in descs), (
            f"Missing HIBP breach finding in {descs}"
        )
