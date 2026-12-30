import json

from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL


class TestAI_Summary(ModuleTestBase):
    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["ai_summary"]
    config_overrides = {
        "modules": {
            "ai_summary": {
                "provider": "openai",
                "api_key": "test-openai-key",
                "model": "gpt-4o-mini",
                "base_url": HTTPSERVER_URL,
            }
        }
    }

    async def setup_after_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={"method": "POST", "uri": "/chat/completions"},
            respond_args={
                "response_data": json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": "## Executive Risk Summary\nLow exposure observed on blacklanternsecurity.com."
                                }
                            }
                        ]
                    }
                ),
                "headers": {"Content-Type": "application/json"},
            },
        )

    def check(self, module_test, events):
        ai_report = module_test.scan.home / "ai_report.md"
        assert ai_report.is_file(), "ai_report.md was not created"
        content = ai_report.read_text(encoding="utf-8")
        assert "Executive Risk Summary" in content
        assert "blacklanternsecurity.com" in content
