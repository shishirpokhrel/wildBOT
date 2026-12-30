from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL


class TestEmail_Harvester(ModuleTestBase):
    targets = ["harvest.notreal"]
    modules_overrides = ["email_harvester"]
    config_overrides = {
        "modules": {
            "email_harvester": {
                "site_base_url": HTTPSERVER_URL,
                "search_url": f"{HTTPSERVER_URL}/search",
                "strict_domain": True,
            }
        }
    }

    async def setup_after_prep(self, module_test):
        await module_test.mock_dns({"harvest.notreal": {"A": ["127.0.0.19"]}})
        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/contact"},
            respond_args={
                "response_data": (
                    "<html><body>"
                    "<a href='mailto:support@harvest.notreal'>Support</a>"
                    "<p>Reach sales at sales [at] harvest [dot] notreal</p>"
                    "<p>Ignore thirdparty@other.com</p>"
                    "</body></html>"
                ),
                "headers": {"Content-Type": "text/html"},
            },
        )
        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/search"},
            respond_args={
                "response_data": "<html><body>Press contact: press@harvest.notreal</body></html>",
                "headers": {"Content-Type": "text/html"},
            },
        )

    def check(self, module_test, events):
        emails = {e.data for e in events if e.type == "EMAIL_ADDRESS"}
        assert "support@harvest.notreal" in emails
        assert "sales@harvest.notreal" in emails
        assert "press@harvest.notreal" in emails
        assert "thirdparty@other.com" not in emails
