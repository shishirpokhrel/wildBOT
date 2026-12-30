from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL


class TestHTTP_Security_Audit(ModuleTestBase):
    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "http_security_audit"]

    async def setup_after_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/"},
            respond_args={
                "response_data": "<html><body>audit me</body></html>",
                "headers": {
                    "Content-Type": "text/html",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Set-Cookie": "sessionid=abc123; Path=/",
                },
            },
        )

    def check(self, module_test, events):
        findings = [e for e in events if e.type == "FINDING"]
        assert findings, "Expected http_security_audit to emit FINDING events"
        descs = [str(e.data.get("description", "")) for e in findings]
        assert any("Dangerous CORS policy" in d for d in descs), f"Missing CORS finding in {descs}"
        assert any("Missing HTTP security headers" in d for d in descs), f"Missing headers finding in {descs}"
        assert any("Insecure cookie attributes" in d for d in descs), f"Missing cookie finding in {descs}"
