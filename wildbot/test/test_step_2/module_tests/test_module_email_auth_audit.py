from .base import ModuleTestBase


class TestEmail_Auth_Audit(ModuleTestBase):
    targets = ["weakmail.notreal"]
    modules_overrides = ["email_auth_audit"]

    async def setup_after_prep(self, module_test):
        await module_test.mock_dns(
            {
                "weakmail.notreal": {
                    "A": ["127.0.0.10"],
                    "TXT": ['"v=spf1 +all"'],
                },
                "_dmarc.weakmail.notreal": {
                    "TXT": ['"v=DMARC1; p=none; rua=mailto:dmarc@weakmail.notreal"'],
                },
            }
        )

    def check(self, module_test, events):
        findings = [e for e in events if e.type == "FINDING"]
        assert findings, "Expected email_auth_audit to emit FINDING events"
        descs = [str(e.data.get("description", "")) for e in findings]
        assert any("Overly permissive SPF" in d for d in descs), f"Missing SPF finding in {descs}"
        assert any("p=none" in d for d in descs), f"Missing DMARC p=none finding in {descs}"
        assert any(e.type == "EMAIL_ADDRESS" and e.data == "dmarc@weakmail.notreal" for e in events), (
            "Expected DMARC rua email to be emitted as EMAIL_ADDRESS"
        )
