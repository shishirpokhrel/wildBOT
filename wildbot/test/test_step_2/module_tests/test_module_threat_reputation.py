from .base import ModuleTestBase


class TestThreat_Reputation(ModuleTestBase):
    targets = ["badhost.notreal"]
    modules_overrides = ["threat_reputation"]
    config_overrides = {
        "modules": {
            "threat_reputation": {
                "ip_dnsbls": ["zen.spamhaus.org"],
                "domain_dnsbls": ["dbl.spamhaus.org"],
                "include_private_ips": True,
            }
        }
    }

    async def setup_after_prep(self, module_test):
        await module_test.mock_dns(
            {
                "badhost.notreal": {"A": ["127.0.0.42"]},
                "badhost.notreal.dbl.spamhaus.org": {"A": ["127.0.1.2"]},
                "42.0.0.127.zen.spamhaus.org": {"A": ["127.0.0.2"]},
            }
        )

    def check(self, module_test, events):
        findings = [e for e in events if e.type == "FINDING"]
        descs = [str(e.data.get("description", "")) for e in findings]
        assert any("dbl.spamhaus.org" in d for d in descs), f"Missing domain DNSBL finding in {descs}"
