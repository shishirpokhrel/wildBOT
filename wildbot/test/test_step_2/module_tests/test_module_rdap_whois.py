import datetime as dt
import json

from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_URL


class TestRDAP_Whois(ModuleTestBase):
    targets = ["rdaptest.notreal"]
    modules_overrides = ["rdap_whois"]
    config_overrides = {
        "modules": {
            "rdap_whois": {
                "rdap_base_url": HTTPSERVER_URL,
                "expiry_warn_days": 30,
            }
        }
    }

    async def setup_after_prep(self, module_test):
        await module_test.mock_dns(
            {
                "rdaptest.notreal": {"A": ["127.0.0.15"]},
                "ns1.rdaptest.notreal": {"A": ["127.0.0.16"]},
            }
        )
        soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rdap_payload = {
            "ldhName": "rdaptest.notreal",
            "status": ["active"],
            "nameservers": [{"ldhName": "ns1.rdaptest.notreal"}],
            "events": [{"eventAction": "expiration", "eventDate": soon}],
            "entities": [
                {
                    "vcardArray": [
                        "vcard",
                        [
                            ["fn", {}, "text", "Acme Corp"],
                            ["email", {}, "text", "security@rdaptest.notreal"],
                        ],
                    ]
                }
            ],
        }
        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/domain/rdaptest.notreal"},
            respond_args={
                "response_data": json.dumps(rdap_payload),
                "headers": {"Content-Type": "application/rdap+json"},
            },
        )

    def check(self, module_test, events):
        assert any(e.type == "EMAIL_ADDRESS" and e.data == "security@rdaptest.notreal" for e in events)
        assert any(e.type == "ORG_STUB" and e.data == "Acme Corp" for e in events)
        assert any(e.type == "DNS_NAME" and e.data == "ns1.rdaptest.notreal" for e in events)
        findings = [e for e in events if e.type == "FINDING"]
        descs = [str(e.data.get("description", "")) for e in findings]
        assert any("expires in" in d for d in descs), f"Missing expiry finding in {descs}"
        assert any("clientTransferProhibited" in d for d in descs), f"Missing lock finding in {descs}"
