import json

from .base import ModuleTestBase


class TestSTIX(ModuleTestBase):
    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["stix"]

    def check(self, module_test, events):
        stix_file = module_test.scan.home / "output.stix.json"
        assert stix_file.is_file(), "output.stix.json was not created"
        bundle = json.loads(stix_file.read_text(encoding="utf-8"))
        assert bundle["type"] == "bundle"
        objects = bundle["objects"]
        assert any(o["type"] == "domain-name" and o["value"] == "blacklanternsecurity.com" for o in objects)
