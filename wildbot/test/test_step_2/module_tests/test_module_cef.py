from .base import ModuleTestBase


class TestCEF(ModuleTestBase):
    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["cef"]

    def check(self, module_test, events):
        cef_file = module_test.scan.home / "output.cef"
        assert cef_file.is_file(), "output.cef was not created"
        lines = [line for line in cef_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert lines, "output.cef is empty"
        assert any(line.startswith("CEF:0|WildBot|WildBot|") and "blacklanternsecurity.com" in line for line in lines)
