from .base import ModuleTestBase


class TestHTML_Report(ModuleTestBase):
    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["html_report"]

    def check(self, module_test, events):
        report_file = module_test.scan.home / "report.html"
        assert report_file.is_file(), "report.html was not created"
        content = report_file.read_text(encoding="utf-8")
        assert "<!DOCTYPE html>" in content
        assert "blacklanternsecurity.com" in content
        assert "WildBot Security" in content
