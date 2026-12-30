import json

from wildbot.core.helpers.report_builder import (
    build_html_report,
    build_html_report_from_scan_dir,
    compute_risk_score,
)


def test_compute_risk_score():
    assert compute_risk_score({}) == (0, "MINIMAL")
    assert compute_risk_score({"LOW": 1}) == (2, "LOW")
    score, rating = compute_risk_score({"HIGH": 2, "MEDIUM": 2})
    assert score == 34
    assert rating == "HIGH"
    score_crit, rating_crit = compute_risk_score({"CRITICAL": 1})
    assert score_crit == 25
    assert rating_crit == "CRITICAL"


def test_build_html_report_escapes_script_injection_and_marks_new_diff():
    events = [
        {
            "type": "DNS_NAME",
            "data": "new.example.com",
            "host": "new.example.com",
            "module": "crt",
            "tags": ["in-scope"],
        },
        {
            "type": "FINDING",
            "data": {
                "host": "new.example.com",
                "severity": "HIGH",
                "description": "</script><img src=x onerror=alert(1)>",
            },
            "host": "new.example.com",
            "module": "http_security_audit",
            "tags": ["severity-high"],
        },
    ]
    diff_data = {
        "totals": {"added": 1, "removed": 0, "changed": 0, "unchanged": 0},
        "added": [{"type": "DNS_NAME", "key": "new.example.com"}],
    }
    rendered = build_html_report(events, scan_name="xss-test", targets=["example.com"], diff_data=diff_data)

    assert "<!DOCTYPE html>" in rendered
    assert "</script><img" not in rendered
    assert "\\u003c/script\\u003e" in rendered
    assert '"is_new": true' in rendered


def test_build_html_report_from_scan_dir(tmp_path):
    scan_dir = tmp_path / "example.com_audit_20261230"
    scan_dir.mkdir()
    (scan_dir / "output.json").write_text(
        json.dumps({"type": "DNS_NAME", "data": "example.com", "host": "example.com", "tags": ["in-scope"]}) + "\n",
        encoding="utf-8",
    )
    out = build_html_report_from_scan_dir(scan_dir)
    assert out == scan_dir / "report.html"
    assert out.is_file()
    assert "example.com" in out.read_text(encoding="utf-8")
