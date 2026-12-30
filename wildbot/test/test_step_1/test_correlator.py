import json

from wildbot.core.helpers.correlator import (
    correlations_to_json,
    correlations_to_markdown,
    evaluate_correlations,
    load_correlation_rules,
)


def test_load_builtin_correlation_rules():
    rules = load_correlation_rules()
    rule_ids = {r.id for r in rules}
    assert {"phishing_exposure", "high_risk_web_surface", "cloud_exposure", "exposed_service_risk"}.issubset(rule_ids)


def test_evaluate_phishing_and_web_correlations():
    events = [
        {
            "type": "EMAIL_ADDRESS",
            "data": "alice@example.com",
            "host": "example.com",
            "module": "rdap_whois",
            "tags": ["in-scope"],
        },
        {
            "type": "FINDING",
            "data": {"host": "example.com", "name": "Missing DMARC Record", "severity": "MEDIUM"},
            "host": "example.com",
            "module": "email_auth_audit",
            "tags": ["dmarc-missing", "severity-medium"],
        },
        {
            "type": "URL",
            "data": "https://app.example.com/",
            "host": "app.example.com",
            "module": "http",
            "tags": ["status-200"],
        },
        {
            "type": "FINDING",
            "data": {"host": "app.example.com", "name": "Dangerous CORS Policy", "severity": "HIGH"},
            "host": "app.example.com",
            "module": "http_security_audit",
            "tags": ["cors-misconfiguration", "severity-high"],
        },
    ]

    correlated = evaluate_correlations(events)
    ids = {(c.rule_id, c.scope_key) for c in correlated}
    assert ("phishing_exposure", "example.com") in ids
    assert ("high_risk_web_surface", "app.example.com") in ids

    parsed_json = json.loads(correlations_to_json(correlated, scan_name="test_scan"))
    assert parsed_json["total"] >= 2
    md = correlations_to_markdown(correlated, scan_name="test_scan")
    assert "High Phishing & Email Spoofing Exposure" in md
    assert "Misconfigured Web Attack Surface" in md
