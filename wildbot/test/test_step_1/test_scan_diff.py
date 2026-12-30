import json
import os
import time

import pytest

from wildbot.core.helpers.scan_diff import (
    DEFAULT_DIFF_EVENT_TYPES,
    compute_scan_diff,
    extract_scan_targets,
    find_latest_baseline,
    load_events_from_ndjson,
)


def _write_ndjson(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")


def test_scan_diff_added_removed_changed_and_unchanged(tmp_path):
    base_file = tmp_path / "base" / "output.json"
    curr_file = tmp_path / "curr" / "output.json"

    _write_ndjson(
        base_file,
        [
            {"type": "SCAN", "data": "scan1", "data_json": {"target": {"target": ["example.com"]}}},
            {
                "type": "DNS_NAME",
                "data": "WWW.EXAMPLE.COM",
                "tags": ["a-record", "in-scope"],
                "timestamp": "2026-01-01T00:00:00Z",
                "uuid": "uuid-1",
            },
            {
                "type": "DNS_NAME",
                "data": "old.example.com",
                "tags": ["a-record"],
            },
            {
                "type": "OPEN_TCP_PORT",
                "data": "www.example.com:443",
                "tags": ["in-scope"],
            },
            {
                "type": "TECHNOLOGY",
                "data": {"host": "www.example.com", "technology": "nginx", "url": "https://www.example.com/"},
                "tags": ["in-scope"],
            },
        ],
    )

    _write_ndjson(
        curr_file,
        [
            {"type": "SCAN", "data": "scan2", "data_json": {"target": {"target": ["example.com"]}}},
            # Same DNS_NAME with different casing, timestamp, uuid -> unchanged
            {
                "type": "DNS_NAME",
                "data": "www.example.com",
                "tags": ["in-scope", "a-record"],
                "timestamp": "2026-01-02T00:00:00Z",
                "uuid": "uuid-999",
            },
            # Newly exposed subdomain -> added
            {
                "type": "DNS_NAME",
                "data": "dev.example.com",
                "tags": ["a-record", "in-scope"],
            },
            # Same port with new tag -> changed
            {
                "type": "OPEN_TCP_PORT",
                "data": "www.example.com:443",
                "tags": ["in-scope", "cdn-cloudflare"],
            },
            # Same dict event with different key order -> unchanged
            {
                "type": "TECHNOLOGY",
                "data": {"url": "https://www.example.com/", "technology": "nginx", "host": "www.example.com"},
                "tags": ["in-scope"],
            },
            # New vulnerability -> added
            {
                "type": "VULNERABILITY",
                "data": {"host": "dev.example.com", "severity": "HIGH", "description": "Exposed admin panel"},
                "tags": ["in-scope"],
            },
        ],
    )

    base_records = load_events_from_ndjson(base_file, event_types=DEFAULT_DIFF_EVENT_TYPES)
    curr_records = load_events_from_ndjson(curr_file, event_types=DEFAULT_DIFF_EVENT_TYPES)
    diff = compute_scan_diff(base_records, curr_records, baseline_label="base", current_label="curr")

    assert diff.has_changes is True
    assert diff.unchanged_count == 2
    assert [(r.event_type, r.key) for r in diff.added] == [
        ("DNS_NAME", "dev.example.com"),
        ("VULNERABILITY", '{"description":"Exposed admin panel","host":"dev.example.com","severity":"HIGH"}'),
    ]
    assert [(r.event_type, r.key) for r in diff.removed] == [
        ("DNS_NAME", "old.example.com"),
    ]
    assert len(diff.changed) == 1
    assert diff.changed[0].event_type == "OPEN_TCP_PORT"
    assert diff.changed[0].added_tags == ("cdn-cloudflare",)
    assert diff.changed[0].removed_tags == ()

    # Verify serialization formats
    as_dict = json.loads(diff.to_json())
    assert as_dict["totals"] == {"added": 2, "removed": 1, "changed": 1, "unchanged": 2}
    md = diff.to_markdown()
    assert "## Added" in md
    assert "dev.example.com" in md
    assert "old.example.com" in md
    assert "+cdn-cloudflare" in md
    txt = diff.to_text()
    assert "+ [DNS_NAME] dev.example.com" in txt
    assert "- [DNS_NAME] old.example.com" in txt
    assert "~ [OPEN_TCP_PORT] www.example.com:443 (+cdn-cloudflare)" in txt


def test_scan_diff_no_changes(tmp_path):
    f1 = tmp_path / "run1" / "output.json"
    f2 = tmp_path / "run2" / "output.json"
    events = [{"type": "DNS_NAME", "data": "example.com", "tags": ["in-scope"]}]
    _write_ndjson(f1, events)
    _write_ndjson(f2, events)

    diff = compute_scan_diff(load_events_from_ndjson(f1), load_events_from_ndjson(f2))
    assert diff.has_changes is False
    assert diff.one_line_summary() == "No attack surface changes detected"
    assert "No attack surface changes detected" in diff.to_markdown()


def test_find_latest_baseline_filters_by_target_and_excludes_current(tmp_path):
    older = tmp_path / "example.com_subs_20260101" / "output.json"
    newer = tmp_path / "example.com_subs_20260102" / "output.json"
    other = tmp_path / "other.org_subs_20260103" / "output.json"
    current = tmp_path / "example.com_subs_20260104" / "output.json"

    _write_ndjson(older, [{"type": "SCAN", "data": "s1", "data_json": {"target": {"target": ["example.com"]}}}])
    _write_ndjson(newer, [{"type": "SCAN", "data": "s2", "data_json": {"target": {"target": ["example.com"]}}}])
    _write_ndjson(other, [{"type": "SCAN", "data": "s3", "data_json": {"target": {"target": ["other.org"]}}}])
    _write_ndjson(current, [{"type": "SCAN", "data": "s4", "data_json": {"target": {"target": ["example.com"]}}}])

    now = time.time()
    os.utime(older, (now - 300, now - 300))
    os.utime(newer, (now - 200, now - 200))
    os.utime(other, (now - 100, now - 100))
    os.utime(current, (now, now))

    assert extract_scan_targets(newer) == ("example.com",)

    found = find_latest_baseline(tmp_path, current_scan_dir=current.parent, targets=["example.com"])
    assert found == newer


def test_load_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_events_from_ndjson(tmp_path / "does_not_exist.json")


def test_launcher_auto_saves_to_results_dir_and_writes_summary(tmp_path):
    import wildbot_cli

    cmd, out_dir = wildbot_cli.build_command(
        "emails",
        ["example.com"],
        extra_args=["-c", "web.http_rate_limit=10", "-om", "diff"],
        scan_name="unit_test_run",
    )
    assert out_dir == wildbot_cli.RESULTS_DIR / "unit_test_run"
    assert "-o" in cmd
    assert str(wildbot_cli.RESULTS_DIR) in cmd
    assert cmd.count("-c") == 1
    assert cmd.count("-om") == 1
    assert "web.http_rate_limit=10" in cmd
    assert "diff" in cmd

    scan_dir = tmp_path / "example.com_subs_20261230"
    _write_ndjson(
        scan_dir / "output.json",
        [
            {"type": "SCAN", "data": "s1", "data_json": {"target": {"target": ["example.com"]}}},
            {"type": "DNS_NAME", "data": "www.example.com", "tags": ["in-scope"]},
            {"type": "DNS_NAME", "data": "api.example.com", "tags": ["in-scope"]},
        ],
    )
    summary_path = wildbot_cli.save_scan_summary(scan_dir)
    assert summary_path == scan_dir / "summary.md"
    assert summary_path.is_file()
    content = summary_path.read_text(encoding="utf-8")
    assert "example.com" in content
    assert "| `DNS_NAME` | 2 |" in content


def test_print_scan_results_summary_prints_emails_and_domains(tmp_path, capsys):
    import wildbot_cli

    scan_dir = tmp_path / "example.com_emails_20261230"
    _write_ndjson(
        scan_dir / "output.json",
        [
            {"type": "EMAIL_ADDRESS", "data": "security@example.com", "tags": ["in-scope"]},
            {"type": "DNS_NAME", "data": "api.example.com", "tags": ["in-scope"]},
            {"type": "DNS_NAME", "data": "www.example.com", "tags": ["in-scope"]},
        ],
    )
    wildbot_cli.print_scan_results_summary(scan_dir)
    out = capsys.readouterr().out
    assert "Discovered Emails (1)" in out
    assert "security@example.com" in out
    assert "Discovered Domains / Subdomains (2)" in out
    assert "api.example.com" in out
    assert "www.example.com" in out


def test_all_launcher_profiles_and_flags_validate_and_bake(monkeypatch):
    import sys
    import wildbot_cli
    from wildbot.scanner.preset import Preset

    all_flags = [
        "--diff",
        "--html",
        "--sarif",
        "--stix",
        "--cef",
        "--correlate",
        "--rate-limit",
        "10",
        "--exclude",
        "bad.example.com",
        "--workspace",
        "acme",
    ]
    dry_run, translated, ws, remaining = wildbot_cli._parse_launcher_flags(all_flags)
    assert dry_run is False
    assert ws == "acme"
    assert remaining == []

    for profile in wildbot_cli.PROFILES:
        cmd, _ = wildbot_cli.build_command(profile, ["example.com"], extra_args=translated, scan_name=f"v_{profile}")
        monkeypatch.setattr(sys, "argv", ["wildbot", *cmd[1:]])
        preset = Preset(_log=False, name=f"v_{profile}")
        preset.parse_args()
        preset.validate()
        preset.bake()
        assert {"diff", "html_report", "sarif", "stix", "cef", "correlate"}.issubset(set(preset.output_modules))
