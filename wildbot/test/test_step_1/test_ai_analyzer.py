import json

from wildbot.core.helpers.ai_analyzer import (
    build_qa_prompts,
    build_report_prompts,
    build_scan_digest,
    redact_sensitive_text,
)
from wildbot.core.helpers.llm_client import resolve_llm_config


def test_redact_sensitive_text_masks_tokens_and_jwts():
    raw = (
        "Authorization: Bearer supersecret_token_123456 "
        "api_key=sk-1234567890abcdef123456 "
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456"
    )
    redacted = redact_sensitive_text(raw)
    assert "supersecret_token_123456" not in redacted
    assert "sk-1234567890abcdef123456" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "[REDACTED]" in redacted


def test_build_scan_digest_and_prompts():
    events = [
        {"type": "SCAN", "data": "s1", "data_json": {"target": {"target": ["example.com"]}}},
        {"type": "DNS_NAME", "data": "admin.example.com", "host": "admin.example.com"},
        {
            "type": "FINDING",
            "data": {
                "host": "admin.example.com",
                "name": "Dangerous CORS Policy",
                "severity": "HIGH",
                "description": "Wildcard CORS with token=secret_abcdef12345",
            },
            "host": "admin.example.com",
        },
    ]
    digest = build_scan_digest(events, scan_name="test_run")
    assert digest["targets"] == ["example.com"]
    assert "admin.example.com" in digest["subdomains_sample"]
    assert len(digest["findings"]) == 1
    assert "secret_abcdef12345" not in digest["findings"][0]["description"]

    sys_p, usr_p = build_report_prompts(digest)
    assert "Remediation" in sys_p
    assert "admin.example.com" in usr_p

    qa_sys, qa_usr = build_qa_prompts(digest, "Which admin portals exist?")
    assert "Question: Which admin portals exist?" in qa_usr
    assert "WildBot" in qa_sys


def test_resolve_llm_config_env_detection(monkeypatch):
    for var in (
        "LLM_PROVIDER",
        "LLM_BASE_URL",
        "LLM_API_KEY",
        "LLM_MODEL",
        "OPENAI_BASE_URL",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OLLAMA_URL",
        "WILDBOT_LLM_MODEL",
    ):
        monkeypatch.delenv(var, raising=False)

    assert resolve_llm_config() is None

    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_BASE_URL", "https://custom.llm.local/v1")
    monkeypatch.setenv("LLM_API_KEY", "sk-custom")
    monkeypatch.setenv("LLM_MODEL", "qwen-2.5")
    custom = resolve_llm_config()
    assert custom is not None
    assert custom.provider == "openai"
    assert custom.base_url == "https://custom.llm.local/v1"
    assert custom.model == "qwen-2.5"

    for var in ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setenv("GEMINI_API_KEY", "test-gem-key")
    cfg = resolve_llm_config()
    assert cfg is not None
    assert cfg.provider == "gemini"
    assert cfg.api_key == "test-gem-key"
    assert json.dumps({"model": cfg.model})


def test_dotenv_loader_and_secrets_preset_sync(tmp_path, monkeypatch):
    from wildbot.core.helpers.env_loader import load_dotenv, parse_dotenv, sync_env_to_secrets_preset

    for var in (
        "LLM_PROVIDER",
        "LLM_BASE_URL",
        "LLM_API_KEY",
        "LLM_MODEL",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OLLAMA_URL",
        "GEMINI_API_KEY",
        "SHODAN_API_KEY",
        "HUNTERIO_API_KEY",
        "WILDBOT_DIFF_ALERT_WEBHOOK",
    ):
        monkeypatch.delenv(var, raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        'GEMINI_API_KEY="gem-secret-123"\n'
        "export SHODAN_API_KEY='shodan-456'\n"
        "HUNTERIO_API_KEY=hunter-789 # inline comment\n"
        "EMPTY_KEY=\n",
        encoding="utf-8",
    )

    parsed = parse_dotenv(env_file)
    assert parsed == {
        "GEMINI_API_KEY": "gem-secret-123",
        "SHODAN_API_KEY": "shodan-456",
        "HUNTERIO_API_KEY": "hunter-789",
    }

    load_dotenv(env_file)
    assert "gem-secret-123" == resolve_llm_config().api_key

    preset_out = tmp_path / ".env-secrets.yml"
    written = sync_env_to_secrets_preset(env_file, preset_out)
    assert written == preset_out
    assert preset_out.is_file()
    assert (preset_out.stat().st_mode & 0o777) == 0o600
    text = preset_out.read_text(encoding="utf-8")
    assert "shodan_dns:" in text
    assert 'api_key: "shodan-456"' in text
    assert "hunterio:" in text
    assert 'api_key: "hunter-789"' in text
