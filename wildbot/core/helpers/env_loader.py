from __future__ import annotations

import os
from pathlib import Path

# Mapping from .env variable name -> (wildbot_module_name, config_field_name)
ENV_TO_MODULE_CONFIG: dict[str, tuple[str, str]] = {
    # OSINT & Subdomain / Threat Intel APIs
    "SHODAN_API_KEY": ("shodan_dns", "api_key"),
    "VIRUSTOTAL_API_KEY": ("virustotal", "api_key"),
    "SECURITYTRAILS_API_KEY": ("securitytrails", "api_key"),
    "CHAOS_API_KEY": ("chaos", "api_key"),
    "GITHUB_TOKEN": ("github_codesearch", "api_key"),
    "CENSYS_API_ID": ("censys_dns", "api_id"),
    "CENSYS_API_SECRET": ("censys_dns", "api_secret"),
    "HUNTERIO_API_KEY": ("hunterio", "api_key"),
    "DEHASHED_API_KEY": ("dehashed", "api_key"),
    "DEHASHED_EMAIL": ("dehashed", "email"),
    "HIBP_API_KEY": ("hibp", "api_key"),
    "FULLHUNT_API_KEY": ("fullhunt", "api_key"),
    "BEVIGIL_API_KEY": ("bevigil", "api_key"),
    "OTX_API_KEY": ("otx", "api_key"),
    "URLSCAN_API_KEY": ("urlscan", "api_key"),
    # SOC Alerting Webhooks
    "WILDBOT_DIFF_ALERT_WEBHOOK": ("diff", "alert_webhook"),
    "SLACK_WEBHOOK_URL": ("slack", "webhook_url"),
    "DISCORD_WEBHOOK_URL": ("discord", "webhook_url"),
}


def parse_dotenv(env_path: str | Path) -> dict[str, str]:
    """Parse a .env file into a dict of non-empty key/value pairs using Python stdlib only."""
    path = Path(env_path)
    if not path.is_file():
        return {}

    parsed: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        else:
            # Strip inline comments for unquoted values (e.g. KEY=val # comment)
            if " #" in val:
                val = val.split(" #", 1)[0].strip()
        if val:
            parsed[key] = val
    return parsed


def load_dotenv(env_path: str | Path, override: bool = False) -> dict[str, str]:
    """Load key=value entries from a .env file into os.environ."""
    values = parse_dotenv(env_path)
    for key, val in values.items():
        if override or key not in os.environ or not os.environ[key]:
            os.environ[key] = val
    return values


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def sync_env_to_secrets_preset(env_path: str | Path, preset_path: str | Path) -> Path | None:
    """
    Generate a 0600-permission WildBot preset YAML from configured .env OSINT/SOC keys
    so secrets are never passed on the command line.
    """
    values = load_dotenv(env_path)
    module_cfg: dict[str, dict[str, str]] = {}

    for env_key, (mod_name, field_name) in ENV_TO_MODULE_CONFIG.items():
        val = os.environ.get(env_key, "") or values.get(env_key, "")
        if val:
            module_cfg.setdefault(mod_name, {})[field_name] = val

    out = Path(preset_path)
    if not module_cfg:
        if out.exists():
            out.unlink(missing_ok=True)
        return None

    lines = [
        "# Auto-generated from .env (gitignored, mode 0600). Do not commit.",
        "description: Environment secrets loaded from .env",
        "config:",
        "  modules:",
    ]
    for mod_name in sorted(module_cfg):
        lines.append(f"    {mod_name}:")
        for field_name, val in sorted(module_cfg[mod_name].items()):
            lines.append(f"      {field_name}: {_yaml_quote(val)}")

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    return out
