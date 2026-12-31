#!/usr/bin/env python3
"""
WildBot Easy Launcher
A friendly interactive & shortcut wrapper around WildBot.
"""

from __future__ import annotations

import datetime as dt
import errno
import importlib.util
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path


def _use_color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR", "")


def _c(text: str, code: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _colorize_diff_text(rendered: str) -> str:
    if not _use_color():
        return rendered
    colored_lines: list[str] = []
    for line in rendered.splitlines():
        if line.startswith("  + "):
            colored_lines.append(_c(line, "1;38;5;82"))  # green
        elif line.startswith("  - "):
            colored_lines.append(_c(line, "1;38;5;196"))  # red
        elif line.startswith("  ~ "):
            colored_lines.append(_c(line, "1;38;5;214"))  # amber
        elif line.startswith(("Baseline:", "Current:", "Totals:")):
            colored_lines.append(_c(line, "1;38;5;51"))  # cyan
        elif line in ("Added:", "Removed:", "Changed:"):
            colored_lines.append(_c(line, "1;97"))
        else:
            colored_lines.append(line)
    return "\n".join(colored_lines)


ROOT_DIR = Path(__file__).resolve().parent
WILDBOT_BIN = ROOT_DIR / ".venv" / "bin" / "wildbot"
ENV_FILE = ROOT_DIR / ".env"
PRESETS_DIR = ROOT_DIR / "presets"
RESULTS_DIR = ROOT_DIR / "results"
WORKSPACES_DIR = RESULTS_DIR / "workspaces"
SCANS_DIR = ROOT_DIR / "scans"  # legacy location, still readable by results/diff
API_KEYS_PRESET = PRESETS_DIR / "api-keys.yml"
ENV_SECRETS_PRESET = PRESETS_DIR / ".env-secrets.yml"

PROFILES: dict[str, dict[str, object]] = {
    "passive": {
        "number": "1",
        "label": "Quick Passive Recon (safe, no direct traffic to target)",
        "args": ["-p", str(PRESETS_DIR / "quick-passive.yml"), "-rf", "passive"],
    },
    "subs": {
        "number": "2",
        "label": "Subdomain + Open Ports (passive APIs + DNS brute-force + TCP port scan)",
        "args": [
            "-p",
            "subdomain-enum",
            "-m",
            "tcp_portscan",
            "-c",
            "dns.minimal=true",
            "-om",
            "txt",
            "json",
            "subdomains",
        ],
    },
    "subs-fast": {
        "number": "3",
        "label": "Fast Subdomain + Open Ports (passive APIs + TCP port scan, no brute-force)",
        "args": [
            "-p",
            "subdomain-enum",
            "-rf",
            "passive",
            "-m",
            "tcp_portscan",
            "-em",
            "dnsbrute",
            "dnsbrute_mutations",
            "-c",
            "dns.minimal=true",
            "-om",
            "txt",
            "json",
            "subdomains",
        ],
    },
    "web": {
        "number": "4",
        "label": "Web & Tech Recon (HTTP probing, tech detection, spider)",
        "args": ["-p", "web", "tech-detect", "spider", "-em", "fingerprintx", "-om", "txt", "json"],
    },
    "emails": {
        "number": "5",
        "label": "Email Finder (emails only: contact/blog/career pages, search dorking, DNS, passive APIs)",
        "args": [
            "-p",
            "email-enum",
            "-m",
            "email_harvester",
            "securitytxt",
            "-c",
            "dns.minimal=true",
            "-om",
            "txt",
            "json",
            "emails",
        ],
    },
    "cloud": {
        "number": "6",
        "label": "Cloud Asset Finder (cloud storage buckets & tenants)",
        "args": [
            "-p",
            "cloud-enum",
            "-em",
            "dnsbrute",
            "dnsbrute_mutations",
            "wayback",
            "-c",
            "dns.minimal=true",
            "-om",
            "txt",
            "json",
        ],
    },
    "audit": {
        "number": "7",
        "label": "Security Audit (web, headers/CORS/cookies, SPF/DMARC, BadDNS, HTML + SARIF)",
        "args": ["-p", str(PRESETS_DIR / "audit.yml")],
    },
    "full": {
        "number": "8",
        "label": "Full Attack Surface (subdomains + web + tech + cloud + emails)",
        "args": ["-p", str(PRESETS_DIR / "full-recon.yml")],
    },
}


def sanitize_name(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", value.strip())
    return cleaned.strip("_") or "scan"


def ensure_wildbot() -> list[str]:
    if WILDBOT_BIN.exists():
        return [str(WILDBOT_BIN)]
    return ["uv", "run", "--project", str(ROOT_DIR), "wildbot"]


_MERGEABLE_FLAGS = {"-c", "-om", "-m", "-em", "-p", "-b", "-f", "-rf", "-ef"}


def _merge_flag_groups(args: list[str]) -> list[str]:
    """Merge repeated multi-value WildBot flags (e.g., multiple -c or -om) into one flag each."""
    merged_values: dict[str, list[str]] = {}
    order: list[str] = []
    passthrough: list[str] = []

    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in _MERGEABLE_FLAGS:
            if tok not in merged_values:
                merged_values[tok] = []
                order.append(tok)
            idx += 1
            while idx < len(args) and not args[idx].startswith("-"):
                if args[idx] not in merged_values[tok]:
                    merged_values[tok].append(args[idx])
                idx += 1
        else:
            passthrough.append(tok)
            idx += 1

    result: list[str] = []
    for flag in order:
        if merged_values[flag]:
            result.append(flag)
            result.extend(merged_values[flag])
    result.extend(passthrough)
    return result


def build_command(
    profile_key: str,
    targets: list[str],
    extra_args: list[str] | None = None,
    scan_name: str | None = None,
) -> tuple[list[str], Path]:
    profile = PROFILES[profile_key]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    target_slug = sanitize_name(targets[0]) if targets else "target"
    name = scan_name or f"{target_slug}_{profile_key}_{timestamp}"

    raw_flags: list[str] = [
        *list(profile["args"]),  # type: ignore[arg-type]
    ]
    env_preset = _init_env()
    if env_preset is not None and env_preset.exists():
        raw_flags.extend(["-p", str(env_preset)])
    if API_KEYS_PRESET.exists():
        raw_flags.extend(["-p", str(API_KEYS_PRESET)])
    if extra_args:
        raw_flags.extend(extra_args)

    cmd = ensure_wildbot() + [
        "-t",
        *targets,
        *_merge_flag_groups(raw_flags),
        "-o",
        str(RESULTS_DIR),
        "-n",
        name,
        "-y",
        "--force",
    ]

    return cmd, RESULTS_DIR / name


def _all_result_dirs() -> list[Path]:
    dirs: list[Path] = []
    for base in (RESULTS_DIR, SCANS_DIR):
        if base.exists():
            dirs.extend(p for p in base.iterdir() if p.is_dir() and p.name != "workspaces")
    return sorted(dirs, key=lambda p: p.stat().st_mtime, reverse=True)


def list_results() -> int:
    runs = _all_result_dirs()
    if not runs:
        print("No scans found yet. Run `./run-wildbot` to start your first scan.")
        return 0

    print(f"Saved scan results (primary folder: {RESULTS_DIR}):\n")
    for idx, run_dir in enumerate(runs[:20], start=1):
        files = sorted(f.name for f in run_dir.iterdir() if f.is_file())
        sub_count = ""
        subs_file = run_dir / "subdomains.txt"
        if subs_file.exists():
            count = sum(1 for line in subs_file.read_text(errors="ignore").splitlines() if line.strip())
            sub_count = f" | subdomains: {count}"
        location = run_dir.parent.name
        print(f"  {idx:2d}. {location}/{run_dir.name}{sub_count}")
        if files:
            print(f"      files: {', '.join(files)}")
    return 0


def _load_helper(module_name: str, filename: str):
    module_path = ROOT_DIR / "wildbot" / "core" / "helpers" / filename
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load helper from {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_scan_diff():
    return _load_helper("wildbot_scan_diff", "scan_diff.py")


def _load_report_builder():
    return _load_helper("wildbot_report_builder", "report_builder.py")


def _load_workspace():
    return _load_helper("wildbot_workspace_helper", "workspace.py")


def _load_web_ui():
    return _load_helper("wildbot_web_ui_helper", "web_ui.py")


def _load_llm_client():
    return _load_helper("wildbot_llm_client_helper", "llm_client.py")


def _load_ai_analyzer():
    return _load_helper("wildbot_ai_analyzer_helper", "ai_analyzer.py")


def _load_env_loader():
    return _load_helper("wildbot_env_loader_helper", "env_loader.py")


def _init_env() -> Path | None:
    """Load .env into os.environ and sync any OSINT/SOC keys into a private 0600 preset."""
    env_mod = _load_env_loader()
    env_mod.load_dotenv(ENV_FILE)
    return env_mod.sync_env_to_secrets_preset(ENV_FILE, ENV_SECRETS_PRESET)


def _resolve_scan_ref(ref: str) -> Path:
    candidate = Path(ref).expanduser()
    if candidate.exists():
        return candidate
    for base in (RESULTS_DIR, SCANS_DIR):
        in_dir = base / ref
        if in_dir.exists():
            return in_dir
    return candidate


def _saved_scan_runs() -> list[Path]:
    return [p for p in _all_result_dirs() if (p / "output.json").is_file()]


def save_scan_summary(out_dir: Path) -> Path | None:
    """Auto-save a concise summary.md into the scan's results directory after a scan finishes."""
    if not out_dir.is_dir():
        return None
    json_file = out_dir / "output.json"
    summary_path = out_dir / "summary.md"

    lines: list[str] = [
        f"# WildBot Scan Summary: `{out_dir.name}`",
        "",
        f"- **Saved at:** {dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Directory:** `{out_dir}`",
    ]

    if json_file.is_file():
        scan_diff_mod = _load_scan_diff()
        targets = scan_diff_mod.extract_scan_targets(json_file)
        if targets:
            lines.append(f"- **Targets:** {', '.join(f'`{t}`' for t in targets)}")
        records = scan_diff_mod.load_events_from_ndjson(json_file)
        counts: dict[str, int] = {}
        for rec in records.values():
            counts[rec.event_type] = counts.get(rec.event_type, 0) + 1
        lines.append(f"- **Total unique events:** {len(records)}")
        lines.append("")
        if counts:
            lines.extend(["## Event Counts", "", "| Event Type | Count |", "| --- | ---: |"])
            for et in sorted(counts):
                lines.append(f"| `{et}` | {counts[et]} |")
            lines.append("")

    files = sorted(f.name for f in out_dir.iterdir() if f.is_file() and f.name != "summary.md")
    if files:
        lines.extend(["## Saved Files", ""])
        for fname in files:
            lines.append(f"- `{fname}`")
        lines.append("")

    summary_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")

    # Also auto-generate offline interactive report.html if output.json exists
    report_path = out_dir / "report.html"
    if json_file.is_file() and not report_path.is_file():
        try:
            report_builder = _load_report_builder()
            report_builder.build_html_report_from_scan_dir(out_dir)
        except Exception:
            pass

    return summary_path


def run_diff(args: list[str]) -> int:
    scan_diff_mod = _load_scan_diff()
    output_format = "text"
    event_types: list[str] | None = list(scan_diff_mod.DEFAULT_DIFF_EVENT_TYPES)
    out_file: Path | None = None
    positional: list[str] = []

    idx = 0
    while idx < len(args):
        token = args[idx]
        if token == "--json":
            output_format = "json"
        elif token in {"--md", "--markdown"}:
            output_format = "markdown"
        elif token == "--all-types":
            event_types = None
        elif token in {"--type", "--types"} and idx + 1 < len(args):
            idx += 1
            event_types = [t.strip().upper() for t in args[idx].split(",") if t.strip()]
        elif token in {"-o", "--out"} and idx + 1 < len(args):
            idx += 1
            out_file = Path(args[idx]).expanduser()
        elif token in {"-h", "--help"}:
            print(
                """Usage:
  ./run-wildbot diff                                 Compare latest scan against its previous baseline
  ./run-wildbot diff <baseline> <current> [flags]    Compare two scan directories or output.json files

Flags:
  --json                       Output structured JSON diff
  --md, --markdown             Output Markdown diff report
  --types DNS_NAME,URL,...     Comma-separated event types to compare
  --all-types                  Compare all non-internal event types
  -o, --out <file>             Write diff output to a file
"""
            )
            return 0
        elif token.startswith("-"):
            print(f"Unknown diff flag: {token}")
            return 1
        else:
            positional.append(token)
        idx += 1

    if len(positional) == 0:
        runs = _saved_scan_runs()
        if len(runs) < 2:
            print("Need at least two saved scans with output.json to compute a diff.")
            return 1
        current_path = runs[0]
        targets = scan_diff_mod.extract_scan_targets(current_path)
        baseline_json = scan_diff_mod.find_latest_baseline(
            RESULTS_DIR,
            current_scan_dir=current_path,
            targets=targets or None,
        )
        if baseline_json is None:
            baseline_json = scan_diff_mod.find_latest_baseline(
                SCANS_DIR,
                current_scan_dir=current_path,
                targets=targets or None,
            )
        baseline_path = baseline_json.parent if baseline_json is not None else runs[1]
    elif len(positional) == 2:
        baseline_path = _resolve_scan_ref(positional[0])
        current_path = _resolve_scan_ref(positional[1])
    else:
        print("Error: provide either 0 arguments (auto-diff latest) or 2 scan paths/names (<baseline> <current>).")
        return 1

    try:
        baseline_records = scan_diff_mod.load_events_from_ndjson(baseline_path, event_types=event_types)
        current_records = scan_diff_mod.load_events_from_ndjson(current_path, event_types=event_types)
    except FileNotFoundError as exc:
        print(f"Error: {exc}")
        return 1

    diff_result = scan_diff_mod.compute_scan_diff(
        baseline_records,
        current_records,
        baseline_label=baseline_path.name if baseline_path.is_dir() else str(baseline_path),
        current_label=current_path.name if current_path.is_dir() else str(current_path),
    )

    if output_format == "json":
        rendered = diff_result.to_json()
    elif output_format == "markdown":
        rendered = diff_result.to_markdown()
    else:
        rendered = diff_result.to_text()

    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(rendered + ("" if rendered.endswith("\n") else "\n"), encoding="utf-8")
        print(_c(f"Diff written to {out_file}", "1;38;5;82"))
    else:
        print(_colorize_diff_text(rendered) if output_format == "text" else rendered)
    return 0


def interactive_diff() -> int:
    runs = _saved_scan_runs()
    if len(runs) < 2:
        print("Need at least two saved scans with output.json to compute a diff.")
        return 1
    print(f"\nSaved scans with JSON output (primary folder: {RESULTS_DIR}):\n")
    for idx, run_dir in enumerate(runs[:20], start=1):
        print(f"  {idx:2d}. {run_dir.parent.name}/{run_dir.name}")
    print("\nPress Enter to compare the two most recent scans, or enter scan numbers.")
    base_raw = input("Baseline scan number (older, default 2): ").strip() or "2"
    curr_raw = input("Current scan number  (newer, default 1): ").strip() or "1"
    try:
        base_idx = int(base_raw) - 1
        curr_idx = int(curr_raw) - 1
        baseline_dir = runs[base_idx]
        current_dir = runs[curr_idx]
    except (ValueError, IndexError):
        print("Invalid scan selection.")
        return 1
    return run_diff([str(baseline_dir), str(current_dir)])


def run_workspace(args: list[str]) -> int:
    ws_mod = _load_workspace()
    if not args or args[0] in {"-h", "--help", "help"}:
        print(
            """Usage:
  ./run-wildbot workspace list
  ./run-wildbot workspace create <name>
  ./run-wildbot workspace ingest <name> [scan_dir]
  ./run-wildbot workspace stats <name>
  ./run-wildbot workspace query <name> [--type DNS_NAME] [--host foo] [--severity HIGH] [--search text] [--limit 50]
"""
        )
        return 0

    action = args[0].lower()
    if action == "list":
        workspaces = ws_mod.list_workspaces(WORKSPACES_DIR)
        if not workspaces:
            print(f"No workspaces found in {WORKSPACES_DIR}. Create one with `./run-wildbot workspace create <name>`.")
            return 0
        print(f"Workspaces in {WORKSPACES_DIR}:\n")
        for w in workspaces:
            print(f"  - {w['workspace']:<20} scans: {w['scans']:<4} assets: {w['total_assets']}")
        return 0

    if len(args) < 2:
        print(f"Error: workspace name required for `{action}`.")
        return 1

    name = ws_mod.sanitize_workspace_name(args[1])
    store = ws_mod.WorkspaceStore(WORKSPACES_DIR / f"{name}.db")

    if action == "create":
        print(f"Workspace ready: {store.db_path}")
        return 0

    if action == "stats":
        st = store.stats()
        print(f"Workspace: {st['workspace']} ({st['db_path']})")
        print(f"Scans:     {st['scans']}")
        print(f"Assets:    {st['total_assets']}")
        if st["by_type"]:
            print("\nBy Event Type:")
            for k, v in st["by_type"].items():
                print(f"  {k:<22} {v}")
        if st["by_severity"]:
            print("\nBy Severity:")
            for k, v in st["by_severity"].items():
                print(f"  {k:<22} {v}")
        return 0

    if action == "ingest":
        if len(args) >= 3:
            target_path = _resolve_scan_ref(args[2])
        else:
            runs = _saved_scan_runs()
            if not runs:
                print("No saved scans with output.json found to ingest.")
                return 1
            target_path = runs[0]
        try:
            res = store.ingest_scan_dir(target_path)
        except FileNotFoundError as exc:
            print(f"Error: {exc}")
            return 1
        print(
            f"Ingested {target_path.name} into workspace '{name}': {res['ingested']} events ({res['new_assets']} new)"
        )
        return 0

    if action == "query":
        ev_type = host = search = severity = None
        limit = 50
        idx = 2
        while idx < len(args):
            tok = args[idx]
            if tok == "--type" and idx + 1 < len(args):
                idx += 1
                ev_type = args[idx]
            elif tok == "--host" and idx + 1 < len(args):
                idx += 1
                host = args[idx]
            elif tok == "--search" and idx + 1 < len(args):
                idx += 1
                search = args[idx]
            elif tok == "--severity" and idx + 1 < len(args):
                idx += 1
                severity = args[idx]
            elif tok == "--limit" and idx + 1 < len(args):
                idx += 1
                limit = int(args[idx])
            idx += 1
        rows = store.query_assets(event_type=ev_type, host=host, search=search, severity=severity, limit=limit)
        if not rows:
            print("No matching assets found.")
            return 0
        for row in rows:
            sev = f"[{row['severity']}] " if row["severity"] else ""
            print(f"[{row['event_type']}] {sev}{row['display']} (seen {row['seen_count']}x, last: {row['last_scan']})")
        return 0

    print(f"Unknown workspace action: {action}")
    return 1


def run_ui(args: list[str]) -> int:
    port = 8080
    explicit_port = False
    idx = 0
    while idx < len(args):
        if args[idx] in {"-p", "--port"} and idx + 1 < len(args):
            idx += 1
            port = int(args[idx])
            explicit_port = True
        elif args[idx] in {"-h", "--help"}:
            print("Usage: ./run-wildbot ui [--port 8080]")
            return 0
        idx += 1
    ui_mod = _load_web_ui()
    server = None
    chosen_port = port
    candidates = [port] + (list(range(port + 1, port + 20)) + [0] if not explicit_port else [port + 1, port + 2, 0])
    for candidate in candidates:
        try:
            server = ui_mod.create_web_ui_server(RESULTS_DIR, SCANS_DIR, host="127.0.0.1", port=candidate)
            chosen_port = server.server_address[1]
            break
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
    if server is None:
        print(_c(f"Error: could not bind WildBot Local Dashboard near port {port}.", "1;38;5;196"))
        return 1
    if chosen_port != port:
        print(_c(f"Port {port} is already in use; using port {chosen_port} instead.", "1;38;5;214"))
    print(_c(f"WildBot Local Dashboard running at http://127.0.0.1:{chosen_port} (Press Ctrl+C to stop)", "1;38;5;82"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping WildBot Local Dashboard.")
    finally:
        server.server_close()
    return 0


def run_ai(args: list[str]) -> int:
    provider = model = base_url = ""
    positional: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--provider" and idx + 1 < len(args):
            idx += 1
            provider = args[idx]
        elif tok == "--model" and idx + 1 < len(args):
            idx += 1
            model = args[idx]
        elif tok == "--base-url" and idx + 1 < len(args):
            idx += 1
            base_url = args[idx]
        elif tok in {"-h", "--help"}:
            print(
                """Usage:
  wildbot ai [scan_dir] [--provider gemini|openai|anthropic|ollama] [--model <model>]

Set GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or OLLAMA_URL in your environment.
"""
            )
            return 0
        else:
            positional.append(tok)
        idx += 1

    llm_mod = _load_llm_client()
    ai_mod = _load_ai_analyzer()

    cfg = llm_mod.resolve_llm_config(provider=provider, model=model, base_url=base_url)
    if cfg is None:
        print(
            _c(
                "Error: No LLM API key found. Export GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or OLLAMA_URL.",
                "1;38;5;196",
            )
        )
        return 1

    if positional:
        scan_dir = _resolve_scan_ref(positional[0])
    else:
        runs = _saved_scan_runs()
        if not runs:
            print("No saved scans with output.json found.")
            return 1
        scan_dir = runs[0]

    try:
        digest = ai_mod.load_scan_digest_from_dir(scan_dir)
    except FileNotFoundError as exc:
        print(_c(f"Error: {exc}", "1;38;5;196"))
        return 1

    print(_c(f"Analyzing {scan_dir.name} with {cfg.provider} ({cfg.model})...", "1;38;5;51"))
    sys_prompt, usr_prompt = ai_mod.build_report_prompts(digest)
    try:
        report_md = llm_mod.generate_text(cfg, sys_prompt, usr_prompt)
    except Exception as exc:
        print(_c(f"LLM request failed: {exc}", "1;38;5;196"))
        return 1

    if scan_dir.is_dir():
        out_path = scan_dir / "ai_report.md"
        out_path.write_text(
            f"# WildBot AI Security Assessment: `{scan_dir.name}`\n\n"
            f"- **Provider:** `{cfg.provider}` (`{cfg.model}`)\n\n" + report_md.strip() + "\n",
            encoding="utf-8",
        )
        print(_c(f"Saved AI report to: {out_path}\n", "1;38;5;82"))
    print(report_md)
    return 0


def run_ask(args: list[str]) -> int:
    provider = model = base_url = ""
    positional: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--provider" and idx + 1 < len(args):
            idx += 1
            provider = args[idx]
        elif tok == "--model" and idx + 1 < len(args):
            idx += 1
            model = args[idx]
        elif tok == "--base-url" and idx + 1 < len(args):
            idx += 1
            base_url = args[idx]
        elif tok in {"-h", "--help"}:
            print(
                """Usage:
  wildbot ask "<question>"
  wildbot ask <scan_dir> "<question>" [--provider gemini|openai|anthropic|ollama]
"""
            )
            return 0
        else:
            positional.append(tok)
        idx += 1

    if not positional:
        print('Usage: wildbot ask [scan_dir] "<question>"')
        return 1

    llm_mod = _load_llm_client()
    ai_mod = _load_ai_analyzer()
    cfg = llm_mod.resolve_llm_config(provider=provider, model=model, base_url=base_url)
    if cfg is None:
        print(
            _c(
                "Error: No LLM API key found. Export GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or OLLAMA_URL.",
                "1;38;5;196",
            )
        )
        return 1

    if len(positional) >= 2 and _resolve_scan_ref(positional[0]).exists():
        scan_dir = _resolve_scan_ref(positional[0])
        question = " ".join(positional[1:])
    else:
        runs = _saved_scan_runs()
        if not runs:
            print("No saved scans with output.json found.")
            return 1
        scan_dir = runs[0]
        question = " ".join(positional)

    try:
        digest = ai_mod.load_scan_digest_from_dir(scan_dir)
    except FileNotFoundError as exc:
        print(_c(f"Error: {exc}", "1;38;5;196"))
        return 1

    sys_prompt, usr_prompt = ai_mod.build_qa_prompts(digest, question)
    try:
        answer = llm_mod.generate_text(cfg, sys_prompt, usr_prompt)
    except Exception as exc:
        print(_c(f"LLM request failed: {exc}", "1;38;5;196"))
        return 1

    print(answer)
    return 0


def print_help() -> None:
    print(
        """WildBot Easy Launcher

Usage:
  wildbot                                 Start interactive menu
  wildbot <profile> <target...> [flags]   Run a preset scan immediately
  wildbot results                         List saved scan outputs
  wildbot diff [baseline] [current]       Compare two scans for attack surface changes
  wildbot workspace <action> [...]        Manage persistent SQLite asset workspaces
  wildbot ai [scan_dir]                   Generate AI executive & remediation report (ai_report.md)
  wildbot ask [scan_dir] "<question>"     Ask natural-language questions about a scan
  wildbot ui [--port 8080]                Launch local offline browser dashboard
  wildbot raw <wildbot-args...>           Pass arguments directly to WildBot
  wildbot --help                          Show this help message

Profiles:
  passive    Quick passive recon (safe, no direct traffic to target)
  subs       Subdomain enumeration only (passive APIs + DNS brute-force)
  subs-fast  Fast subdomain enumeration only (passive APIs, no brute-force)
  web        Web & tech detection + spider
  emails     Email discovery only (fast passive, no subdomain/cloud scan)
  cloud      Cloud storage buckets & tenant asset discovery
  audit      Security audit (headers/CORS/cookies, SPF/DMARC, RDAP, DNSBL, BadDNS, HTML + SARIF + Correlations)
  full       Full attack surface scan (subdomains, web, tech, cloud, emails)

Launcher Flags:
  --dry-run             Preview the exact command without executing it
  --diff                Enable automatic baseline diffing (writes diff.json & diff.md)
  --html                Enable interactive HTML pentest report (report.html)
  --sarif               Enable SARIF 2.1.0 CI/CD security output (output.sarif)
  --stix                Enable STIX 2.1 threat intel bundle (output.stix.json)
  --cef                 Enable ArcSight CEF SIEM output (output.cef)
  --correlate           Run YAML correlation engine (correlations.json & correlations.md)
  --ai                  Generate AI executive & remediation report (ai_report.md)
  --ports [list]        Enable TCP port scan (optional port list, e.g. --ports 80,443,8080)
  --no-ports            Skip TCP port scanning on subs / subs-fast profiles
  --workspace <name>    Auto-ingest scan results into persistent workspace <name>
  --exclude <target>    Add out-of-scope target/file to blacklist (RoE guardrail)
  --rate-limit <N>      Cap HTTP requests per second (RoE guardrail)

Examples:
  wildbot subs-fast example.com --diff --workspace acme
  wildbot audit https://example.com --rate-limit 10 --exclude exclude.txt
  wildbot workspace query acme --type FINDING
  wildbot ui --port 8080
  wildbot diff
  wildbot results
"""
    )


def _parse_launcher_flags(
    tokens: list[str],
) -> tuple[bool, list[str], str | None, list[str]]:
    """
    Parse WildBot launcher convenience flags (--diff, --html, --sarif, --stix, --cef,
    --correlate, --workspace, --exclude, --rate-limit, --dry-run) and return:
        (dry_run, translated_wildbot_args, workspace_name, remaining_tokens)
    """
    dry_run = False
    extra_output_modules: list[str] = []
    roe_args: list[str] = []
    workspace_name: str | None = None
    remaining: list[str] = []

    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--dry-run":
            dry_run = True
        elif token == "--diff":
            extra_output_modules.append("diff")
        elif token == "--html":
            extra_output_modules.append("html_report")
        elif token == "--sarif":
            extra_output_modules.append("sarif")
        elif token == "--stix":
            extra_output_modules.append("stix")
        elif token == "--cef":
            extra_output_modules.append("cef")
        elif token == "--correlate":
            extra_output_modules.append("correlate")
        elif token == "--ai":
            extra_output_modules.append("ai_summary")
        elif token == "--ports":
            roe_args.extend(["-m", "tcp_portscan"])
            if (
                idx + 1 < len(tokens)
                and not tokens[idx + 1].startswith("-")
                and any(c.isdigit() for c in tokens[idx + 1])
            ):
                idx += 1
                roe_args.extend(["-c", f"modules.tcp_portscan.ports={tokens[idx]}"])
        elif token == "--no-ports":
            roe_args.extend(["-em", "tcp_portscan"])
        elif token == "--workspace":
            if idx + 1 >= len(tokens):
                raise ValueError("--workspace requires a workspace name")
            idx += 1
            workspace_name = tokens[idx]
        elif token == "--exclude":
            if idx + 1 >= len(tokens):
                raise ValueError("--exclude requires a target or file path")
            idx += 1
            roe_args.extend(["-b", tokens[idx]])
        elif token == "--rate-limit":
            if idx + 1 >= len(tokens):
                raise ValueError("--rate-limit requires a numeric requests-per-second value")
            idx += 1
            try:
                rate = float(tokens[idx])
                if rate <= 0:
                    raise ValueError
            except ValueError as exc:
                raise ValueError(f"--rate-limit must be a positive number, got {tokens[idx]!r}") from exc
            roe_args.extend(["-c", f"web.http_rate_limit={tokens[idx]}"])
        else:
            remaining.append(token)
        idx += 1

    translated: list[str] = []
    if extra_output_modules:
        translated.extend(["-om", *extra_output_modules])
    if roe_args:
        translated.extend(roe_args)
    return dry_run, translated, workspace_name, remaining


def interactive_mode() -> int:
    print(_c("\n=== WildBot Easy Launcher ===\n", "1;38;5;208"))
    for key, info in PROFILES.items():
        num = _c(f"[{info['number']}]", "1;38;5;51")
        k = _c(f"{key:<9}", "1;38;5;82")
        print(f"  {num} {k} - {info['label']}")
    print(f"  {_c('[9]', '1;38;5;51')} {_c('results  ', '1;38;5;214')} - View saved scan results")
    print(f"  {_c('[10]', '1;38;5;51')} {_c('diff    ', '1;38;5;214')} - Compare two saved scans for changes")
    print(f"  {_c('[q]', '1;38;5;196')} {_c('quit     ', '1;38;5;196')} - Exit\n")

    choice = input("Choose a scan mode (1-10, default 1): ").strip().lower() or "1"
    if choice in {"q", "quit", "exit"}:
        return 0
    if choice in {"9", "results"}:
        return list_results()
    if choice in {"10", "diff"}:
        return interactive_diff()

    number_to_key = {str(v["number"]): k for k, v in PROFILES.items()}
    profile_key = number_to_key.get(choice, choice if choice in PROFILES else "")
    if not profile_key:
        print(f"Unknown option: {choice}")
        return 1

    raw_targets = input("Enter target(s) (domain, IP, or URL, space-separated): ").strip()
    if not raw_targets:
        print("No target entered. Aborting.")
        return 1
    targets = raw_targets.split()

    extra = input("Extra flags (e.g. --diff --sarif --rate-limit 10, Enter to skip): ").strip()
    raw_extra = shlex.split(extra) if extra else []
    try:
        dry_run, translated, workspace_name, remaining = _parse_launcher_flags(raw_extra)
    except ValueError as exc:
        print(_c(f"Error: {exc}", "1;38;5;196"))
        return 1
    extra_args = [*translated, *remaining]

    cmd, out_dir = build_command(profile_key, targets, extra_args=extra_args)
    print(f"\nCommand:\n  {shlex.join(cmd)}")
    print(f"Output folder:\n  {out_dir}\n")
    if workspace_name:
        print(f"Workspace:\n  {workspace_name}\n")
    if dry_run:
        print("(Dry run — command was not executed.)")
        return 0

    confirm = input("Start scan? [Y/n]: ").strip().lower()
    if confirm in {"n", "no"}:
        print("Cancelled.")
        return 0

    return run_subprocess(cmd, out_dir, workspace_name=workspace_name, profile_key=profile_key)


_PROFILE_SUMMARY_SECTIONS: dict[str, tuple[str, ...]] = {
    "emails": ("EMAIL_ADDRESS",),
    "subs": ("DNS_NAME", "OPEN_TCP_PORT"),
    "subs-fast": ("DNS_NAME", "OPEN_TCP_PORT"),
    "web": ("URL", "TECHNOLOGY", "WAF", "FINDING", "VULNERABILITY"),
    "cloud": ("STORAGE_BUCKET", "AZURE_TENANT", "FINDING", "VULNERABILITY"),
    "audit": ("VULNERABILITY", "FINDING", "TECHNOLOGY", "WAF", "URL", "OPEN_TCP_PORT"),
    "passive": ("DNS_NAME", "EMAIL_ADDRESS", "TECHNOLOGY", "FINDING"),
    "full": (
        "VULNERABILITY",
        "FINDING",
        "STORAGE_BUCKET",
        "OPEN_TCP_PORT",
        "TECHNOLOGY",
        "URL",
        "EMAIL_ADDRESS",
        "DNS_NAME",
    ),
}

_SECTION_META: dict[str, tuple[str, str, str]] = {
    "VULNERABILITY": ("Vulnerabilities", "1;38;5;196", "1;38;5;196"),
    "FINDING": ("Security Findings", "1;38;5;214", "1;38;5;214"),
    "STORAGE_BUCKET": ("Cloud Storage Buckets", "1;38;5;208", "1;38;5;208"),
    "AZURE_TENANT": ("Cloud Tenants", "1;38;5;39", "1;38;5;39"),
    "TECHNOLOGY": ("Detected Technologies", "1;38;5;141", "1;38;5;141"),
    "WAF": ("Detected WAFs", "1;38;5;214", "1;38;5;214"),
    "OPEN_TCP_PORT": ("Open Ports", "1;38;5;220", "1;38;5;220"),
    "URL": ("Discovered URLs", "1;38;5;82", "1;38;5;82"),
    "EMAIL_ADDRESS": ("Discovered Emails", "1;38;5;207", "1;38;5;207"),
    "DNS_NAME": ("Discovered Domains / Subdomains", "1;38;5;51", "1;38;5;82"),
}


def _collect_scan_items_by_type(out_dir: Path) -> dict[str, list[str]]:
    buckets: dict[str, set[str]] = {}

    emails_file = out_dir / "emails.txt"
    if emails_file.is_file():
        for line in emails_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.strip():
                buckets.setdefault("EMAIL_ADDRESS", set()).add(line.strip().lower())

    subs_file = out_dir / "subdomains.txt"
    if subs_file.is_file():
        for line in subs_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.strip():
                buckets.setdefault("DNS_NAME", set()).add(line.strip().lower())

    json_file = out_dir / "output.json"
    if json_file.is_file():
        scan_diff_mod = _load_scan_diff()
        records = scan_diff_mod.load_events_from_ndjson(json_file)
        for rec in records.values():
            if not rec.display:
                continue
            val = rec.display.lower() if rec.event_type in ("EMAIL_ADDRESS", "DNS_NAME") else rec.display
            buckets.setdefault(rec.event_type, set()).add(val)

    return {k: sorted(v) for k, v in buckets.items()}


def print_scan_results_summary(
    out_dir: Path,
    profile_key: str | None = None,
    max_items: int = 200,
) -> None:
    """Print profile-relevant discovered results to the CLI after a scan finishes."""
    if not out_dir.is_dir():
        return
    by_type = _collect_scan_items_by_type(out_dir)
    sections = _PROFILE_SUMMARY_SECTIONS.get(
        profile_key or "",
        ("VULNERABILITY", "FINDING", "STORAGE_BUCKET", "TECHNOLOGY", "URL", "EMAIL_ADDRESS", "DNS_NAME"),
    )

    printed_any = False
    for ev_type in sections:
        items = by_type.get(ev_type) or []
        if not items:
            continue
        printed_any = True
        if ev_type == "OPEN_TCP_PORT":
            ports_by_host: dict[str, list[int]] = {}
            for entry in items:
                if ":" in entry:
                    h, p_str = entry.rsplit(":", 1)
                    try:
                        ports_by_host.setdefault(h.lower(), []).append(int(p_str))
                    except ValueError:
                        continue
            if ports_by_host:
                lines_to_save = []
                print(
                    _c(
                        f"\n=== Open Ports by Domain ({len(ports_by_host)} hosts, {len(items)} open ports) ===",
                        "1;38;5;220",
                    )
                )
                for host in sorted(ports_by_host)[:max_items]:
                    plist = ", ".join(str(p) for p in sorted(set(ports_by_host[host])))
                    lines_to_save.append(f"{host}: {plist}")
                    print(f"  {_c('•', '1;38;5;220')} {_c(f'{host:<38}', '97')} {_c(f'-> {plist}', '1;38;5;82')}")
                if len(ports_by_host) > max_items:
                    print(_c(f"  ... and {len(ports_by_host) - max_items} more hosts (see ports.txt)", "38;5;245"))
                for host in sorted(ports_by_host)[max_items:]:
                    plist = ", ".join(str(p) for p in sorted(set(ports_by_host[host])))
                    lines_to_save.append(f"{host}: {plist}")
                (out_dir / "ports.txt").write_text("\n".join(lines_to_save) + "\n", encoding="utf-8")
                continue

        title, hdr_color, bullet_color = _SECTION_META.get(ev_type, (ev_type, "1;38;5;51", "1;38;5;82"))
        print(_c(f"\n=== {title} ({len(items)}) ===", hdr_color))
        for item in items[:max_items]:
            print(f"  {_c('•', bullet_color)} {_c(item, '97')}")
        if len(items) > max_items:
            print(_c(f"  ... and {len(items) - max_items} more (see {out_dir})", "38;5;245"))

    # Print correlated security alerts if correlate output ran
    corr_file = out_dir / "correlations.json"
    if corr_file.is_file():
        try:
            import json as _json

            corr_data = _json.loads(corr_file.read_text(encoding="utf-8"))
            corrs = corr_data.get("correlations") or []
            if corrs:
                printed_any = True
                print(_c(f"\n=== Correlated Risk Alerts ({len(corrs)}) ===", "1;38;5;196"))
                for c in corrs[:25]:
                    sev = c.get("severity", "HIGH")
                    title = c.get("title", "")
                    scope = c.get("scope_key", "")
                    print(f"  {_c('!', '1;38;5;196')} {_c(f'[{sev}] {title}', '1;97')} — {scope}")
        except Exception:
            pass

    if not printed_any and profile_key:
        label = ", ".join(sections)
        print(_c(f"\nNo {label} items discovered in this {profile_key} scan.", "38;5;245"))


def run_subprocess(
    cmd: list[str],
    out_dir: Path | None = None,
    workspace_name: str | None = None,
    profile_key: str | None = None,
) -> int:
    returncode = 130
    try:
        completed = subprocess.run(cmd, cwd=str(ROOT_DIR))
        returncode = completed.returncode
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
    finally:
        if out_dir is not None and out_dir.exists():
            summary_path = save_scan_summary(out_dir)
            print_scan_results_summary(out_dir, profile_key=profile_key)
            print(_c(f"\nScan results auto-saved to: {out_dir}", "1;38;5;82"))
            if summary_path is not None:
                print(_c(f"Summary report saved to:   {summary_path}", "38;5;51"))
            if workspace_name and (out_dir / "output.json").is_file():
                try:
                    ws_mod = _load_workspace()
                    clean_ws = ws_mod.sanitize_workspace_name(workspace_name)
                    res = ws_mod.WorkspaceStore(WORKSPACES_DIR / f"{clean_ws}.db").ingest_scan_dir(out_dir)
                    print(f"Ingested into workspace '{clean_ws}': {res['ingested']} events ({res['new_assets']} new)")
                except Exception as exc:
                    print(f"Warning: failed to ingest into workspace '{workspace_name}': {exc}")
    return returncode


def main(argv: list[str]) -> int:
    _init_env()
    if not argv:
        return interactive_mode()

    cmd_name = argv[0].lower()
    if cmd_name in {"-h", "--help", "help"}:
        print_help()
        return 0

    if cmd_name == "results":
        return list_results()

    if cmd_name == "diff":
        return run_diff(argv[1:])

    if cmd_name == "workspace":
        return run_workspace(argv[1:])

    if cmd_name == "ai":
        return run_ai(argv[1:])

    if cmd_name == "ask":
        return run_ask(argv[1:])

    if cmd_name == "ui":
        return run_ui(argv[1:])

    if cmd_name == "raw":
        raw_args = list(argv[1:])
        has_output_dir = any(a in {"-o", "--output-dir"} or a.startswith("--output-dir=") for a in raw_args)
        out_dir: Path | None = None
        if not has_output_dir:
            RESULTS_DIR.mkdir(parents=True, exist_ok=True)
            has_name = any(a in {"-n", "--name"} or a.startswith("--name=") for a in raw_args)
            if not has_name:
                scan_name = f"raw_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}"
                raw_args.extend(["-n", scan_name])
                out_dir = RESULTS_DIR / scan_name
            raw_args.extend(["-o", str(RESULTS_DIR)])
        cmd = ensure_wildbot() + raw_args
        return run_subprocess(cmd, out_dir=out_dir)

    if cmd_name in PROFILES:
        try:
            dry_run, translated, workspace_name, cleaned_rest = _parse_launcher_flags(argv[1:])
        except ValueError as exc:
            print(_c(f"Error: {exc}", "1;38;5;196"))
            return 1

        targets: list[str] = []
        extra_args: list[str] = []
        for idx, token in enumerate(cleaned_rest):
            if token.startswith("-"):
                extra_args = cleaned_rest[idx:]
                break
            targets.append(token)

        if not targets:
            print(f"Error: please provide at least one target.\nExample: ./run-wildbot {cmd_name} example.com")
            return 1

        all_extra = [*translated, *extra_args]
        cmd, out_dir = build_command(cmd_name, targets, extra_args=all_extra)
        print(f"Command: {shlex.join(cmd)}")
        print(f"Output:  {out_dir}")
        if workspace_name:
            print(f"Workspace: {workspace_name}")
        if dry_run:
            print("(Dry run — command was not executed.)")
            return 0
        return run_subprocess(cmd, out_dir, workspace_name=workspace_name, profile_key=cmd_name)

    print(f"Unknown command: {argv[0]}\nRun `./run-wildbot --help` for usage.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
