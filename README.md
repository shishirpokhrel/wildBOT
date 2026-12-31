<div align="center">

# WildBot

**Recursive OSINT, Attack Surface Management (ASM), Drift Detection, Offline HTML Reporting, and AI-Assisted Recon — in one CLI.**

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Python 3.11–3.15](https://img.shields.io/badge/Python-3.11%20--%203.15-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![CI](https://github.com/shishirpokhrel/wildBOT/actions/workflows/ci.yml/badge.svg)](https://github.com/shishirpokhrel/wildBOT/actions/workflows/ci.yml)
[![GitHub stars](https://img.shields.io/github/stars/shishirpokhrel/wildBOT?style=social)](https://github.com/shishirpokhrel/wildBOT/stargazers)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTIONS.md)

[Installation](#-installation) • [Quick Start](#-quick-start) • [Why WildBot?](#-why-wildbot) • [Workflows](#-common-workflows) • [Roadmap](ROADMAP.md) • [Contributing](CONTRIBUTIONS.md)

</div>

---

> **Authorization Notice:** Only scan targets you own or have explicit written authorization to test.

**WildBot** is an open-source, modular OSINT, attack-surface management, pentesting, and SOC reconnaissance platform built on top of the recursive [BBOT](https://github.com/blacklanternsecurity/bbot) engine (AGPL-3.0). It pairs 120+ async recon modules with an ergonomic profile launcher, keyless security hygiene audits, attack-surface drift diffing, YAML risk correlations, persistent SQLite workspaces, an offline interactive HTML report & local web UI, and opt-in provider-agnostic AI triage.

---

## Why WildBot?

Most recon tools stop at dumping raw subdomains into a text file. WildBot turns raw OSINT into an actionable security workflow out of the box:

| Capability | Typical Recon Scripts | WildBot |
| :--- | :---: | :---: |
| **1-Command Focused Profiles** (`passive`, `subs-fast`, `emails`, `cloud`, `audit`, `full`) | Manual flags | Built-in + Interactive Menu |
| **Keyless Security Hygiene Audits** (CORS/headers/cookies, SPF/DMARC, RDAP, DNSBL, email harvesting) | Separate tools | Zero-API-key modules built in |
| **Attack Surface Diffing & Drift-Only Alerts** | Custom glue code | Native `--diff` + webhook alerts |
| **YAML Cross-Signal Correlation Engine** | External SIEM | Native `--correlate` rules |
| **Interactive Offline HTML Pentest Report** (0–100 score, filters, provenance, `NEW` badges) | None | Auto-saved `report.html` |
| **Persistent Multi-Scan SQLite Workspaces & Offline Web UI** | None / Paid SaaS | `wildbot workspace` & `wildbot ui` |
| **CI/CD & SOC Standard Exports** (`SARIF 2.1.0`, `STIX 2.1`, `ArcSight CEF`) | Rarely | Native `--sarif`, `--stix`, `--cef` |
| **Opt-in AI Triage & Natural-Language Scan Q&A** (Ollama, Gemini, OpenAI, Anthropic, OpenAI-compatible) | None | `--ai`, `wildbot ai`, `wildbot ask` |

---

## Preview

```text
$ wildbot audit https://example.com --diff --correlate --html

[+] Profile: audit  |  Target: https://example.com  |  Auto-saving to results/example.com_audit_.../
[DNS_NAME]       api.example.com (198.51.100.10)
[OPEN_TCP_PORT]  api.example.com:443
[FINDING]        Missing HSTS & permissive CORS on https://api.example.com
[FINDING]        DMARC policy not enforced (p=none) on example.com
[CORRELATION]    HIGH: Exposed web surface with weak transport & spoofing controls
[DIFF]           +2 new assets  ~1 tag changed  -0 removed

Saved: summary.md | report.html | diff.md | correlations.md | output.sarif
Tip:   Run `wildbot ui` to browse reports locally, or `wildbot ask "..."` for AI Q&A.
```

> **Tip:** Want to see WildBot in your browser? Run `wildbot ui` after any scan to launch the localhost-only (`127.0.0.1`) dashboard and inspect interactive `report.html` dashboards, side-by-side diffs, and workspaces completely offline.

---

## Installation

### Option 1: Using `uv` (Recommended)

Requires Python **3.11–3.15** and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/shishirpokhrel/wildBOT.git
cd wildBOT
uv sync
```

Run WildBot via the friendly launcher:

```bash
./run-wildbot --help
# Optional: symlink onto your PATH so you can run `wildbot` anywhere
ln -sf "$(pwd)/run-wildbot" "$HOME/.local/bin/wildbot"
```

### Option 2: Using `pip` & Virtual Environment

```bash
git clone https://github.com/shishirpokhrel/wildBOT.git
cd wildBOT
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
./run-wildbot --help
```

### Option 3: Docker

```bash
git clone https://github.com/shishirpokhrel/wildBOT.git
cd wildBOT
./wildbot-docker.sh --help
```

---

## Quick Start

### Interactive Menu (Easiest)

```bash
./run-wildbot
```

### Scan Profiles

| Profile | Command | Description |
| :--- | :--- | :--- |
| `passive` | `./run-wildbot passive example.com` | Safe passive recon (no direct traffic to target) |
| `subs-fast` | `./run-wildbot subs-fast example.com` | Fast subdomain discovery + open TCP port scan per subdomain (passive APIs, no brute-force) |
| `subs` | `./run-wildbot subs example.com` | Subdomain discovery + open TCP port scan per subdomain (passive APIs + DNS brute-force) |
| `web` | `./run-wildbot web https://example.com` | Web probing, tech detection, and spidering |
| `emails` | `./run-wildbot emails example.com` | Email discovery only (contact/blog/career pages, search dorking, DMARC/DNS, passive APIs) |
| `cloud` | `./run-wildbot cloud example.com` | Cloud storage buckets and tenant discovery (no DNS brute-force) |
| `audit` | `./run-wildbot audit https://example.com` | Security audit (web, headers/CORS/cookies, SPF/DMARC, RDAP, DNSBL, BadDNS + HTML, SARIF, Correlations, Diff) |
| `full` | `./run-wildbot full example.com` | Full attack surface discovery |

### Launcher Flags

| Flag | Purpose |
| :--- | :--- |
| `--dry-run` | Preview the exact WildBot command without executing it |
| `--diff` | Enable automatic baseline diffing (`diff.json` & `diff.md`) |
| `--html` | Enable interactive pentest HTML report (`report.html`) |
| `--sarif` | Enable SARIF 2.1.0 output (`output.sarif`) for GitHub Code Scanning / CI |
| `--stix` | Enable STIX 2.1 threat intel bundle (`output.stix.json`) for MISP / OpenCTI |
| `--cef` | Enable ArcSight CEF SIEM output (`output.cef`) |
| `--correlate` | Run YAML correlation engine (`correlations.json` & `correlations.md`) |
| `--ai` | Generate AI executive & remediation report (`ai_report.md`) |
| `--ports [list]` | Enable pure-Python TCP port scan (optional custom list, e.g. `--ports 80,443,8080`) |
| `--no-ports` | Skip TCP port scanning on `subs` / `subs-fast` profiles |
| `--workspace <name>` | Auto-ingest scan results into persistent workspace `<name>` |
| `--exclude <target_or_file>` | Add out-of-scope target or exclusion file (RoE guardrail) |
| `--rate-limit <N>` | Cap HTTP requests per second (RoE guardrail) |

---

## Core Features

### 1. Recursive OSINT & Reconnaissance Engine
- **120+ async modules** covering subdomain discovery, DNS brute-forcing & mutations, web spidering, technology fingerprinting, pure-Python TCP port scanning (`tcp_portscan`), cloud bucket enumeration, code repositories, and email/identity harvesting.
- **Focused, Fast Profiles:** `emails` searches **emails only** (no subdomain brute-force), `subs` / `subs-fast` focus on subdomains + open ports with minimal DNS resolution, `cloud` targets cloud buckets & tenants, and `full` runs end-to-end attack surface discovery.
- **Color-Coded CLI:** Live per-event-type color coding (`DNS_NAME`, `EMAIL_ADDRESS`, `URL`, `OPEN_TCP_PORT`, `TECHNOLOGY`, `STORAGE_BUCKET`, `FINDING`, `VULNERABILITY`), colorized `diff` output (`+` green, `-` red, `~` amber), and automatic `NO_COLOR` / non-TTY support.

### 2. Pentest & Passive Security Hygiene Audits
- **`http_security_audit`:** Zero-extra-request audit of HTTP responses for dangerous CORS (`Access-Control-Allow-Origin: *` + credentials), missing baseline security headers (HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`), and insecure cookie attributes (`HttpOnly`, `Secure`, `SameSite`).
- **`email_auth_audit`:** Audits domains for missing or overly permissive (`+all`) SPF records and missing or unenforced (`p=none`) DMARC policies, and extracts reporting emails from DMARC `rua`/`ruf` tags.
- **`email_harvester`:** Keyless email harvester probing target contact/about/blog/career/support pages, following 1-hop contact links, decoding `mailto:` and `[at]`/`[dot]` obfuscations, and running DuckDuckGo HTML dorking.
- **`rdap_whois`:** Keyless RDAP/WHOIS intelligence extracting registrant/abuse emails, organizations, nameservers, registrar transfer-lock gaps (`clientTransferProhibited`), and domains expiring within 30 days.
- **Rules-of-Engagement (RoE) Guardrails:** Enforce request rate limits (`--rate-limit <N>`) and out-of-scope exclusions (`--exclude <target_or_file>`) on any scan.

### 3. SOC, Threat Intelligence & CI/CD Integrations
- **Attack Surface Diffing & Drift Detection (`diff`):** Compares scans against previous baselines (or auto-discovers the latest scan for the same target) to highlight added, removed, and tag-changed assets (`diff.json` & `diff.md`).
- **Drift-Only SOC Alerting:** Configure `modules.diff.alert_webhook` (or `WILDBOT_DIFF_ALERT_WEBHOOK` in `.env`) to send webhook notifications **only** when new attack surface drift appears.
- **YAML Correlation Engine (`correlate`):** Cross-event correlation rules (`wildbot/presets/correlations/`) combining multiple signals into high-confidence alerts (`correlations.json` & `correlations.md`) — including phishing/spoofing exposure, misconfigured web surfaces, cloud exposure, and exposed services.
- **Threat Reputation & Breach Enrichment:**
  - `threat_reputation`: Keyless DNSBL checks for IPv4 (`zen.spamhaus.org`, `b.barracudacentral.org`) and domains (`dbl.spamhaus.org`).
  - `hibp`: Optional Have I Been Pwned v3 API checks for breached corporate email addresses (gracefully skipped when no API key is configured).
- **Standard Security Outputs:** `sarif` (SARIF 2.1.0), `stix` (STIX 2.1), `cef` (ArcSight CEF:0), plus `json`, `csv`, `txt`, `sqlite`, `postgres`, `neo4j`, `splunk`, `elastic`, `slack`, `discord`, `teams`, and `webhook`.

### 4. Interactive Reporting, AI Intelligence, Workspaces & Local Web UI
- **AI Security Assessment & Q&A (`--ai`, `ai`, `ask`):** Opt-in, provider-agnostic LLM integration supporting **OpenAI-compatible / self-hosted** (`LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`), **Gemini**, **OpenAI**, **Anthropic**, and local **Ollama**. Redacts tokens/secrets before generating an executive risk summary, high-value subdomain triage, and P0/P1/P2 remediation roadmap (`ai_report.md`), or answering natural-language questions about any scan.
- **Auto-Saved `results/` Folder & CLI Summary:** Every scan saves into `./results/<target>_<profile>_<timestamp>/` with an auto-generated `summary.md` and offline interactive `report.html` (even on `Ctrl+C`), and prints a color-coded results summary in the terminal.
- **Interactive Pentest HTML Report (`html_report`):** Offline single-file `report.html` with a 0–100 risk score, severity breakdown, searchable/filterable asset tabs, discovery-chain provenance, and `NEW` diff badges.
- **Persistent SQLite Workspaces (`workspace`):** Multi-scan asset database (`results/workspaces/<name>.db`) tracking `first_seen`, `last_seen`, `seen_count`, tags, and severity across engagements.
- **Local Offline Browser Dashboard (`ui`):** Localhost-only (`127.0.0.1`) web UI with automatic free-port fallback — browse saved scans, open `report.html`, compare any two scans side-by-side, and inspect workspaces.

---

## Common Workflows

### Continuous Attack Surface Diffing & Drift Alerting
```bash
# Run a fast scan, auto-diff against previous baseline, correlate risks, and ingest into workspace
./run-wildbot subs-fast example.com --diff --correlate --workspace acme

# Diff the latest saved scan against its previous baseline
./run-wildbot diff

# Diff two specific scans and output Markdown or JSON
./run-wildbot diff results/run_old results/run_new --md
./run-wildbot diff results/run_old results/run_new --json -o drift.json

# Send a webhook alert ONLY when new drift appears
./run-wildbot subs-fast example.com --diff -c modules.diff.alert_webhook=https://hooks.example.com/soc
```

### Pentest & CI/CD Security Audit
```bash
# Full audit with RoE rate limiting and exclusions
./run-wildbot audit https://example.com --rate-limit 10 --exclude out-of-scope.txt

# Export SARIF + STIX + CEF from any profile
./run-wildbot web https://example.com --sarif --stix --cef --html
```

### Persistent Workspaces
```bash
./run-wildbot workspace create acme
./run-wildbot workspace ingest acme
./run-wildbot workspace stats acme
./run-wildbot workspace query acme --type FINDING --severity HIGH
./run-wildbot workspace query acme --type DNS_NAME --search api
```

### AI Security Assessment & Q&A
```bash
# Configure your LLM key once in `.env` (supports OpenAI-compatible, Gemini, OpenAI, Anthropic, or local Ollama)

# Generate AI executive summary, target triage & P0/P1/P2 remediation roadmap for the latest scan
./run-wildbot ai

# Run a scan with AI summary enabled automatically
./run-wildbot audit https://example.com --ai

# Ask natural-language questions about your latest scan (or a specific scan folder)
./run-wildbot ask "Which subdomains look like staging or admin portals and have high-risk findings?"
```

### Local Web Dashboard & Results Browser
```bash
# List saved scans in terminal
./run-wildbot results

# Launch offline browser dashboard at http://127.0.0.1:8080
./run-wildbot ui --port 8080

# Run native engine with any raw flags (still auto-saves to results/ unless -o is passed)
./run-wildbot raw -t example.com -p fast
```

---

## Configuration & API Keys (`.env`)

WildBot works **out of the box with zero API keys** using keyless passive & hygiene modules. To unlock deeper API coverage, LLM triage, or webhook alerting:

```bash
cp .env.example .env
chmod 600 .env
```

Edit `.env` to add any optional keys (Gemini / OpenAI / Anthropic / Ollama / OpenAI-compatible LLM, Shodan, VirusTotal, SecurityTrails, GitHub, Hunter.io, HIBP, Slack/Discord/Drift webhooks). WildBot loads `.env` automatically on every run and keeps secrets out of CLI arguments and git.

---

## Project Layout

- `run-wildbot` / `wildbot_cli.py` — Friendly launcher (interactive menu, profiles, `diff`, `workspace`, `ai`, `ask`, `ui`, `results`).
- `.env.example` — Template for LLM keys, OSINT API keys, and SOC webhooks (`.env` is gitignored).
- `wildbot/` — Core Python package, scan modules, output modules, helpers, and YAML correlation rules (`wildbot/presets/correlations/`).
- `presets/` — Ready-to-use YAML presets (`quick-passive.yml`, `audit.yml`, `full-recon.yml`, `api-keys.yml.example`).
- `results/` — Gitignored local output directory (`summary.md`, `report.html`, `ai_report.md`, `output.json`, `diff.md`, `correlations.md`, `output.sarif`, `output.stix.json`, `output.cef`, and `results/workspaces/*.db`).

---

## Roadmap & Community

- **Star** this repository if WildBot saves you time in recon, pentesting, or ASM.
- **Watch → Releases** to get notified when new modules, correlation rules, and UI features ship.
- Check out the [Roadmap](ROADMAP.md) to see what's coming next, or read [CONTRIBUTIONS.md](CONTRIBUTIONS.md) to add a module or YAML correlation rule.

---

## Acknowledgements & License

WildBot is built on top of [BBOT](https://github.com/blacklanternsecurity/bbot) by [Black Lantern Security](https://www.blacklanternsecurity.com/) and is distributed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE) for full terms.
