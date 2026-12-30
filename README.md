# WildBot

**WildBot** is a recursive, modular OSINT, attack-surface management (ASM), pentesting, and SOC reconnaissance platform with a friendly launcher (`wildbot`), ready-made presets, automatic result archiving, persistent workspaces, and an offline local web dashboard.

> **Authorization Notice:** Only scan targets you own or have explicit written authorization to test.

---

## Features

### 1. Recursive OSINT & Reconnaissance Engine
- **120+ async modules** covering subdomain discovery, DNS brute-forcing & mutations, web spidering, technology fingerprinting, port scanning, cloud bucket enumeration, code repositories, and email/identity harvesting.
- **Focused, Fast Profiles:** `emails` searches **emails only** (fast passive, no subdomain/cloud bloat), `subs` / `subs-fast` search **subdomains only** with minimal DNS resolution, `cloud` handles cloud assets separately, and `full` runs end-to-end attack surface discovery.
- **WildBot Color-Coded CLI:** Live per-event-type color coding (`DNS_NAME`, `EMAIL_ADDRESS`, `URL`, `OPEN_TCP_PORT`, `TECHNOLOGY`, `STORAGE_BUCKET`, `FINDING`, `VULNERABILITY`, etc.), custom logger palette, colorized `diff` output (`+` green, `-` red, `~` amber), and automatic `NO_COLOR` / non-TTY support.

### 2. Pentest & Passive Security Hygiene Audits
- **`http_security_audit`:** Zero-extra-request audit of HTTP responses for dangerous CORS (`Access-Control-Allow-Origin: *` + credentials), missing baseline security headers (HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`), and insecure cookie attributes (`HttpOnly`, `Secure`, `SameSite`).
- **`email_auth_audit`:** Audits domains for missing or overly permissive (`+all`) SPF records and missing or unenforced (`p=none`) DMARC policies.
- **`rdap_whois`:** Keyless RDAP/WHOIS intelligence extracting registrant/abuse emails, organizations, nameservers, registrar transfer-lock gaps (`clientTransferProhibited`), and domains expiring within 30 days.
- **Rules-of-Engagement (RoE) Guardrails:** Enforce request rate limits (`--rate-limit <N>`) and out-of-scope exclusions (`--exclude <target_or_file>`) on any scan.

### 3. SOC, Threat Intelligence & CI/CD Integrations
- **Attack Surface Diffing & Drift Detection (`diff`):** Compares scans against previous baselines (or auto-discovers the latest scan for the same target) to highlight added, removed, and tag-changed assets (`diff.json` & `diff.md`).
- **Drift-Only SOC Alerting:** Configure `modules.diff.alert_webhook` (and optional `alert_on_types`) to send webhook notifications **only** when new attack surface drift appears.
- **YAML Correlation Engine (`correlate`):** SpiderFoot-style cross-event correlation rules (`wildbot/presets/correlations/`) that combine multiple signals into high-confidence alerts (`correlations.json` & `correlations.md`) — including phishing/spoofing exposure, misconfigured web surfaces, cloud exposure, and exposed services.
- **Threat Reputation & Breach Enrichment:**
  - `threat_reputation`: Keyless DNSBL checks for IPv4 (`zen.spamhaus.org`, `b.barracudacentral.org`) and domains (`dbl.spamhaus.org`).
  - `hibp`: Optional Have I Been Pwned v3 API checks for breached corporate email addresses (gracefully skipped when no API key is configured).
- **Standard Security Outputs:**
  - `sarif`: **SARIF 2.1.0** (`output.sarif`) for GitHub Code Scanning, GitLab, and CI/CD security gates.
  - `stix`: **STIX 2.1** threat intelligence bundle (`output.stix.json`) for MISP / OpenCTI.
  - `cef`: **ArcSight CEF:0** (`output.cef`) for SIEM ingestion (Sentinel, QRadar, ArcSight, Splunk).
  - Plus native `json`, `csv`, `txt`, `sqlite`, `postgres`, `neo4j`, `splunk`, `elastic`, `slack`, `discord`, `teams`, and `webhook` outputs.

### 4. Interactive Reporting, AI Intelligence, Persistent Workspaces & Local Web UI
- **AI Security Assessment & Q&A (`--ai`, `wildbot ai`, `wildbot ask`):** Opt-in, provider-agnostic LLM integration supporting **Gemini**, **OpenAI**, **Anthropic**, and local **Ollama** (auto-detected via `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `OLLAMA_URL`). Automatically redacts tokens/secrets before generating an executive risk summary, high-value subdomain triage, and P0/P1/P2 remediation roadmap (`ai_report.md`), or answering natural-language questions about any scan.
- **Auto-Saved `results/` Folder & CLI Summary:** Every scan automatically saves its outputs into `./results/<target>_<profile>_<timestamp>/` along with an auto-generated `summary.md` and offline interactive `report.html` (even on `Ctrl+C`), and prints a color-coded profile-specific results summary directly in the terminal upon completion.
- **Interactive Pentest HTML Report (`html_report`):** Offline single-file `report.html` featuring a 0–100 risk score, severity breakdown, searchable/filterable asset tabs, discovery-chain provenance, and `NEW` diff badges.
- **Persistent SQLite Workspaces (`wildbot workspace`):** Recon-ng-style multi-scan asset database (`results/workspaces/<name>.db`) tracking `first_seen`, `last_seen`, `seen_count`, tags, and severity across engagements.
- **Local Offline Browser Dashboard (`wildbot ui`):** Localhost-only (`127.0.0.1`) web UI with automatic free-port fallback if port `8080` is busy — browse saved scans, open `report.html`, compare any two scans side-by-side, and inspect workspaces.

---

## Quick Start

### Interactive Menu (Easiest)
```bash
cd ~/Desktop/wildbot
wildbot
```

### Scan Profiles

| Profile | Command | Description |
| :--- | :--- | :--- |
| `passive` | `wildbot passive example.com` | Safe passive recon (no direct traffic to target) |
| `subs-fast` | `wildbot subs-fast example.com` | Fast subdomain discovery only (passive APIs + minimal DNS, no brute-force) |
| `subs` | `wildbot subs example.com` | Subdomain discovery only (passive APIs + DNS brute-force, minimal DNS) |
| `web` | `wildbot web https://example.com` | Web probing, tech detection, and spidering |
| `emails` | `wildbot emails example.com` | Email discovery only (fast passive, no subdomain/cloud scan) |
| `cloud` | `wildbot cloud example.com` | Cloud storage buckets and tenant discovery |
| `audit` | `wildbot audit https://example.com` | Security audit (web, headers/CORS/cookies, SPF/DMARC, RDAP, DNSBL, BadDNS + HTML, SARIF, Correlations, Diff) |
| `full` | `wildbot full example.com` | Full attack surface discovery |

### Launcher Flags

| Flag | Purpose |
| :--- | :--- |
| `--dry-run` | Preview the exact WildBot command without executing it |
| `--diff` | Enable automatic baseline diffing (`diff.json` & `diff.md`) |
| `--html` | Enable interactive pentest HTML report (`report.html`) |
| `--sarif` | Enable SARIF 2.1.0 output (`output.sarif`) |
| `--stix` | Enable STIX 2.1 threat intel bundle (`output.stix.json`) |
| `--cef` | Enable ArcSight CEF SIEM output (`output.cef`) |
| `--correlate` | Run YAML correlation engine (`correlations.json` & `correlations.md`) |
| `--workspace <name>` | Auto-ingest scan results into persistent workspace `<name>` |
| `--exclude <target_or_file>` | Add out-of-scope target or exclusion file (RoE guardrail) |
| `--rate-limit <N>` | Cap HTTP requests per second (RoE guardrail) |

---

## Common Workflows

### Continuous Attack Surface Diffing & Drift Alerting
```bash
# Run a fast scan, auto-diff against previous baseline, correlate risks, and ingest into workspace
wildbot subs-fast example.com --diff --correlate --workspace acme

# Diff the latest saved scan against its previous baseline
wildbot diff

# Diff two specific scans and output Markdown or JSON
wildbot diff results/run_old results/run_new --md
wildbot diff results/run_old results/run_new --json -o drift.json

# Send a webhook alert ONLY when new drift appears
wildbot subs-fast example.com --diff -c modules.diff.alert_webhook=https://hooks.example.com/soc
```

### Pentest & CI/CD Security Audit
```bash
# Full audit with RoE rate limiting and exclusions
wildbot audit https://example.com --rate-limit 10 --exclude out-of-scope.txt

# Export SARIF + STIX + CEF from any profile
wildbot web https://example.com --sarif --stix --cef --html
```

### Persistent Workspaces
```bash
wildbot workspace create acme
wildbot workspace ingest acme
wildbot workspace stats acme
wildbot workspace query acme --type FINDING --severity HIGH
wildbot workspace query acme --type DNS_NAME --search api
```

### AI Security Assessment & Q&A
```bash
# Export any supported LLM key (Gemini, OpenAI, Anthropic, or local Ollama)
export GEMINI_API_KEY="your-key"      # or OPENAI_API_KEY / ANTHROPIC_API_KEY / OLLAMA_URL

# Generate AI executive summary, target triage & P0/P1/P2 remediation roadmap for the latest scan
wildbot ai

# Run a scan with AI summary enabled automatically
wildbot audit https://example.com --ai

# Ask natural-language questions about your latest scan (or a specific scan folder)
wildbot ask "Which subdomains look like staging or admin portals and have high-risk findings?"
```

### Local Web Dashboard & Results Browser
```bash
# List saved scans in terminal
wildbot results

# Launch offline browser dashboard at http://127.0.0.1:8080
wildbot ui --port 8080

# Run native WildBot with any raw flags (still auto-saves to results/ unless -o is passed)
wildbot raw -t example.com -p fast
```

---

## Project Layout

- `wildbot` / `./wildbot_cli.py` — Easy launcher (interactive menu, profiles, `diff`, `workspace`, `ui`, `results`).
- `./wildbot/` — Core WildBot Python package, scan modules, output modules, and correlation rules (`wildbot/presets/correlations/`).
- `./presets/` — Custom YAML presets (`quick-passive.yml`, `audit.yml`, `full-recon.yml`, `api-keys.yml.example`).
- `./results/` — Automatically saves every scan (`summary.md`, `report.html`, `output.json`, `output.txt`, `subdomains.txt`, `diff.json`, `diff.md`, `correlations.json`, `output.sarif`, `output.stix.json`, `output.cef`) and persistent workspaces (`results/workspaces/*.db`).
- `./.venv/bin/wildbot` — Native `wildbot` CLI binary.

## Adding API Keys & Secrets (`.env`)

All API keys, LLM keys, and alerting webhooks are managed in a single gitignored `.env` file at the project root:

1. Copy `.env.example` to `.env` (already created locally with `0600` permissions).
2. Fill in any keys you have (Gemini / OpenAI / Anthropic / Ollama, Shodan, VirusTotal, SecurityTrails, GitHub, Hunter.io, HIBP, Slack/Discord/Drift webhooks).
3. `wildbot` automatically loads `.env` on every run (and keeps secrets out of CLI arguments).

*(Optional legacy method: `presets/api-keys.yml` is also still supported if present.)*
