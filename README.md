# WildBot

**WildBot** is a recursive, modular OSINT, attack-surface management (ASM), pentesting, and SOC reconnaissance platform with a friendly launcher (`./run-wildbot`), ready-made presets, automatic result archiving, persistent workspaces, and an offline local web dashboard.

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

### 4. Interactive Reporting, Persistent Workspaces & Local Web UI
- **Auto-Saved `results/` Folder & CLI Summary:** Every scan automatically saves its outputs into `./results/<target>_<profile>_<timestamp>/` along with an auto-generated `summary.md` and offline interactive `report.html` (even on `Ctrl+C`), and prints a color-coded list of **Discovered Emails** and **Discovered Domains / Subdomains** directly in the terminal upon completion.
- **Interactive Pentest HTML Report (`html_report`):** Offline single-file `report.html` featuring a 0–100 risk score, severity breakdown, searchable/filterable asset tabs, discovery-chain provenance, and `NEW` diff badges.
- **Persistent SQLite Workspaces (`./run-wildbot workspace`):** Recon-ng-style multi-scan asset database (`results/workspaces/<name>.db`) tracking `first_seen`, `last_seen`, `seen_count`, tags, and severity across engagements.
- **Local Offline Browser Dashboard (`./run-wildbot ui`):** Localhost-only (`127.0.0.1`) web UI with automatic free-port fallback if port `8080` is busy — browse saved scans, open `report.html`, compare any two scans side-by-side, and inspect workspaces.

---

## Quick Start

### Interactive Menu (Easiest)
```bash
cd ~/Desktop/wildbot
./run-wildbot
```

### Scan Profiles

| Profile | Command | Description |
| :--- | :--- | :--- |
| `passive` | `./run-wildbot passive example.com` | Safe passive recon (no direct traffic to target) |
| `subs-fast` | `./run-wildbot subs-fast example.com` | Fast subdomain discovery only (passive APIs + minimal DNS, no brute-force) |
| `subs` | `./run-wildbot subs example.com` | Subdomain discovery only (passive APIs + DNS brute-force, minimal DNS) |
| `web` | `./run-wildbot web https://example.com` | Web probing, tech detection, and spidering |
| `emails` | `./run-wildbot emails example.com` | Email discovery only (fast passive, no subdomain/cloud scan) |
| `cloud` | `./run-wildbot cloud example.com` | Cloud storage buckets and tenant discovery |
| `audit` | `./run-wildbot audit https://example.com` | Security audit (web, headers/CORS/cookies, SPF/DMARC, RDAP, DNSBL, BadDNS + HTML, SARIF, Correlations, Diff) |
| `full` | `./run-wildbot full example.com` | Full attack surface discovery |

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

### Local Web Dashboard & Results Browser
```bash
# List saved scans in terminal
./run-wildbot results

# Launch offline browser dashboard at http://127.0.0.1:8080
./run-wildbot ui --port 8080

# Run native WildBot with any raw flags (still auto-saves to results/ unless -o is passed)
./run-wildbot raw -t example.com -p fast
```

---

## Project Layout

- `./run-wildbot` / `./wildbot_cli.py` — Easy launcher (interactive menu, profiles, `diff`, `workspace`, `ui`, `results`).
- `./wildbot/` — Core WildBot Python package, scan modules, output modules, and correlation rules (`wildbot/presets/correlations/`).
- `./presets/` — Custom YAML presets (`quick-passive.yml`, `audit.yml`, `full-recon.yml`, `api-keys.yml.example`).
- `./results/` — Automatically saves every scan (`summary.md`, `report.html`, `output.json`, `output.txt`, `subdomains.txt`, `diff.json`, `diff.md`, `correlations.json`, `output.sarif`, `output.stix.json`, `output.cef`) and persistent workspaces (`results/workspaces/*.db`).
- `./.venv/bin/wildbot` — Native `wildbot` CLI binary.

## Adding Optional API Keys

1. Copy `presets/api-keys.yml.example` to `presets/api-keys.yml`.
2. Uncomment and fill in any API keys you have (Shodan, VirusTotal, SecurityTrails, GitHub, HIBP `modules.hibp.api_key`, etc.).
3. `./run-wildbot` automatically loads `presets/api-keys.yml` whenever it exists.
