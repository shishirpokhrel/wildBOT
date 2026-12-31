# WildBot Roadmap

WildBot is actively developed as an open-source OSINT, Attack Surface Management (ASM), and pentest reconnaissance platform. **Watch this repository (Releases)** to get notified as milestones ship, or open an issue to suggest a feature or correlation rule.

---

## Shipped Highlights

- [x] **Focused Launcher & Profiles** (`passive`, `subs-fast`, `subs`, `web`, `emails`, `cloud`, `audit`, `full`) + interactive menu
- [x] **Keyless Security Hygiene Audits** (`http_security_audit`, `email_auth_audit`, `email_harvester`, `rdap_whois`, `threat_reputation`)
- [x] **Pure-Python TCP Port Scanner** (`tcp_portscan`) integrated into subdomain profiles
- [x] **Attack Surface Diffing & Drift-Only Webhook Alerting** (`wildbot diff`, `--diff`)
- [x] **YAML Cross-Signal Correlation Engine** (`wildbot/presets/correlations/`)
- [x] **Offline Single-File HTML Pentest Report** (`report.html`) with risk score & provenance
- [x] **Persistent SQLite Workspaces** (`wildbot workspace`) & **Offline Local Web UI** (`wildbot ui`)
- [x] **SOC & CI/CD Standard Exports** (`SARIF 2.1.0`, `STIX 2.1`, `ArcSight CEF:0`)
- [x] **Provider-Agnostic AI Triage & Scan Q&A** (`--ai`, `wildbot ai`, `wildbot ask`)

---

## Planned / Up Next

### 1. Deeper Correlations & Detection Library
- [ ] Subdomain takeover + dangling DNS correlation rules
- [ ] Exposed staging / admin / debug endpoint correlation rules
- [ ] Cloud storage public-read + sensitive filename correlation rules
- [ ] Community correlation rule pack & schema validation CLI (`wildbot correlate --validate`)

### 2. Packaging & Zero-Friction Distribution
- [ ] Pre-built Docker images published to GitHub Container Registry (`ghcr.io`)
- [ ] `pipx` / `uv tool install` packaging improvements for single-command installation
- [ ] GitHub Action for scheduled Attack Surface Drift checks with SARIF upload to GitHub Security tab

### 3. Reporting & Local Web UI
- [ ] Exportable PDF / executive slide summary from `report.html`
- [ ] Interactive attack-surface graph view inside `wildbot ui`
- [ ] Saved filter presets & asset tagging/triage workflow inside workspaces

### 4. Continuous ASM & Integrations
- [ ] Built-in lightweight scheduler (`cron`-friendly diff + alert runner)
- [ ] Jira / Linear / GitHub Issues finding exporter for P0/P1 findings
- [ ] Additional keyless passive OSINT modules

---

## Want to Help Shape the Roadmap?

- Open a [Feature Request](https://github.com/shishirpokhrel/wildBOT/issues/new?template=feature_request.yml) to vote on or propose items.
- Pick up a `good first issue` — adding a YAML correlation rule in `wildbot/presets/correlations/` takes less than 15 minutes!
