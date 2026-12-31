# Contributing to WildBot

Thank you for your interest in contributing to **WildBot**! Contributions of all kinds are welcome — new OSINT/audit modules, YAML correlation rules, output formats, bug fixes, tests, and documentation improvements.

## Great First Contributions

- **New YAML correlation rules** in `wildbot/presets/correlations/` (e.g., cloud misconfigurations, takeover patterns, exposed admin panels).
- **New passive OSINT or security hygiene modules** in `wildbot/modules/` with a matching unit test in `wildbot/test/test_step_2/module_tests/`.
- **Reporting & UI enhancements** in `wildbot/core/helpers/report_builder.py` and `wildbot/core/helpers/web_ui.py`.
- **Bug reports & feature requests** using the GitHub issue templates.

## Local Development Setup

```bash
git clone https://github.com/shishirpokhrel/wildBOT.git
cd wildBOT
uv sync --group dev
```

## Running Tests & Linting

```bash
# Lint & format check
uv run ruff check .

# Run core WildBot feature tests
uv run pytest wildbot/test/test_step_1/test_ai_analyzer.py \
  wildbot/test/test_step_1/test_correlator.py \
  wildbot/test/test_step_1/test_report_builder.py \
  wildbot/test/test_step_1/test_scan_diff.py \
  wildbot/test/test_step_1/test_workspace_and_ui.py

# Run a specific module test
uv run pytest wildbot/test/test_step_2/module_tests/test_module_tcp_portscan.py
```

## Pull Request Guidelines

1. Fork the repository and create a feature branch from `main`.
2. Keep module-specific code inside the module itself and reuse `self.helpers` where possible.
3. Add or update unit tests for any new or modified module/helper.
4. Ensure `uv run ruff check` and relevant `pytest` tests pass before opening a PR.
5. Open a pull request against `https://github.com/shishirpokhrel/wildBOT` describing what changed and why.
