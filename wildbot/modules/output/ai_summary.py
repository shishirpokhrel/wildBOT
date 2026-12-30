import asyncio
import json

from wildbot.core.config.models import BaseModuleConfig, Field
from wildbot.core.helpers.ai_analyzer import build_report_prompts, build_scan_digest
from wildbot.core.helpers.llm_client import generate_text, resolve_llm_config
from wildbot.modules.output.base import BaseOutputModule


class ai_summary(BaseOutputModule):
    watched_events = ["*"]
    meta = {
        "description": "Generate an AI-powered executive summary, target triage, and remediation roadmap (ai_report.md)",
        "created_date": "2026-12-30",
        "author": "@wildbot",
    }

    class Config(BaseModuleConfig):
        provider: str = Field("", description="LLM provider: gemini, openai, anthropic, or ollama (auto-detected)")
        api_key: str = Field(
            "", description="LLM API key (or set GEMINI_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY)", sensitive=True
        )
        model: str = Field("", description="Optional model override")
        base_url: str = Field("", description="Optional custom API base URL (e.g., Ollama or proxy)")
        output_file: str = Field("", description="Output Markdown file path (defaults to ai_report.md)")

    async def setup(self):
        self._prep_output_dir("ai_report.md")
        self.llm_config = resolve_llm_config(
            provider=str(self.config.get("provider", "") or ""),
            api_key=str(self.config.get("api_key", "") or ""),
            model=str(self.config.get("model", "") or ""),
            base_url=str(self.config.get("base_url", "") or ""),
        )
        if self.llm_config is None:
            return (
                None,
                "No LLM API key configured (set GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or OLLAMA_URL)",
            )
        self.events_collected = []
        return True

    async def handle_event(self, event):
        if event.type in ("FINISHED",):
            return
        self.events_collected.append(event.json())

    async def report(self):
        diff_data = None
        corr_data = None
        diff_file = self.scan.home / "diff.json"
        if diff_file.is_file():
            try:
                diff_data = json.loads(diff_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        corr_file = self.scan.home / "correlations.json"
        if corr_file.is_file():
            try:
                corr_data = json.loads(corr_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass

        digest = build_scan_digest(
            self.events_collected,
            scan_name=self.scan.name,
            diff_data=diff_data,
            correlations_data=corr_data,
        )
        system_prompt, user_prompt = build_report_prompts(digest)

        try:
            analysis = await asyncio.to_thread(generate_text, self.llm_config, system_prompt, user_prompt)
        except Exception as exc:
            self.warning(f"AI summary generation failed: {exc}")
            return

        header = (
            f"# WildBot AI Security Assessment: `{self.scan.name}`\n\n"
            f"- **Provider:** `{self.llm_config.provider}` (`{self.llm_config.model}`)\n\n"
        )
        self.output_file.parent.mkdir(parents=True, exist_ok=True)
        self.output_file.write_text(header + analysis.strip() + "\n", encoding="utf-8")
        self.hugeinfo(f"Saved AI security assessment to {self.output_file}")
