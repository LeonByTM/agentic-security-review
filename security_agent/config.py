"""Runtime configuration for the security agent.

Canonical variable convention (see docs/DECISIONS.md, D-002):

    LLM_PROVIDER      mock | openai_compatible        (default: mock)
    OPENAI_BASE_URL   OpenAI-compatible endpoint      (default: https://api.openai.com/v1)
    OPENAI_API_KEY    key for that endpoint            (never logged, never written to results)
    MODEL_NAME        explicit model id; required for openai_compatible, never guessed
    ALLOW_PAID_API    true only after lecturer permission + owner approval (default: false)
    FREE_ENDPOINT_HOSTS  comma-separated hosts treated as free/local (default: localhost,127.0.0.1,::1)

The paid-API gate is a trusted runtime check in this process. It is NOT a billing
cap enforced by the provider. See docs/SECURITY.md.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_FREE_HOSTS = ("localhost", "127.0.0.1", "::1", "host.docker.internal")


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _int(value: str | None, default: int) -> int:
    try:
        return int(value) if value not in (None, "") else default
    except ValueError:
        return default


@dataclass(frozen=True)
class Limits:
    """Bounded resource limits. All values are hard caps inside this process."""

    max_files: int = 400
    max_file_bytes: int = 200_000
    max_total_bytes: int = 5_000_000
    max_read_lines: int = 200
    max_tool_output_chars: int = 6_000
    max_search_results: int = 40
    scanner_timeout_s: int = 180
    llm_timeout_s: int = 120
    max_candidates: int = 12
    max_tool_calls_per_candidate: int = 8
    max_total_tool_calls: int = 80
    max_llm_context_chars: int = 60_000  # mode B fixed context budget
    max_total_tokens: int = 400_000  # per run; stop when exceeded (if usage is reported)


@dataclass(frozen=True)
class Settings:
    provider: str = "mock"
    base_url: str = DEFAULT_BASE_URL
    api_key: str = field(default="", repr=False)
    model_name: str = ""
    allow_paid_api: bool = False
    free_hosts: tuple[str, ...] = DEFAULT_FREE_HOSTS
    semgrep_configs: tuple[str, ...] = ()
    custom_semgrep_rules: bool = True
    semgrep_via_mcp: bool = False  # optional: run Semgrep through its MCP server (D-004 note); default CLI
    limits: Limits = field(default_factory=Limits)
    temperature: float = 0.0

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None, **overrides) -> "Settings":
        env = dict(os.environ if env is None else env)
        limits = Limits(
            max_candidates=_int(env.get("AGENT_MAX_CANDIDATES"), Limits.max_candidates),
            max_tool_calls_per_candidate=_int(
                env.get("AGENT_MAX_TOOL_CALLS_PER_CANDIDATE"), Limits.max_tool_calls_per_candidate
            ),
            max_total_tool_calls=_int(env.get("AGENT_MAX_TOTAL_TOOL_CALLS"), Limits.max_total_tool_calls),
            max_total_tokens=_int(env.get("AGENT_MAX_TOTAL_TOKENS"), Limits.max_total_tokens),
            llm_timeout_s=_int(env.get("LLM_TIMEOUT_S"), Limits.llm_timeout_s),
            scanner_timeout_s=_int(env.get("SCANNER_TIMEOUT_S"), Limits.scanner_timeout_s),
        )
        free = env.get("FREE_ENDPOINT_HOSTS")
        free_hosts = tuple(h.strip() for h in free.split(",") if h.strip()) if free else DEFAULT_FREE_HOSTS
        semgrep_cfg = env.get("SEMGREP_CONFIGS", "")
        values = dict(
            provider=env.get("LLM_PROVIDER", "mock").strip() or "mock",
            base_url=env.get("OPENAI_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
            api_key=env.get("OPENAI_API_KEY", ""),
            model_name=env.get("MODEL_NAME", "").strip(),
            allow_paid_api=_bool(env.get("ALLOW_PAID_API"), False),
            free_hosts=free_hosts,
            semgrep_configs=tuple(c.strip() for c in semgrep_cfg.split(",") if c.strip()),
            custom_semgrep_rules=_bool(env.get("SEMGREP_CUSTOM_RULES"), True),
            semgrep_via_mcp=_bool(env.get("SEMGREP_VIA_MCP"), False),
            limits=limits,
        )
        values.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**values)

    # ---- model gating -------------------------------------------------
    @property
    def endpoint_host(self) -> str:
        return (urlparse(self.base_url).hostname or "").lower()

    @property
    def endpoint_is_free(self) -> bool:
        return self.endpoint_host in {h.lower() for h in self.free_hosts}

    def model_gate(self) -> tuple[bool, str]:
        """Return (allowed, reason) for making real model calls with these settings."""
        if self.provider == "mock":
            return True, "mock provider (no network, no cost)"
        if self.provider != "openai_compatible":
            return False, f"unknown LLM_PROVIDER '{self.provider}' (use mock or openai_compatible)"
        if not self.model_name:
            return False, "MODEL_NAME is not set; the model must be configured explicitly"
        parsed = urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False, "OPENAI_BASE_URL is not a valid http(s) URL"
        if parsed.scheme == "http" and not self.endpoint_is_free:
            return False, "plain http is only allowed for local endpoints"
        if not self.endpoint_is_free and not self.allow_paid_api:
            return (
                False,
                f"endpoint host '{self.endpoint_host}' is not in FREE_ENDPOINT_HOSTS and "
                "ALLOW_PAID_API is false (course rule: no billing-backed API keys without permission)",
            )
        if not self.endpoint_is_free and not self.api_key:
            return False, "OPENAI_API_KEY is empty for a remote endpoint"
        return True, ("local/free endpoint" if self.endpoint_is_free else "remote endpoint explicitly allowed")

    def public_dict(self) -> dict:
        """Configuration safe to store in results (no secrets)."""
        return {
            "provider": self.provider,
            "base_url_host": self.endpoint_host if self.provider != "mock" else None,
            "model_name": self.model_name if self.provider != "mock" else "mock",
            "allow_paid_api": self.allow_paid_api,
            "endpoint_is_free": self.endpoint_is_free if self.provider != "mock" else True,
            "semgrep_configs": list(self.semgrep_configs),
            "custom_semgrep_rules": self.custom_semgrep_rules,
            **({"semgrep_via_mcp": True} if self.semgrep_via_mcp else {}),  # default output unchanged
            "temperature": self.temperature,
            "limits": self.limits.__dict__,
        }


PACKAGE_DIR = Path(__file__).resolve().parent
CUSTOM_RULES_DIR = PACKAGE_DIR / "rules"
