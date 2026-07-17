"""LLM wrappers — Claude (Solver) and DeepSeek (Critic).

Both are lazy-constructed (no API call at import time) and configurable
via environment variables.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from langchain_core.outputs import ChatGeneration, ChatResult

load_dotenv(override=True)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"


# ---------------------------------------------------------------------------
# Prompt rendering
# ---------------------------------------------------------------------------

def render_prompt(name: str, **vars: str) -> str:
    """Load a prompt template and substitute placeholders.

    Args:
        name: Template name without extension (e.g. ``"solver"``).
        **vars: Key-value pairs for placeholder substitution.
               Placeholders in the template look like ``{key}``.

    Returns:
        The rendered prompt string.

    Raises:
        FileNotFoundError: If the template ``.md`` does not exist.
        KeyError: If a placeholder in the template has no matching key in
            *vars*.
    """
    path = _PROMPTS_DIR / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(f"Prompt template not found: {path}")

    template = path.read_text(encoding="utf-8")

    # Use safe string formatting — raise on missing keys
    return template.format(**vars)


# ---------------------------------------------------------------------------
# Solver — Claude (Anthropic) via httpx
# ---------------------------------------------------------------------------

class _ClaudeChatModel(BaseChatModel):
    """Minimal LangChain-compatible chat model for Claude's API via httpx.

    Uses httpx directly — avoids the anthropic SDK auth issues.
    """

    model: str = "claude-sonnet-5"
    temperature: float = 0.0
    max_tokens: int = 4096
    api_key: str = ""

    @property
    def _llm_type(self) -> str:
        return "claude-httpx"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        **kwargs: Any,
    ) -> Any:
        payload_messages = []
        system_msg = None
        for msg in messages:
            if isinstance(msg, SystemMessage):
                system_msg = msg.content
            elif isinstance(msg, HumanMessage):
                payload_messages.append({"role": "user", "content": msg.content})
            elif isinstance(msg, AIMessage):
                payload_messages.append({"role": "assistant", "content": msg.content})
            elif isinstance(msg, dict):
                # Handle raw dict messages (LangChain sometimes passes these)
                role = msg.get("role", "user")
                if role == "system":
                    system_msg = msg.get("content", "")
                else:
                    payload_messages.append({"role": role, "content": msg.get("content", "")})
            else:
                payload_messages.append({"role": "user", "content": str(msg.content)})

        body: dict[str, Any] = {
            "model": self.model,
            "messages": payload_messages,
            "max_tokens": self.max_tokens,
        }
        if system_msg:
            body["system"] = system_msg
        if stop:
            body["stop_sequences"] = stop

        try:
            resp = httpx.post(
                "https://api.anthropic.com/v1/messages",
                json=body,
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                timeout=httpx.Timeout(30.0, read=120.0),
            )
            resp.raise_for_status()
            data = resp.json()
            # Extract text from all content blocks (handles text, tool_use, etc.)
            parts = []
            for block in data.get("content", []):
                if block.get("type") == "text":
                    parts.append(block.get("text", ""))
            content = "\n".join(parts) if parts else json.dumps(data.get("content", []))
        except Exception as exc:
            content = json.dumps({
                "answer": f"Solver unavailable — Claude API call failed: {exc}",
                "hypotheses": [],
                "findings": [],
                "gaps": [f"Claude API error: {exc}"],
                "next_steps": ["Check ANTHROPIC_API_KEY in .env"],
            })
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=content))])


def get_solver() -> _ClaudeChatModel:
    """Return a configured Claude LLM for the Solver role.

    Model can be overridden via ``FARO_SOLVER_MODEL`` (default
    ``claude-sonnet-5``).  The API key is read from
    ``ANTHROPIC_API_KEY``.
    """
    return _ClaudeChatModel(
        model=os.environ.get("FARO_SOLVER_MODEL", "claude-sonnet-5"),
        temperature=0.0,
        max_tokens=8192,
        api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
    )


# ---------------------------------------------------------------------------
# Critic — DeepSeek (OpenAI-compatible API via httpx)
# ---------------------------------------------------------------------------

class _DeepSeekChatModel(BaseChatModel):
    """Minimal LangChain-compatible chat model for DeepSeek's API.

    Uses httpx directly so we don't require ``langchain-openai`` or
    the ``openai`` SDK (keeps the dependency footprint small).
    """

    model: str = "deepseek-chat"
    temperature: float = 0.0
    max_tokens: int = 4096
    api_key: str = ""
    base_url: str = "https://api.deepseek.com"

    @property
    def _llm_type(self) -> str:
        return "deepseek-chat"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Call the DeepSeek chat completion API (OpenAI-compatible)."""
        # Build OpenAI-format messages
        payload_messages = []
        for msg in messages:
            if isinstance(msg, SystemMessage):
                payload_messages.append({"role": "system", "content": msg.content})
            elif isinstance(msg, HumanMessage):
                payload_messages.append({"role": "user", "content": msg.content})
            elif isinstance(msg, AIMessage):
                payload_messages.append({"role": "assistant", "content": msg.content})
            else:
                payload_messages.append({"role": "user", "content": str(msg.content)})

        body = {
            "model": self.model,
            "messages": payload_messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": False,
        }
        if stop:
            body["stop"] = stop

        try:
            resp = httpx.post(
                f"{self.base_url}/v1/chat/completions",
                json=body,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                timeout=httpx.Timeout(30.0, read=120.0),
            )
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
        except Exception:
            # Return a graceful degradation message on error
            content = json.dumps({
                "verdict": "revisions_required",
                "issues": [{
                    "severity": "error",
                    "claim": "Critic unavailable",
                    "problem": "DeepSeek API call failed — review skipped",
                    "suggestion": "Retry or manually review the Solver output",
                }],
                "missing": [],
                "approved_claims": [],
            })

        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=content))])


def get_critic() -> _DeepSeekChatModel:
    """Return a configured DeepSeek LLM for the Critic role.

    Model can be overridden via ``FARO_CRITIC_MODEL`` (default
    ``deepseek-chat``).  Reads ``DEEPSEEK_API_KEY`` for authentication
    and ``DEEPSEEK_BASE_URL`` for the API endpoint (defaults to
    ``https://api.deepseek.com``).
    """
    return _DeepSeekChatModel(
        model=os.environ.get("FARO_CRITIC_MODEL", "deepseek-chat"),
        temperature=0.0,
        max_tokens=4096,
        api_key=os.environ.get("DEEPSEEK_API_KEY", ""),
        base_url=os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
    )
