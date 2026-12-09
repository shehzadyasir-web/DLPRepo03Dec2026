"""Versioned GenAI / shadow-AI host list (policy may extend; defaults ship in the bundle)."""
from __future__ import annotations

VERSION = "2026.12.09.1"

# Maintained list — not keystroke logging; used for paste/upload/prompt inspection only.
DEFAULT_GENAI_HOSTS: list[str] = [
    "chatgpt.com",
    "chat.openai.com",
    "gemini.google.com",
    "claude.ai",
    "copilot.microsoft.com",
    "www.perplexity.ai",
    "chat.deepseek.com",
    "poe.com",
    "chat.mistral.ai",
    "meta.ai",
    "www.meta.ai",
    "grok.x.ai",
    "x.ai",
    "huggingface.co",
    "chat.baidu.com",
    "you.com",
    "pi.ai",
    "character.ai",
    "www.bing.com",  # Copilot web entry
]


def merged_ai_domains(policy_hosts: list[str] | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for h in list(DEFAULT_GENAI_HOSTS) + list(policy_hosts or []):
        x = str(h).lower().strip().lstrip(".")
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out