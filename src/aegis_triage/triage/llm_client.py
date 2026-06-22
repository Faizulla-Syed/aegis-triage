"""LLM backend abstractions. Anthropic is primary, OpenAI is a fallback."""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Any

from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential


class LLMError(RuntimeError):
    pass


class RateLimitError(LLMError):
    pass


class LLMBackend(ABC):
    @abstractmethod
    def complete(self, system: str, user: str) -> str:
        ...


class AnthropicBackend(LLMBackend):
    def __init__(
        self,
        model: str = "claude-sonnet-5",
        api_key: str | None = None,
        max_tokens: int = 4096,
    ) -> None:
        import anthropic

        self.model = model
        self.max_tokens = max_tokens
        self._client = anthropic.Anthropic(
            api_key=api_key or os.environ.get("ANTHROPIC_API_KEY"),
        )

    @retry(
        retry=retry_if_exception_type(RateLimitError),
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=2, min=2, max=30),
        reraise=True,
    )
    def complete(self, system: str, user: str) -> str:
        import anthropic

        try:
            resp = self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        except anthropic.RateLimitError as e:
            raise RateLimitError(str(e)) from e
        except anthropic.APIError as e:
            raise LLMError(str(e)) from e

        # SDK returns a list of content blocks; join their text.
        parts: list[str] = []
        for block in resp.content:
            text = getattr(block, "text", None)
            if text:
                parts.append(text)
        return "".join(parts)


class OpenAIBackend(LLMBackend):
    def __init__(
        self,
        model: str = "gpt-4o",
        api_key: str | None = None,
        max_tokens: int = 4096,
    ) -> None:
        from openai import OpenAI

        self.model = model
        self.max_tokens = max_tokens
        self._client = OpenAI(api_key=api_key or os.environ.get("OPENAI_API_KEY"))

    @retry(
        retry=retry_if_exception_type(RateLimitError),
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=2, min=2, max=30),
        reraise=True,
    )
    def complete(self, system: str, user: str) -> str:
        import openai

        try:
            resp = self._client.chat.completions.create(
                model=self.model,
                max_tokens=self.max_tokens,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                response_format={"type": "json_object"},
            )
        except openai.RateLimitError as e:
            raise RateLimitError(str(e)) from e
        except openai.APIError as e:
            raise LLMError(str(e)) from e

        content = resp.choices[0].message.content or "{}"
        return content


def default_backend() -> LLMBackend:
    """Pick a backend based on which API key is set."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        return AnthropicBackend()
    if os.environ.get("OPENAI_API_KEY"):
        return OpenAIBackend()
    raise LLMError("No LLM API key found. Set ANTHROPIC_API_KEY or OPENAI_API_KEY.")


def parse_json_forgiving(text: str) -> dict[str, Any]:
    """LLMs sometimes wrap JSON in markdown fences or add trailing prose.

    This walks the text and returns the first valid JSON object it finds.
    """
    import json
    import re

    # Strip common markdown fences.
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.S)
    if fenced:
        return json.loads(fenced.group(1))

    # Try direct parse.
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Fall back: find the largest balanced {...} span.
    depth = 0
    start = -1
    for i, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start >= 0:
                snippet = text[start : i + 1]
                try:
                    return json.loads(snippet)
                except json.JSONDecodeError:
                    continue
    raise ValueError("no JSON object found in LLM output")
