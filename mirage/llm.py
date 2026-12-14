"""Talks to the LLM. Uses only the standard library, so it works with Ollama, llama.cpp,
LM Studio or any OpenAI-compatible API."""

import asyncio
import json
import re
import urllib.request

from .config import Config

_THINK = re.compile(r"<think>.*?</think>", re.DOTALL)
_FENCE = re.compile(r"^```[a-zA-Z]*\n?|\n?```$")


class LLMError(Exception):
    pass


def _post(cfg: Config, payload: dict) -> dict:
    headers = {"Content-Type": "application/json"}
    if cfg.llm_api_key:
        headers["Authorization"] = f"Bearer {cfg.llm_api_key}"
    req = urllib.request.Request(cfg.llm_url, data=json.dumps(payload).encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=cfg.llm_timeout) as resp:
            return json.loads(resp.read())
    except Exception as exc:  # network error, timeout, bad JSON...
        raise LLMError(str(exc)) from exc


def clean(text: str) -> str:
    """Models sometimes add <think> blocks or ``` fences. A real terminal never would."""
    text = _THINK.sub("", text).strip("\n")
    text = _FENCE.sub("", text.strip())
    return text


async def chat(cfg: Config, messages: list[dict]) -> str:
    payload = {
        "model": cfg.llm_model,
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": 800,
        "stream": False,
    }
    # urllib is blocking, so run it in a thread to keep other SSH sessions responsive
    data = await asyncio.to_thread(_post, cfg, payload)
    try:
        return clean(data["choices"][0]["message"]["content"] or "")
    except (KeyError, IndexError, TypeError) as exc:
        raise LLMError(f"unexpected response: {data!r:.200}") from exc
