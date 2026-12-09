from __future__ import annotations

from typing import Any, Dict, List, Optional

import requests


class LLMError(RuntimeError):
    pass


class LLMClient:
    """Minimal OpenAI-compatible chat-completions client.

    Works with OpenAI, DeepSeek, Moonshot, Qwen-compatible endpoints, vLLM,
    Ollama's OpenAI-compatible endpoint, etc.  No vendor SDK is required.
    """

    def __init__(self, base_url: str, api_key: str, model: str, timeout: int = 120):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    def chat(self, messages: List[Dict[str, Any]], tools: Optional[List[Dict[str, Any]]] = None,
             temperature: float = 0.1, max_tokens: Optional[int] = None) -> Dict[str, Any]:
        if not self.model:
            raise LLMError("no model configured; set SYMAGENT_LLM_MODEL")
        url = f"{self.base_url}/chat/completions"
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens:
            payload["max_tokens"] = int(max_tokens)
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            resp = requests.post(url, json=payload, headers=headers, timeout=self.timeout)
        except requests.RequestException as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc
        if resp.status_code >= 400:
            raise LLMError(f"LLM HTTP {resp.status_code}: {resp.text[:800]}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise LLMError(f"LLM returned non-JSON: {resp.text[:800]}") from exc
        if "error" in data:
            raise LLMError(f"LLM error: {data['error']}")
        return data
