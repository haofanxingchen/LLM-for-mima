from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional

import requests


class LLMError(RuntimeError):
    def __init__(self, message: str, *, status_code: Optional[int] = None,
                 retryable: bool = False, body: Optional[str] = None):
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.body = body or ""


TRANSIENT_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}


def parse_json_loose(text: str) -> Any:
    """Extract a JSON value from a model reply (handles code fences / prose)."""
    raw = (text or "").strip()
    if not raw:
        raise LLMError("empty JSON response", retryable=False)
    fence = re.search(r"```(?:json)?\s*(.*?)```", raw, re.S | re.I)
    if fence:
        raw = fence.group(1).strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
    first = raw.find("{")
    if first >= 0:
        depth = 0
        in_str = False
        esc = False
        for i in range(first, len(raw)):
            ch = raw[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(raw[first:i + 1])
                        except json.JSONDecodeError:
                            break
    raise LLMError(f"model reply is not valid JSON: {raw[:300]}", retryable=False)


class LLMClient:
    """OpenAI-compatible chat-completions client with retry/backoff.

    Supports OpenAI, DeepSeek, Moonshot, Qwen-compatible endpoints, vLLM,
    Ollama's OpenAI-compatible endpoint, etc.  No vendor SDK is required.
    """

    def __init__(self, base_url: str, api_key: str, model: str, timeout: int = 120,
                 max_retries: int = 3, backoff_base: float = 1.0,
                 session: Optional[requests.Session] = None):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self.session = session

    def _post(self, url: str, payload: Dict[str, Any], headers: Dict[str, str]) -> requests.Response:
        requester = self.session.post if self.session is not None else requests.post
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = requester(url, json=payload, headers=headers, timeout=self.timeout)
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(min(30.0, self.backoff_base * (2 ** attempt)))
                    continue
                raise LLMError(f"LLM request failed: {exc}", retryable=True) from exc
            if resp.status_code < 400:
                return resp
            body = resp.text[:800]
            retryable = resp.status_code in TRANSIENT_STATUS
            if retryable and attempt < self.max_retries:
                delay = self.backoff_base * (2 ** attempt)
                retry_after = resp.headers.get("Retry-After") if getattr(resp, "headers", None) else None
                try:
                    if retry_after is not None:
                        delay = float(retry_after)
                except (TypeError, ValueError):
                    pass
                time.sleep(min(30.0, max(0.0, delay)))
                continue
            raise LLMError(
                f"LLM HTTP {resp.status_code}: {body}",
                status_code=resp.status_code, retryable=retryable, body=body,
            )
        raise LLMError(f"LLM request failed: {last_exc}", retryable=True)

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
        resp = self._post(url, payload, headers)
        try:
            data = resp.json()
        except ValueError as exc:
            raise LLMError(f"LLM returned non-JSON: {resp.text[:800]}",
                           status_code=resp.status_code) from exc
        if "error" in data:
            raise LLMError(f"LLM error: {data['error']}", status_code=resp.status_code)
        return data

    def chat_json(self, messages: List[Dict[str, Any]], *,
                  schema_hint: Optional[Dict[str, Any]] = None,
                  temperature: float = 0.1,
                  max_repairs: int = 1) -> Any:
        """Ask for JSON and attempt a format-repair retry on malformed output."""
        hint = json.dumps(schema_hint, ensure_ascii=False) if schema_hint else "a JSON object"
        prompt = list(messages) + [{
            "role": "user",
            "content": f"Return only valid JSON matching {hint}. Do not include prose outside JSON.",
        }]
        last_error: Optional[LLMError] = None
        for attempt in range(max(0, int(max_repairs)) + 1):
            data = self.chat(prompt, temperature=temperature)
            content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
            try:
                return parse_json_loose(content)
            except LLMError as exc:
                last_error = exc
                if attempt < max_repairs:
                    prompt = prompt + [
                        {"role": "assistant", "content": content},
                        {"role": "user", "content": "Your previous reply was not valid JSON. Repair it and return only the JSON object."},
                    ]
        raise last_error or LLMError("invalid JSON response")
