from __future__ import annotations

import email.utils
import inspect
import json
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests


class LLMError(RuntimeError):
    pass


def is_deepseek_provider(base_url: str = "", model: str = "", provider: str = "") -> bool:
    """Return True when the target endpoint or model belongs to the DeepSeek family."""
    prov = (provider or "").strip().lower()
    url = (base_url or "").strip().lower()
    mod = (model or "").strip().lower()
    return (
        "deepseek" in prov
        or "deepseek" in url
        or mod.startswith("deepseek-")
        or "deepseek/" in mod
    )


def is_reasoning_model(model: str = "") -> bool:
    """Detect reasoning / thinking-mode models (DeepSeek-Reasoner / R1 / o1 / o3 / QwQ)."""
    mod = (model or "").strip().lower()
    if not mod:
        return False
    markers = (
        "deepseek-reasoner",
        "deepseek-r1",
        "reasoner",
        "-thinking",
        "qwq",
    )
    if any(m in mod for m in markers):
        return True
    base = mod.split("/")[-1]
    return base.startswith(("o1", "o3", "o4-mini"))


def detect_model_profile(
    model: str = "",
    base_url: str = "",
    provider: str = "",
) -> Dict[str, Any]:
    """Return protocol capabilities & defaults tailored to DeepSeek and OpenAI-compatible models."""
    ds = is_deepseek_provider(base_url, model, provider)
    reasoning = is_reasoning_model(model)
    if ds and reasoning:
        return {
            "family": "deepseek-reasoner",
            "is_deepseek": True,
            "is_reasoning": True,
            "default_max_tokens": 16384,
            "min_max_tokens": 8192,
            "omit_temperature": True,
            "supports_reasoning_content": True,
            "supports_prefix_cache": True,
            "supports_tools": True,
            "enforce_alternating_roles": True,
        }
    if ds:
        return {
            "family": "deepseek-chat",
            "is_deepseek": True,
            "is_reasoning": False,
            "default_max_tokens": 8192,
            "min_max_tokens": 4096,
            "omit_temperature": False,
            "supports_reasoning_content": False,
            "supports_prefix_cache": True,
            "supports_tools": True,
            "enforce_alternating_roles": False,
        }
    if reasoning:
        return {
            "family": "reasoning-generic",
            "is_deepseek": False,
            "is_reasoning": True,
            "default_max_tokens": 16384,
            "min_max_tokens": 4096,
            "omit_temperature": True,
            "supports_reasoning_content": True,
            "supports_prefix_cache": True,
            "supports_tools": True,
            "enforce_alternating_roles": False,
        }
    return {
        "family": "openai-compatible",
        "is_deepseek": False,
        "is_reasoning": False,
        "default_max_tokens": 4096,
        "min_max_tokens": 1024,
        "omit_temperature": False,
        "supports_reasoning_content": False,
        "supports_prefix_cache": False,
        "supports_tools": True,
        "enforce_alternating_roles": False,
    }


def sanitize_messages_for_model(
    messages: List[Dict[str, Any]],
    *,
    model: str = "",
    base_url: str = "",
    provider: str = "",
) -> List[Dict[str, Any]]:
    """Normalize chat messages for DeepSeek (including Thinking/Reasoner mode) & OpenAI APIs.

    Key DeepSeek-Reasoner / V3.2-Thinking protocol invariants enforced:
    1. ``reasoning_content`` on assistant messages from *prior* user turns is stripped
       so the API never returns HTTP 400 or wastes context window.
    2. ``reasoning_content`` on assistant messages inside the *current* user turn
       (between the latest ``user`` message and tool-call follow-ups) is preserved
       for reasoning models and removed for non-reasoning models.
    3. Orphaned ``tool`` messages without a preceding assistant ``tool_calls`` entry
       are dropped so compaction or partial resume never triggers HTTP 400.
    4. Consecutive ``user`` messages are merged cleanly when ``enforce_alternating_roles``
       is active (DeepSeek-R1 rejects adjacent user turns).
    """
    profile = detect_model_profile(model, base_url, provider)
    last_user_idx = -1
    for i, m in enumerate(messages):
        if m.get("role") == "user":
            last_user_idx = i

    cleaned: List[Dict[str, Any]] = []
    valid_tool_call_ids: set[str] = set()

    for idx, raw in enumerate(messages):
        item = dict(raw)
        role = item.get("role")

        if role == "assistant":
            in_current_turn = idx > last_user_idx and last_user_idx >= 0
            if profile["supports_reasoning_content"] and in_current_turn:
                # Preserve reasoning_content during active multi-tool-call thinking turn.
                if "reasoning_content" in item and item["reasoning_content"] is None:
                    item["reasoning_content"] = ""
            else:
                item.pop("reasoning_content", None)

            tcs = item.get("tool_calls") or []
            if tcs:
                valid_tool_call_ids = {
                    str(tc.get("id") or "") for tc in tcs if isinstance(tc, dict)
                }
            else:
                item.pop("tool_calls", None)
                valid_tool_call_ids = set()

            if item.get("content") is None:
                item["content"] = ""
            cleaned.append(item)
            continue

        if role == "tool":
            tcid = str(item.get("tool_call_id") or "")
            if not valid_tool_call_ids or (tcid and tcid not in valid_tool_call_ids):
                # Drop orphaned tool response so DeepSeek/OpenAI never returns 400.
                continue
            item["content"] = "" if item.get("content") is None else str(item.get("content"))
            cleaned.append(item)
            continue

        if role == "user":
            valid_tool_call_ids = set()
            item["content"] = "" if item.get("content") is None else str(item.get("content"))
            if (
                profile["enforce_alternating_roles"]
                and cleaned
                and cleaned[-1].get("role") == "user"
            ):
                cleaned[-1] = {
                    **cleaned[-1],
                    "content": f"{cleaned[-1]['content']}\n\n{item['content']}".strip(),
                }
            else:
                cleaned.append(item)
            continue

        # system or other role
        item.pop("reasoning_content", None)
        cleaned.append(item)

    return cleaned


def _parse_retry_after(resp: requests.Response, default_wait: float, cap: float = 30.0) -> float:
    """Honor HTTP Retry-After (seconds or RFC-7231 date) for 429/503 responses."""
    raw = resp.headers.get("Retry-After") if getattr(resp, "headers", None) else None
    if not raw:
        return min(cap, default_wait)
    raw = str(raw).strip()
    try:
        secs = float(raw)
        return max(0.2, min(cap, secs))
    except ValueError:
        pass
    try:
        dt_val = email.utils.parsedate_to_datetime(raw)
        if dt_val is not None:
            secs = dt_val.timestamp() - time.time()
            if secs > 0:
                return max(0.2, min(cap, secs))
    except Exception:
        pass
    return min(cap, default_wait)


class LLMClient:
    """OpenAI-compatible & DeepSeek-optimized chat-completions client.

    Supports:
    - DeepSeek V3 (`deepseek-chat`) & DeepSeek R1/V3.2 Thinking (`deepseek-reasoner`),
      with automatic `max_tokens` headroom, sampling-parameter sanitization, and
      per-turn `reasoning_content` boundary management;
    - SSE streaming (`chat_stream`) with keepalive chunk assembly so long DeepSeek
      reasoning chains never hit blocking socket timeouts;
    - `Retry-After`-aware exponential backoff on 429/5xx transient failures.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout: int = 180,
        max_retries: int = 2,
        retry_backoff: float = 1.5,
        provider: str = "",
        fallbacks: Optional[List[Dict[str, Any]]] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.provider = provider
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff = max(0.0, float(retry_backoff))
        self.fallbacks: List[Dict[str, Any]] = [dict(fb) for fb in (fallbacks or []) if isinstance(fb, dict) and fb.get("base_url") and fb.get("model")]
        self.last_used_provider: str = provider
        self.last_used_model: str = model
        self.failover_events: List[Dict[str, Any]] = []
        self.profile = detect_model_profile(model, self.base_url, provider)

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _build_payload(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        stream: bool = False,
        response_format: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        profile = detect_model_profile(self.model, self.base_url, self.provider)
        sanitized = sanitize_messages_for_model(
            messages,
            model=self.model,
            base_url=self.base_url,
            provider=self.provider,
        )
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": sanitized,
        }
        if not profile["omit_temperature"]:
            payload["temperature"] = temperature

        resolved_max_tokens: Optional[int] = None
        if max_tokens is not None and int(max_tokens) > 0:
            resolved_max_tokens = int(max_tokens)
            if profile["is_reasoning"] and resolved_max_tokens < profile["min_max_tokens"]:
                resolved_max_tokens = profile["min_max_tokens"]
        elif profile["is_deepseek"] or profile["is_reasoning"]:
            resolved_max_tokens = int(profile["default_max_tokens"])
        if resolved_max_tokens is not None:
            payload["max_tokens"] = resolved_max_tokens

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        if response_format:
            # DeepSeek requires the word "json" in messages when response_format=json_object is used.
            if response_format.get("type") == "json_object":
                has_json_word = any(
                    "json" in str(m.get("content") or "").lower()
                    for m in sanitized
                )
                if not has_json_word and sanitized:
                    sanitized = list(sanitized)
                    sanitized[-1] = {
                        **sanitized[-1],
                        "content": f"{sanitized[-1].get('content') or ''}\n\nRespond with a valid JSON object.",
                    }
                    payload["messages"] = sanitized
            payload["response_format"] = response_format

        if stream:
            payload["stream"] = True
            payload["stream_options"] = {"include_usage": True}

        return payload

    def _post_once(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        *,
        stream: bool = False,
    ) -> requests.Response:
        last_exc: Optional[Exception] = None
        attempts = self.max_retries + 1
        for attempt in range(attempts):
            try:
                resp = requests.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=self.timeout,
                    stream=stream,
                )
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    time.sleep(self.retry_backoff * (2 ** attempt))
                    continue
                raise LLMError(f"LLM request failed: {exc}") from exc
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < attempts - 1:
                wait_s = _parse_retry_after(resp, self.retry_backoff * (2 ** attempt))
                resp.close()
                time.sleep(wait_s)
                continue
            return resp
        raise LLMError(f"LLM request failed: {last_exc}")

    @staticmethod
    def _is_failover_eligible(exc: Exception) -> bool:
        msg = str(exc).lower()
        return any(
            marker in msg
            for marker in (
                "http 429", "http 500", "http 502", "http 503", "http 504",
                "rate limit", "overloaded", "request failed", "timed out", "connection",
            )
        )

    def _chat_direct(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        response_format: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self.model:
            raise LLMError("no model configured; set SYMAGENT_LLM_MODEL")
        url = f"{self.base_url}/chat/completions"
        payload = self._build_payload(
            messages,
            tools=tools,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=False,
            response_format=response_format,
        )
        resp = self._post_once(url, payload, self._headers(), stream=False)
        if resp.status_code >= 400:
            raise LLMError(f"LLM HTTP {resp.status_code}: {resp.text[:800]}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise LLMError(f"LLM returned non-JSON: {resp.text[:800]}") from exc
        if "error" in data:
            raise LLMError(f"LLM error: {data['error']}")
        self.last_used_provider = self.provider
        self.last_used_model = self.model
        return data

    def chat(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        response_format: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        from .. import usage as _usage

        _usage.enforce_budget_guardrail()
        try:
            return self._chat_direct(
                messages,
                tools=tools,
                temperature=temperature,
                max_tokens=max_tokens,
                response_format=response_format,
            )
        except LLMError as primary_exc:
            if not self.fallbacks or not self._is_failover_eligible(primary_exc):
                raise
            last_err: Exception = primary_exc
            for fb in self.fallbacks:
                fb_client = LLMClient(
                    base_url=str(fb["base_url"]),
                    api_key=str(fb.get("api_key") or ""),
                    model=str(fb["model"]),
                    timeout=self.timeout,
                    max_retries=min(1, self.max_retries),
                    retry_backoff=self.retry_backoff,
                    provider=str(fb.get("provider") or ""),
                )
                try:
                    data = fb_client._chat_direct(
                        messages,
                        tools=tools,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        response_format=response_format,
                    )
                    ev = {
                        "from_provider": self.provider or self.base_url,
                        "from_model": self.model,
                        "to_provider": fb_client.provider or fb_client.base_url,
                        "to_model": fb_client.model,
                        "reason": str(primary_exc)[:240],
                    }
                    self.failover_events.append(ev)
                    self.last_used_provider = fb_client.provider
                    self.last_used_model = fb_client.model
                    data = dict(data)
                    data["_failover"] = ev
                    return data
                except LLMError as fb_exc:
                    last_err = fb_exc
            raise last_err

    def chat_json(
        self,
        messages: List[Dict[str, Any]],
        *,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Request strict JSON-object output (native DeepSeek/OpenAI `response_format`),
        with transparent fallback if an OpenAI-compatible proxy rejects `response_format`."""
        try:
            return self.chat(
                messages,
                tools=None,
                temperature=temperature,
                max_tokens=max_tokens,
                response_format={"type": "json_object"},
            )
        except LLMError as exc:
            err_l = str(exc).lower()
            if "response_format" in err_l or "json_object" in err_l or "http 400" in err_l:
                return self.chat(messages, tools=None, temperature=temperature, max_tokens=max_tokens)
            raise

    @classmethod
    def from_config(
        cls,
        llm_cfg: Optional[Dict[str, Any]] = None,
        *,
        tier: str = "default",
        timeout: Optional[int] = None,
        model_override: Optional[str] = None,
    ) -> "LLMClient":
        """Build an LLMClient from platform config with DeepSeek fast/reasoning tier routing + failover chain."""
        from ..config import load_config, resolve_fallback_endpoints

        if llm_cfg is None:
            llm_cfg = load_config().get("llm") or {}
        model = str(model_override or resolve_tier_model(llm_cfg, tier=tier))
        fallbacks = resolve_fallback_endpoints(llm_cfg, tier=tier)
        return cls(
            base_url=str(llm_cfg.get("base_url") or ""),
            api_key=str(llm_cfg.get("api_key") or ""),
            model=model,
            timeout=int(timeout if timeout is not None else (llm_cfg.get("timeout") or 180)),
            provider=str(llm_cfg.get("provider") or ""),
            fallbacks=fallbacks,
        )

    def _chat_stream_direct(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Stream SSE chunks (including DeepSeek `reasoning_content` & tool call deltas)
        and reassemble a standard OpenAI chat-completion response dict."""
        if not self.model:
            raise LLMError("no model configured; set SYMAGENT_LLM_MODEL")
        url = f"{self.base_url}/chat/completions"
        payload = self._build_payload(
            messages,
            tools=tools,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=True,
        )
        resp = self._post_once(url, payload, self._headers(), stream=True)
        if resp.status_code >= 400:
            body = resp.text[:800]
            resp.close()
            raise LLMError(f"LLM HTTP {resp.status_code}: {body}")

        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "application/json" in ctype and "text/event-stream" not in ctype:
            try:
                data = resp.json()
            except ValueError as exc:
                raise LLMError(f"LLM returned non-JSON: {resp.text[:800]}") from exc
            finally:
                resp.close()
            if "error" in data:
                raise LLMError(f"LLM error: {data['error']}")
            self.last_used_provider = self.provider
            self.last_used_model = self.model
            return data

        content_parts: List[str] = []
        reasoning_parts: List[str] = []
        tool_calls_by_index: Dict[int, Dict[str, Any]] = {}
        usage_data: Dict[str, Any] = {}
        finish_reason: Optional[str] = None
        response_id: str = ""
        response_model: str = self.model

        try:
            for raw_line in resp.iter_lines(decode_unicode=True):
                if not raw_line:
                    continue
                line = raw_line.strip()
                if not line or line.startswith(":"):
                    # DeepSeek sends `: keep-alive` SSE comments during long reasoning
                    continue
                if line.startswith("data:"):
                    data_str = line[5:].strip()
                else:
                    continue
                if data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                if "error" in chunk:
                    raise LLMError(f"LLM stream error: {chunk['error']}")
                if chunk.get("id"):
                    response_id = str(chunk["id"])
                if chunk.get("model"):
                    response_model = str(chunk["model"])
                if chunk.get("usage"):
                    usage_data = dict(chunk["usage"])
                    if on_event:
                        on_event({"type": "usage", "usage": usage_data})

                choices = chunk.get("choices") or []
                if not choices:
                    continue
                c0 = choices[0] or {}
                if c0.get("finish_reason"):
                    finish_reason = str(c0["finish_reason"])
                delta = c0.get("delta") or {}

                rc = delta.get("reasoning_content")
                if rc:
                    reasoning_parts.append(str(rc))
                    if on_event:
                        on_event({"type": "reasoning_delta", "delta": str(rc)})

                txt = delta.get("content")
                if txt:
                    content_parts.append(str(txt))
                    if on_event:
                        on_event({"type": "content_delta", "delta": str(txt)})

                for tc_delta in delta.get("tool_calls") or []:
                    if not isinstance(tc_delta, dict):
                        continue
                    idx = int(tc_delta.get("index", len(tool_calls_by_index)))
                    entry = tool_calls_by_index.setdefault(
                        idx,
                        {
                            "id": "",
                            "type": "function",
                            "function": {"name": "", "arguments": ""},
                        },
                    )
                    if tc_delta.get("id"):
                        entry["id"] = str(tc_delta["id"])
                    if tc_delta.get("type"):
                        entry["type"] = str(tc_delta["type"])
                    fn_d = tc_delta.get("function") or {}
                    if fn_d.get("name"):
                        entry["function"]["name"] += str(fn_d["name"])
                    if fn_d.get("arguments"):
                        entry["function"]["arguments"] += str(fn_d["arguments"])
                    if on_event:
                        on_event({"type": "tool_call_delta", "index": idx, "delta": tc_delta})
        finally:
            resp.close()

        msg: Dict[str, Any] = {
            "role": "assistant",
            "content": "".join(content_parts),
        }
        if reasoning_parts:
            msg["reasoning_content"] = "".join(reasoning_parts)
        if tool_calls_by_index:
            msg["tool_calls"] = [tool_calls_by_index[k] for k in sorted(tool_calls_by_index)]

        self.last_used_provider = self.provider
        self.last_used_model = self.model
        return {
            "id": response_id,
            "model": response_model,
            "choices": [{"index": 0, "message": msg, "finish_reason": finish_reason or "stop"}],
            "usage": usage_data,
        }

    def chat_stream(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        try:
            return self._chat_stream_direct(
                messages,
                tools=tools,
                temperature=temperature,
                max_tokens=max_tokens,
                on_event=on_event,
            )
        except LLMError as primary_exc:
            if not self.fallbacks or not self._is_failover_eligible(primary_exc):
                raise
            last_err: Exception = primary_exc
            for fb in self.fallbacks:
                fb_client = LLMClient(
                    base_url=str(fb["base_url"]),
                    api_key=str(fb.get("api_key") or ""),
                    model=str(fb["model"]),
                    timeout=self.timeout,
                    max_retries=min(1, self.max_retries),
                    retry_backoff=self.retry_backoff,
                    provider=str(fb.get("provider") or ""),
                )
                try:
                    ev = {
                        "from_provider": self.provider or self.base_url,
                        "from_model": self.model,
                        "to_provider": fb_client.provider or fb_client.base_url,
                        "to_model": fb_client.model,
                        "reason": str(primary_exc)[:240],
                    }
                    if on_event:
                        on_event({"type": "llm_failover", **ev})
                    data = fb_client._chat_stream_direct(
                        messages,
                        tools=tools,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        on_event=on_event,
                    )
                    self.failover_events.append(ev)
                    self.last_used_provider = fb_client.provider
                    self.last_used_model = fb_client.model
                    data = dict(data)
                    data["_failover"] = ev
                    return data
                except LLMError as fb_exc:
                    last_err = fb_exc
            raise last_err


def resolve_tier_model(llm_cfg: Dict[str, Any], tier: str = "default") -> str:
    """Resolve model name by tier: 'reasoning' -> reasoning_model, 'fast' -> fast_model, else model."""
    default_m = str(llm_cfg.get("model") or "").strip()
    t = str(tier or "default").strip().lower()
    if t == "reasoning":
        return str(llm_cfg.get("reasoning_model") or default_m).strip()
    if t == "fast":
        return str(llm_cfg.get("fast_model") or default_m).strip()
    return default_m


def create_llm_client(
    client_cls: Any,
    llm_cfg: Dict[str, Any],
    *,
    tier: str = "default",
    timeout: Optional[int] = None,
    model_override: Optional[str] = None,
) -> Tuple[Any, str]:
    """Instantiate `client_cls` (real LLMClient or monkeypatched test double) with DeepSeek tier routing."""
    model = str(model_override or resolve_tier_model(llm_cfg, tier=tier))
    t_out = int(timeout if timeout is not None else (llm_cfg.get("timeout") or 180))
    kwargs: Dict[str, Any] = {"timeout": t_out}
    try:
        sig = inspect.signature(client_cls.__init__)
        if "provider" in sig.parameters:
            kwargs["provider"] = str(llm_cfg.get("provider") or "")
        if "fallbacks" in sig.parameters:
            from ..config import resolve_fallback_endpoints

            kwargs["fallbacks"] = resolve_fallback_endpoints(llm_cfg, tier=tier)
    except (TypeError, ValueError):
        pass
    client = client_cls(
        str(llm_cfg.get("base_url") or ""),
        str(llm_cfg.get("api_key") or ""),
        model,
        **kwargs,
    )
    return client, model


def parse_json_payload(text: str) -> Tuple[Optional[Any], Optional[str]]:
    """Resiliently extract & parse a JSON object or array from LLM output (strips fences/trailing commas)."""
    raw = str(text or "").strip()
    if not raw:
        return None, "empty response"

    def _try(s: str) -> Optional[Any]:
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return None

    res = _try(raw)
    if res is not None:
        return res, None
    cleaned = re.sub(r"^```(?:json)?\s*", "", raw, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned).strip()
    res = _try(cleaned)
    if res is not None:
        return res, None
    no_trail = re.sub(r",\s*([}\]])", r"\1", cleaned)
    res = _try(no_trail)
    if res is not None:
        return res, None
    for open_c, close_c in (("{", "}"), ("[", "]")):
        s_idx = no_trail.find(open_c)
        e_idx = no_trail.rfind(close_c)
        if s_idx >= 0 and e_idx > s_idx:
            res = _try(no_trail[s_idx:e_idx + 1])
            if res is not None:
                return res, None
    return None, "non-JSON LLM response"


def chat_json_safe(
    client: Any,
    messages: List[Dict[str, Any]],
    *,
    temperature: float = 0.1,
    max_tokens: Optional[int] = None,
) -> Tuple[Dict[str, Any], Optional[Any], str]:
    """Call `client.chat_json` (or `client.chat` on test doubles) and return `(raw_data, parsed_json, raw_text)`."""
    if hasattr(client, "chat_json"):
        data = client.chat_json(messages, temperature=temperature, max_tokens=max_tokens)
    else:
        data = client.chat(messages, temperature=temperature, max_tokens=max_tokens)
    text = str(((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "")
    parsed, _ = parse_json_payload(text)
    return data, parsed, text
