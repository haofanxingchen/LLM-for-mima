"""Rubric-based LLM reviewer for completed experiments.

Inspired by PaperBench/AI Scientist reviewer roles: the reviewer is read-only,
uses a fixed rubric, and records its judgment as evidence.  It never changes
experiment status automatically and never grants a novelty claim.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List

from . import contracts, evidence, usage
from .agent.llm import LLMClient, LLMError
from .config import load_config
from .db import query
from .research import pipeline

REVIEW_PROMPT = """你是 SymAgent 的严格审稿人（reviewer）。
你只读实验记录、证据和 novelty 扫描，不执行实验，不修改代码。

审稿规则：
- 区分 characteristic / differential / hull / key recovery，不能混用；
- `partial`、`timeout`、`no_result` 不能当成成功；
- novelty_risk=low 也不等于新颖，只是“当前检索未命中”；
- 没有独立复核/证据链的结果不能 accept；
- `claim_contract.verdict=fail` 时不能 accept，只能 revise/reject；
- 不能编造论文、复杂度或攻击结果。

只输出 JSON：
{
  "verdict": "accept|revise|reject",
  "scores": {
    "soundness": 0,
    "reproducibility": 0,
    "novelty": 0,
    "significance": 0,
    "clarity": 0
  },
  "summary": "...",
  "required_checks": ["..."],
  "claim_boundary": "...",
  "must_not_claim": ["..."]
}
分数范围 0-5。novelty 分数只表示“相对当前检索的潜在贡献”，不是新颖性证明。"""


def _latest_evidence(conn: sqlite3.Connection, experiment_id: int,
                     limit: int = 30) -> List[Dict[str, Any]]:
    rows = query(
        conn,
        "SELECT kind,payload_json,created_at FROM evidence "
        "WHERE experiment_id=? ORDER BY id DESC LIMIT ?",
        (experiment_id, limit),
    )
    out = []
    for row in rows:
        try:
            payload = json.loads(row["payload_json"] or "{}")
        except json.JSONDecodeError:
            payload = {}
        out.append({"kind": row["kind"], "payload": payload, "created_at": row["created_at"]})
    return out


def review_experiment(conn: sqlite3.Connection, ident: str, timeout: float = 180.0,
                      budget_tokens: int = 5000) -> Dict[str, Any]:
    exp = pipeline.get_experiment(conn, str(ident))
    if not exp:
        raise ValueError(f"experiment not found: {ident}")
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"ok": False, "error": "LLM not configured"}
    try:
        contract_check = contracts.check_experiment(conn, str(exp["id"]))
    except Exception as exc:
        contract_check = {"verdict": "unknown", "error": str(exc)}
    context = {
        "experiment": {
            "id": exp.get("id"),
            "slug": exp.get("slug"),
            "cipher": exp.get("cipher_slug"),
            "method": exp.get("method"),
            "status": exp.get("status"),
            "target_rounds": exp.get("target_rounds"),
            "best_result": exp.get("best_result"),
            "benchmark_comparison": exp.get("benchmark_comparison"),
        },
        "claim_contract": {
            "verdict": contract_check.get("verdict"),
            "checks": contract_check.get("checks"),
            "allowed_claims": contract_check.get("allowed_claims"),
            "unsupported_phrases": contract_check.get("unsupported_phrases"),
        },
        "evidence": _latest_evidence(conn, int(exp["id"])),
    }
    client = LLMClient(llm.get("base_url", ""), llm.get("api_key", ""),
                       llm.get("model", ""), timeout=int(timeout))
    try:
        data = client.chat(
            [{"role": "system", "content": REVIEW_PROMPT},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            temperature=0.1,
            max_tokens=min(int(llm.get("max_tokens", 4096)), max(512, budget_tokens)),
        )
    except LLMError as exc:
        return {"ok": False, "error": str(exc)}
    usage.record_usage(conn, llm.get("provider"), llm.get("model"), "review", data)
    text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:].strip()
    try:
        review = json.loads(text)
    except json.JSONDecodeError:
        review = {"verdict": "revise", "summary": "reviewer returned non-JSON",
                  "raw": text[:2000]}
    eid = evidence.record_evidence(
        conn,
        "llm_review",
        payload={"experiment_id": exp["id"], **review},
        experiment_id=int(exp["id"]),
    )
    review["ok"] = True
    review["evidence_id"] = eid
    review["experiment_id"] = exp["id"]
    return review
