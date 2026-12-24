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


def _deterministic_rubric_review(
    exp: Dict[str, Any],
    contract_check: Dict[str, Any],
    ev_rows: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Deterministic offline rubric review grounded strictly in recorded evidence."""
    status = str(exp.get("status") or "")
    best = exp.get("best_result") or {}
    bench = exp.get("benchmark_comparison") or {}
    contract_verdict = str(contract_check.get("verdict") or "unknown")
    ev_kinds = {str(r.get("kind") or "") for r in ev_rows}
    has_bundle = "experiment_bundle" in ev_kinds
    has_repro = any(
        r.get("kind") == "reproduction_check" and (r.get("payload") or {}).get("ok")
        for r in ev_rows
    )
    has_novelty = "novelty_scan" in ev_kinds
    verified = bool(best.get("verified"))
    unsupported = list(contract_check.get("unsupported_phrases") or [])
    required_checks: List[str] = []
    if not has_bundle:
        required_checks.append("补齐 experiment_bundle 不可变证据快照")
    if not verified:
        required_checks.append("补齐独立复核（verified=true）")
    if not has_repro:
        required_checks.append("运行 `symagent experiment-reproduce` 独立重放核验")
    if not has_novelty:
        required_checks.append("若拟作为新结果引用，先运行 `symagent novelty` 查重")
    if unsupported:
        required_checks.append("清理越界声明短语：" + ", ".join(str(x) for x in unsupported[:5]))

    if status != "completed" or contract_verdict == "fail" or not verified or not has_bundle:
        verdict = "reject" if (status != "completed" or contract_verdict == "fail") else "revise"
    elif has_repro and not unsupported and contract_verdict == "pass":
        verdict = "accept"
    else:
        verdict = "revise"

    soundness = 5 if (verified and contract_verdict == "pass") else (3 if verified else 1)
    reproducibility = 5 if (has_bundle and has_repro) else (3 if has_bundle else 1)
    bench_verdict = str(bench.get("verdict") or "")
    novelty_score = 3 if (has_novelty and bench_verdict == "exceeds_benchmark") else (2 if has_repro else 1)
    significance = 3 if status == "completed" else 1
    clarity = 4 if not unsupported else 2

    boundary = (
        f"cipher={exp.get('cipher_slug')}, method={exp.get('method')}, "
        f"target_rounds={exp.get('target_rounds')}, benchmark={bench_verdict or 'n/a'}, "
        f"contract={contract_verdict}"
    )
    must_not_claim = [
        "不得把 reduced-round/component/fault-model 结果外推为完整黑盒破解",
        "不得把单条 characteristic 或 planner 结果写成已验证全轮密钥恢复",
        "novelty_risk=low 不构成新颖性证明",
    ]
    summary = (
        f"离线确定性 rubric 审稿（{verdict}）：status={status}，verified={verified}，"
        f"contract={contract_verdict}，bundle={has_bundle}，reproduced={has_repro}，"
        f"novelty_scan={has_novelty}。"
    )
    return {
        "mode": "offline",
        "reviewer": "deterministic-rubric-offline",
        "verdict": verdict,
        "scores": {
            "soundness": soundness,
            "reproducibility": reproducibility,
            "novelty": novelty_score,
            "significance": significance,
            "clarity": clarity,
        },
        "summary": summary,
        "required_checks": required_checks,
        "claim_boundary": boundary,
        "must_not_claim": must_not_claim,
    }


def review_experiment(conn: sqlite3.Connection, ident: str, timeout: float = 180.0,
                      budget_tokens: int = 5000, *, offline: bool = False) -> Dict[str, Any]:
    exp = pipeline.get_experiment(conn, str(ident))
    if not exp:
        raise ValueError(f"experiment not found: {ident}")
    try:
        contract_check = contracts.check_experiment(conn, str(exp["id"]))
    except Exception as exc:
        contract_check = {"verdict": "unknown", "error": str(exc)}
    ev_rows = _latest_evidence(conn, int(exp["id"]))
    if offline:
        review = _deterministic_rubric_review(exp, contract_check, ev_rows)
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
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"ok": False, "error": "LLM not configured"}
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
        "evidence": ev_rows,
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
