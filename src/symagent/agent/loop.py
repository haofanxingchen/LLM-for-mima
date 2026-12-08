from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional

from ..config import load_config
from ..db import jdump
from ..research import pipeline
from .llm import LLMClient, LLMError
from .tools import TOOL_SCHEMAS, ToolContext, execute_tool

SYSTEM_PROMPT = """你是 SymAgent 的科研规划与执行智能体，服务对象是“对称密码分析与设计”方向的毕业设计平台。

你的工作方式类似 Codex / OpenCode：
1. 先检索平台知识库，确认目标算法、结构、轮函数、已知最佳攻击和可用建模方法。
2. 把研究任务拆成可验证的小步骤：选择攻击类型 -> 选择建模方法 -> 运行求解器 -> 独立复核 -> 写入实验库 -> 与基准比较。
3. 任何“新结果”都必须经过独立复核，并明确区分：差分特征/区分器轮数 vs 完整密钥恢复攻击。
4. 不得编造论文、复杂度或实验数据。知识库没有的记录要标注“待补录/待核验”。
5. 优先使用 run_experiment 这样的可复现工具；只有在需要新模型时才写 Python 原型。
6. 结束时调用 finish，给出：做了什么、得到什么、是否可信、下一步建议。

当前平台已实现：PRESENT 的 SAT 差分特征搜索（PySAT/RC2），以及 AES/SM4/SPECK/PRESENT 参考实现与测试向量校验。
未实现：ARX 模加 SAT 模型、线性/积分/回旋镖搜索、Hash 碰撞搜索、密钥恢复自动化。
"""


def _log(conn: sqlite3.Connection, role: str, message: str, payload: Optional[Dict[str, Any]] = None) -> None:
    conn.execute(
        "INSERT INTO events (experiment_id, role, message, payload_json) VALUES (NULL,?,?,?)",
        (role, message, jdump(payload) if payload is not None else None),
    )
    conn.commit()


def run_agent(conn: sqlite3.Connection, goal: str, max_tool_rounds: int = 12) -> Dict[str, Any]:
    cfg = load_config()
    llm_cfg = cfg["llm"]
    client = LLMClient(
        base_url=llm_cfg.get("base_url", ""),
        api_key=llm_cfg.get("api_key", ""),
        model=llm_cfg.get("model", ""),
    )
    ctx = ToolContext(conn=conn)
    messages: List[Dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": goal},
    ]
    _log(conn, "agent", f"收到研究目标：{goal}")

    for step in range(max_tool_rounds):
        try:
            data = client.chat(messages, tools=TOOL_SCHEMAS, temperature=float(llm_cfg.get("temperature", 0.1)))
        except LLMError as exc:
            _log(conn, "agent", f"LLM 调用失败：{exc}")
            return {"status": "llm_error", "summary": str(exc), "messages": messages}
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        messages.append(msg)
        content = msg.get("content") or ""
        if content:
            _log(conn, "agent", content[:2000])
        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            return {"status": "completed", "summary": content, "messages": messages}

        for tc in tool_calls:
            fn = tc.get("function") or {}
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
            except json.JSONDecodeError:
                args = {}
            _log(conn, "tool_call", f"{name}({raw_args})")
            result = execute_tool(name, args, ctx)
            payload = json.dumps(result, ensure_ascii=False)
            _log(conn, "tool_result", f"{name} -> {payload[:1500]}")
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.get("id", f"call_{step}"),
                    "content": payload[:20000],
                }
            )
            if name == "finish":
                return {
                    "status": "completed",
                    "summary": (result.get("result") or {}).get("summary", ""),
                    "messages": messages,
                }
    return {"status": "max_rounds", "summary": "达到最大工具调用轮数", "messages": messages}


def run_offline(conn: sqlite3.Connection, cipher: str = "present", max_rounds: int = 4,
                objective: str = "weight", timeout: float = 30.0) -> Dict[str, Any]:
    """Deterministic research loop used when no LLM endpoint is configured."""
    _log(conn, "planner", f"离线模式：{cipher} / differential / 1..{max_rounds} 轮")
    exp = pipeline.run_experiment(
        conn, cipher, "differential", max_rounds=max_rounds, objective=objective, timeout=timeout
    )
    best = exp.get("best_result") or {}
    summary = (
        f"离线研究完成：{cipher} 差分特征，1..{max_rounds} 轮；"
        f"最佳轮数={best.get('rounds')}，活跃S盒={best.get('active_sboxes')}，"
        f"概率=2^({best.get('probability_log2')})，报告={exp.get('report_path')}"
    )
    _log(conn, "planner", summary)
    return {"status": "completed", "summary": summary, "experiment": exp}
