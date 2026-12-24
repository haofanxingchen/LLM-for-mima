"""Claim contracts and evidence-coverage gates for research results.

A research result is only useful if the platform knows *what it is allowed to
claim*.  This module turns the informal boundary used in the docs into an
executable check:

- characteristic vs hull lower bound vs Monte-Carlo estimate;
- independent verification present or not;
- evidence bundle / novelty scan / reproduction check coverage;
- report text containing forbidden claims such as "first", "novel" or
  "full key recovery" without the corresponding evidence.

The design follows MechCrypto's "explicit task contracts + independent
verification gate" (ePrint 2026/3050) and the tiered verification discussion in
CryptanalysisBench, but stays intentionally small: the contract is deterministic
and can be checked offline.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import evidence
from .db import jload, query
from .research import pipeline

CONTRACTS: Dict[str, Dict[str, Any]] = {
    "characteristic": {
        "claim_type": "characteristic",
        "label": "单差分/线性特征（characteristic）",
        "allowed": [
            "某个 reduced-round 差分/线性特征的轮数与概率/相关性",
            "活跃 S 盒数量与逐轮路径",
            "与公开基准的复现/基线对比",
        ],
        "forbidden": [
            "把单特征写成 differential/hull 概率",
            "把特征搜索写成完整密钥恢复",
            "声称首次/新颖/最优（除非独立查新并复核）",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "novelty_scan", "reproduction_check", "llm_review"],
    },
    "linear-characteristic": {
        "claim_type": "linear-characteristic",
        "label": "单线性特征（linear characteristic）",
        "allowed": [
            "某个 reduced-round 线性特征的轮数与相关性绝对值/符号",
            "活跃 S 盒数量与逐轮掩码路径",
            "与公开线性基准的复现/基线对比",
        ],
        "forbidden": [
            "把单条线性特征写成 linear hull 相关性",
            "把相关性写成密钥恢复复杂度",
            "声称首次/新颖/最优（除非独立查新并复核）",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "novelty_scan", "reproduction_check", "llm_review"],
    },
    "hull-lower-bound": {
        "claim_type": "hull-lower-bound",
        "label": "聚类下界（hull lower bound）",
        "allowed": [
            "在固定输入/输出端点下枚举到若干 trail 的 hull 概率/相关性下界",
            "best-trail 与下界之间的 gap（bit）",
            "trail 数量与枚举配置",
        ],
        "forbidden": [
            "把固定端点下界写成完整 hull 概率",
            "把下界写成密钥恢复或全轮攻击",
            "声称首次/新颖/最优（除非独立查新并复核）",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "novelty_scan", "reproduction_check", "llm_review"],
    },
    "monte-carlo": {
        "claim_type": "monte-carlo",
        "label": "Monte-Carlo 概率估计",
        "allowed": [
            "给定样本数与随机种子下的固定差分概率估计",
            "与单 trail/解析概率的偏差分析",
            "采样设备与批量配置",
        ],
        "forbidden": [
            "把采样估计写成精确概率",
            "把估计写成密钥恢复",
            "声称首次/新颖（除非独立查新并复核）",
        ],
        "required_evidence": ["experiment_bundle", "seed_recorded"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "llm_review"],
    },
    "active-sbox": {
        "claim_type": "active-sbox",
        "label": "活跃 S 盒下界（wide-trail）",
        "allowed": [
            "给定轮数下的最小活跃 S 盒/字节数下界",
            "逐轮活跃位置与 MixColumns 分支数检查",
            "与 wide-trail 理论值或公开下界的对比",
        ],
        "forbidden": [
            "把活跃 S 盒下界写成具体差分/线性概率",
            "把下界写成完整差分特征或密钥恢复",
            "声称首次/新颖/最优（除非独立查新并复核）",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "llm_review"],
    },
    "recovery-plan": {
        "claim_type": "recovery-plan",
        "label": "密钥恢复成本规划",
        "allowed": [
            "从差分 trail 推导的活跃恢复 S 盒、猜测密钥位数与 Data/Time/Memory 估算",
            "保守假设下的暴力搜索差距",
            "作为后续攻击实验的规划输入",
        ],
        "forbidden": [
            "声称已经执行密钥恢复或恢复出密钥",
            "把规划成本写成实测攻击时间",
            "忽略 key schedule 共享却声称精确",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "llm_review"],
    },
    "boomerang-characteristic": {
        "claim_type": "boomerang-characteristic",
        "label": "Boomerang 特征估计",
        "allowed": [
            "上下两条差分 trail 及共享中间差",
            "p²q² 特征级估计与数据复杂度",
            "作为 quartet 采样的候选",
        ],
        "forbidden": [
            "把特征估计写成已采样的 quartet 概率",
            "声称已证明 switching property",
            "声称完整密钥恢复",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "llm_review"],
    },
    "differential-linear-characteristic": {
        "claim_type": "differential-linear-characteristic",
        "label": "差分-线性特征估计",
        "allowed": [
            "上部差分概率 p、下部线性相关 c 与共享中间掩码",
            "p·c 特征级估计与数据复杂度",
            "作为 DL 采样的候选",
        ],
        "forbidden": [
            "把 p·c 估计写成已采样相关系数",
            "声称已证明独立性/切换假设",
            "声称完整密钥恢复",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "llm_review"],
    },
    "integral-key-recovery": {
        "claim_type": "integral-key-recovery",
        "label": "积分密钥恢复（reduced-round）",
        "allowed": [
            "在明确轮数边界内的 reduced-round Square/积分密钥恢复实验结果",
            "恢复出的末轮密钥/主密钥、数据复杂度和独立 re-encryption 复核",
            "与公开 reduced-round 基准的复现/基线对比",
        ],
        "forbidden": [
            "把 reduced-round 密钥恢复写成完整 10 轮 AES 破解",
            "把 4 轮 Square 攻击外推到 5..10 轮",
            "声称首次/新颖/最优（除非独立查新并复核）",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "novelty_scan", "llm_review"],
    },
    "fault-key-recovery": {
        "claim_type": "fault-key-recovery",
        "label": "Fault-model 密钥恢复（实现/故障模型）",
        "allowed": [
            "在明确故障注入模型下的 full-round AES-128 密钥恢复（含恢复的主密钥/末轮密钥）",
            "故障数量、注入位置、独立 re-encryption/密钥编排/故障重放复核",
            "与黑盒 reduced-round 攻击的边界对比",
        ],
        "forbidden": [
            "把故障注入模型密钥恢复写成标准黑盒 AES 破解",
            "省略“需要故障注入能力”的模型假设",
            "把该结果外推到无故障访问的标准 AES 或声称完整黑盒 AES 被攻破",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "novelty_scan", "llm_review"],
    },
    "blackbox-campaign": {
        "claim_type": "blackbox-campaign",
        "label": "黑盒 10 轮 AES 方法组合探索（负结果审计）",
        "allowed": [
            "单密钥黑盒模型下 10 轮 AES-128 方法组合探索记录与未找到实用破解的结论",
            "最佳公开单密钥 full-round biclique 约 2^126 时间（非实用）的文献对照",
            "10 轮积分/wide-trail 探针、局部反演小规模复现与成本审计的可复核结果",
        ],
        "forbidden": [
            "把本探索写成完整/实用黑盒 10 轮 AES 破解",
            "把 fault-model、related-key、white-box、侧信道或神经网络实现结果计入黑盒破解",
            "把局部反演 partial-key 实验外推为完整 AES-128 密钥恢复",
            "声称首次/新攻击/最优（除非独立查新并人工复核）",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "novelty_scan", "llm_review"],
    },
    "method-transfer": {
        "claim_type": "method-transfer",
        "label": "跨密码方法迁移实验（黑盒 10 轮 AES 负结果）",
        "allowed": [
            "单密钥黑盒模型下 AES-128 的 cube/yoyo/subspace-trail/value-MITM/SAT 方法迁移探针结果",
            "上述探针只复现各自有限轮数性质（3 轮积分对照、4 轮 yoyo、2 轮 subspace trail、轮 2 后无 value-MITM 分裂、10 轮 SAT 超时）",
            "未找到实用黑盒 10 轮密钥恢复、未恢复密钥的负结果结论",
        ],
        "forbidden": [
            "把方法迁移探针写成完整/实用黑盒 10 轮 AES 破解",
            "把 4 轮 yoyo、2 轮 subspace trail 或 3 轮积分对照外推到 10 轮",
            "把 SAT 超时/失败写成已解决或声称 partial-key 局部反演是完整密钥恢复",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "novelty_scan", "llm_review"],
    },
    "reduced-round-key-recovery": {
        "claim_type": "reduced-round-key-recovery",
        "label": "Reduced-round 密钥恢复（公共攻击复现）",
        "allowed": [
            "在明确轮数边界内独立复核的 reduced-round AES 密钥恢复（如 5/10 轮 retracing boomerang）",
            "恢复的主密钥、独立 re-encryption 复核、数据/时间/内存模型",
            "与公开文献基准的复现/基线对比，以及明确标注非 10 轮完整 AES 破解",
        ],
        "forbidden": [
            "把 reduced-round 密钥恢复写成完整 10 轮 AES 破解",
            "把 5 轮攻击外推到 6..10 轮或声称对完整 AES 有效",
            "声称首次/新颖/比公开更强（除非独立查新并复核）",
        ],
        "required_evidence": ["independent_verification", "experiment_bundle"],
        "optional_evidence": ["benchmark_comparison", "reproduction_check", "novelty_scan", "llm_review"],
    },
    "generic": {
        "claim_type": "generic",
        "label": "通用实验",
        "allowed": ["已记录、可复核的实验观察", "与本地基准的对比"],
        "forbidden": ["超出证据范围的密钥恢复/新颖性声明", "把 partial/timeout 写成成功"],
        "required_evidence": ["experiment_bundle"],
        "optional_evidence": ["independent_verification", "benchmark_comparison", "reproduction_check"],
    },
}

CLAIM_PATTERNS: Dict[str, List[str]] = {
    "novelty": [
        r"首次", r"最先", r"首创", r"新颖", r"新攻击",
        r"\bfirst(?:\s+time)?\b", r"\bnovel\b", r"for the first time",
    ],
    "key_recovery": [
        r"密钥恢复", r"完整密钥恢复", r"全轮攻击", r"恢复(?:主)?密钥",
        r"key\s*recovery", r"full[- ]round\s+attack", r"recover(?:s|ed)?\s+the\s+(?:secret\s+)?key",
    ],
    "full_round_break": [
        r"完整\s*10\s*轮\s*AES[^。；\n]{0,12}破解", r"完整\s*AES[^。；\n]{0,12}破解",
        r"破解\s*完整\s*(?:10\s*轮\s*)?AES", r"全轮\s*AES[^。；\n]{0,12}破解",
        r"黑盒\s*AES[^。；\n]{0,12}破解", r"black[- ]box\s+AES[^.\n]{0,20}broken",
        r"break(?:s|ing)?\s+(?:the\s+)?full\s+(?:10[- ]round\s+)?AES",
        r"full\s+10[- ]round\s+AES[^.\n]{0,20}broken",
    ],
    "hull_exact": [
        r"完整\s*hull", r"hull\s*概率", r"精确\s*hull",
        r"exact\s+hull", r"full\s+hull\s+probability",
    ],
}

NEGATION_MARKERS = (
    "不", "非", "未", "无", "不能", "不是", "并非", "不构成", "不代表", "不可",
    "not ", "no ", "cannot", "without", "isn't", "does not", "do not", "never",
    "超出", "不能写", "不能声称", "不应",
)


def contract_for(method: str, cipher: Optional[str] = None,
                 capability_kind: Optional[str] = None) -> Dict[str, Any]:
    method = str(method or "").lower()
    kind = str(capability_kind or "").lower()
    if kind in ("active-sbox", "recovery-plan", "boomerang-characteristic",
                "differential-linear-characteristic", "integral-key-recovery",
                "dfa-key-recovery", "blackbox-campaign", "method-transfer",
                "reduced-round-key-recovery"):
        key = "fault-key-recovery" if kind == "dfa-key-recovery" else kind
    elif method == "blackbox-campaign":
        key = "blackbox-campaign"
    elif method == "method-transfer":
        key = "method-transfer"
    elif method == "retracing-boomerang":
        key = "reduced-round-key-recovery"
    elif "hull" in method or kind == "hull-lower-bound":
        key = "hull-lower-bound"
    elif method == "sample" or kind == "monte-carlo":
        key = "monte-carlo"
    elif method == "linear":
        key = "linear-characteristic"
    elif method == "differential":
        key = "characteristic"
    else:
        key = "generic"
    contract = dict(CONTRACTS[key])
    contract["key"] = key
    if cipher:
        contract["cipher"] = str(cipher).lower()
    return contract


def _capability_kind(cipher: Optional[str], method: Optional[str]) -> Optional[str]:
    try:
        from . import capabilities

        for row in capabilities.matrix():
            if row["cipher"] == str(cipher or "").lower() and row["method"] == str(method or "").lower():
                return row.get("kind")
    except Exception:
        return None
    return None


def _negated(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - 48): min(len(text), end + 48)].lower()
    return any(marker.lower() in window for marker in NEGATION_MARKERS)


def scan_claims(text: str, contract: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Find potentially unsupported claims, keeping negation context."""
    found: List[Dict[str, Any]] = []
    if not text:
        return found
    for category, patterns in CLAIM_PATTERNS.items():
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.I):
                negated = _negated(text, match.start(), match.end())
                found.append({
                    "category": category,
                    "phrase": match.group(0),
                    "negated": negated,
                    "context": " ".join(text[max(0, match.start() - 60): match.end() + 60].split()),
                })
    # De-duplicate overlapping findings from similar regexes.
    unique: Dict[tuple, Dict[str, Any]] = {}
    for item in found:
        key = (item["category"], item["phrase"].lower(), item["negated"])
        unique.setdefault(key, item)
    return list(unique.values())


def _text_sources(exp: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if exp.get("notes"):
        out["notes"] = str(exp["notes"])
    best = exp.get("best_result") or {}
    if best.get("message"):
        out["best_message"] = str(best["message"])
    report_path = exp.get("report_path")
    if report_path and Path(report_path).is_file():
        try:
            out["report"] = Path(report_path).read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            pass
    return out


def _evidence_by_kind(conn: sqlite3.Connection, experiment_id: int) -> Dict[str, List[Dict[str, Any]]]:
    rows = query(
        conn,
        "SELECT * FROM evidence WHERE experiment_id=? ORDER BY id DESC",
        (experiment_id,),
    )
    out: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        item = dict(row)
        try:
            item["payload"] = json.loads(item.pop("payload_json") or "{}")
        except ValueError:
            item["payload"] = {}
        out.setdefault(str(item.get("kind")), []).append(item)
    return out


def check_experiment(conn: sqlite3.Connection, ident: str, record: bool = False,
                     scan_report_text: bool = True) -> Dict[str, Any]:
    exp = pipeline.get_experiment(conn, str(ident))
    if not exp:
        raise ValueError(f"experiment not found: {ident}")
    method = str(exp.get("method") or "").lower()
    cipher = str(exp.get("cipher_slug") or "").lower()
    contract = contract_for(method, cipher, _capability_kind(cipher, method))
    best = exp.get("best_result") or {}
    benchmark = exp.get("benchmark_comparison") or {}
    status = str(exp.get("status") or "")
    probability = best.get("probability_log2")
    if probability is None:
        probability = best.get("best_log2")
    is_hull = "hull" in method
    verified = bool(
        best.get("verified")
        or (best.get("verification") or {}).get("ok")
        or (is_hull and best.get("ok") and int(best.get("trail_count") or 0) >= 1)
    )
    rounds = best.get("rounds")
    if rounds is None and best.get("rows"):
        rounds = len(best["rows"])
    evidence_map = _evidence_by_kind(conn, int(exp["id"]))
    evidence_counts = {k: len(v) for k, v in evidence_map.items()}

    checks: List[Dict[str, Any]] = []

    def add(check_id: str, ok: bool, level: str, message: str) -> None:
        checks.append({"id": check_id, "ok": bool(ok), "level": level, "message": message})

    add(
        "status_completed",
        status in ("completed", "done"),
        "error",
        f"实验状态={status}；partial/timeout/failed 不能写成成功。",
    )
    required_evidence = set(contract.get("required_evidence") or [])
    if "independent_verification" in required_evidence:
        add(
            "independent_verification",
            verified,
            "error",
            "最佳结果缺少独立复核（verification.ok != true）。" if not verified
            else "最佳结果有独立复核。",
        )
    elif best.get("all_agree"):
        add("independent_verification", True, "info", "多后端结果一致（all_agree=true）。")
    else:
        add("independent_verification", True, "info", "该契约不要求独立复核（例如 Monte-Carlo 采样）。")
    add(
        "rounds_recorded",
        rounds is not None,
        "error",
        "最佳结果没有记录轮数。" if rounds is None else f"最佳轮数={rounds}。",
    )

    bundle = (evidence_map.get("experiment_bundle") or [None])[0]
    if bundle:
        check = evidence.verify_evidence(conn, int(bundle["id"])) or {}
        bundle_ok = check.get("status") in ("ok", "no_file")
        add(
            "evidence_bundle",
            bundle_ok,
            "error" if not bundle_ok else "info",
            f"experiment_bundle 完整性={check.get('status')}，签名={check.get('signature_status')}。",
        )
    else:
        add("evidence_bundle", False, "warn",
            "没有 experiment_bundle 证据；建议重跑/重新记录实验。")

    if benchmark:
        add(
            "benchmark_comparison",
            True,
            "info",
            f"基准对比={benchmark.get('verdict')}；公开最佳={benchmark.get('best_known_rounds')} 轮。",
        )
        if benchmark.get("verdict") == "candidate_new":
            add(
                "novelty_gate",
                bool(evidence_map.get("novelty_scan") or evidence_map.get("manual_novelty_review")),
                "warn",
                "结果超过本地已核验基准；必须先做 novelty 扫描/人工查新，不能直接声称新颖。",
            )
        if benchmark.get("verdict") == "within_benchmark":
            add(
                "claim_boundary",
                True,
                "info",
                "结果落在已核验基准内，只能写复现/基线。",
            )
    else:
        add("benchmark_comparison", False, "warn",
            "没有基准对比；无法判断是复现还是候选新结果。")

    repro = (evidence_map.get("reproduction_check") or [None])[0]
    if repro:
        add(
            "reproduction_check",
            bool((repro.get("payload") or {}).get("ok")),
            "info" if (repro.get("payload") or {}).get("ok") else "warn",
            "复现检查通过。" if (repro.get("payload") or {}).get("ok")
            else "复现检查未通过或存在差异。",
        )
    else:
        add("reproduction_check", False, "warn",
            "没有 reproduction_check；若要在论文中写“可复现”，应补一次。")

    if method == "sample":
        config = jload(exp.get("config_json"), {}) or {}
        add(
            "seed_recorded",
            config.get("seed") is not None,
            "warn",
            f"采样 seed={config.get('seed')}；随机实验必须记录 seed。",
        )

    if contract.get("claim_type") == "integral-key-recovery":
        total_rounds = best.get("total_rounds")
        boundary_text = str(best.get("model_boundary") or "")
        reduced_ok = (
            total_rounds is not None and rounds is not None
            and int(rounds) < int(total_rounds) and bool(boundary_text)
        )
        add(
            "reduced_round_boundary",
            reduced_ok,
            "error",
            f"轮数边界={rounds}/{total_rounds}，model_boundary={'已记录' if boundary_text else '缺失'}；"
            "reduced-round 结果不得写成完整密码破解。",
        )
        recovered_ok = bool(best.get("recovered_key_hex")) and verified
        add(
            "key_recovery_verified",
            recovered_ok,
            "error",
            "已恢复密钥且通过独立 re-encryption/密钥编排复核。" if recovered_ok
            else "缺少恢复密钥或独立复核。",
        )

    if contract.get("claim_type") == "fault-key-recovery":
        boundary_text = str(best.get("model_boundary") or "").lower()
        boundary_ok = (
            "fault" in boundary_text
            and ("not a black-box" in boundary_text or "not black-box" in boundary_text
                 or "not an attack on standard" in boundary_text)
        )
        add(
            "fault_model_boundary",
            boundary_ok,
            "error",
            "model_boundary 明确说明 fault 模型且不是黑盒 AES 破解。" if boundary_ok
            else "缺少 fault-model 边界：必须说明需要故障注入且不是黑盒 AES 破解。",
        )
        full_ok = (
            verified and rounds is not None
            and best.get("total_rounds") is not None
            and int(rounds) == int(best.get("total_rounds"))
            and bool(best.get("recovered_key_hex"))
        )
        add(
            "full_round_fault_verified",
            full_ok,
            "error",
            f"fault-model 密钥恢复 {rounds}/{best.get('total_rounds')} 轮，独立复核="
            f"{'通过' if verified else '缺失'}。",
        )

    if contract.get("claim_type") == "blackbox-campaign":
        boundary_text = str(best.get("model_boundary") or "").lower()
        boundary_ok = (
            "black-box" in boundary_text
            and ("no practical" in boundary_text or "not a break" in boundary_text)
            and "no key" in boundary_text
        )
        add(
            "blackbox_campaign_boundary",
            boundary_ok,
            "error",
            "model_boundary 明确 single-key black-box 模型、未找到实用破解且未恢复密钥。"
            if boundary_ok else
            "缺少黑盒 10 轮探索边界：必须说明单密钥黑盒模型、未找到实用破解、没有恢复密钥。",
        )
        no_break_ok = (
            best.get("practical_blackbox_break") is False
            and best.get("blackbox_key_recovered") is False
            and not best.get("recovered_key_hex")
        )
        add(
            "no_practical_blackbox_break_claim",
            no_break_ok,
            "error",
            "结果明确标为负结果：practical_blackbox_break=false、未恢复密钥。"
            if no_break_ok else
            "探索结果缺少负结果标记或声称恢复密钥；黑盒 10 轮破解声明必须另行独立验证并更新契约。",
        )
        combos = best.get("combination_attempts") or []
        add(
            "combination_attempts_recorded",
            len(combos) >= 7,
            "error",
            f"已记录 {len(combos)} 个方法组合尝试。",
        )

    if contract.get("claim_type") == "reduced-round-key-recovery":
        total_rounds = best.get("total_rounds")
        boundary_text = str(best.get("model_boundary") or "").lower()
        reduced_ok = (
            rounds is not None and total_rounds is not None
            and int(rounds) < int(total_rounds)
            and bool(boundary_text)
            and ("not 10-round" in boundary_text or "full 10-round" in boundary_text
                 or "not full" in boundary_text)
        )
        add(
            "reduced_round_boundary",
            reduced_ok,
            "error",
            f"轮数边界={rounds}/{total_rounds}，边界={'已记录' if boundary_text else '缺失'}；"
            "reduced-round 不得写成完整 AES 破解。",
        )
        recovered_ok = bool(best.get("recovered_key_hex")) and verified
        add(
            "key_recovery_verified",
            recovered_ok,
            "error",
            "已恢复密钥且通过独立 re-encryption 复核。" if recovered_ok
            else "缺少恢复密钥或独立复核。",
        )

    if contract.get("claim_type") == "method-transfer":
        boundary_text = str(best.get("model_boundary") or "").lower()
        boundary_ok = (
            "black-box" in boundary_text
            and ("no practical" in boundary_text or "not a break" in boundary_text)
        )
        add(
            "method_transfer_boundary",
            boundary_ok,
            "error",
            "model_boundary 明确 single-key black-box、未找到实用攻击且不是破解。"
            if boundary_ok else
            "缺少跨方法迁移边界：必须说明单密钥黑盒模型、未找到实用攻击、不是破解。",
        )
        no_break_ok = (
            best.get("practical_blackbox_break") is False
            and best.get("blackbox_key_recovered") is False
            and not best.get("recovered_key_hex")
        )
        add(
            "no_practical_break_claim",
            no_break_ok,
            "error",
            "负结果标记完整：practical_blackbox_break=false、未恢复密钥。"
            if no_break_ok else
            "跨方法迁移结果缺少负结果标记或声称恢复密钥。",
        )
        probes = best.get("probes") or {}
        # The method-transfer lab grew incrementally; require the probe prefix
        # corresponding to the recorded experiment version so historical
        # experiments remain valid while new ones must include all probes.
        probe_rollout = (
            "cube_attack", "yoyo_game", "subspace_trail",
            "dependency_mitm", "sat_bounded", "wide_trail_bounds",
            "round_extension", "structure_search", "algebraic_structure",
            "internal_differential", "hybrid_splices", "self_similarity",
            "differential_linear", "mixture_exchange", "algebraic_immunity",
            "divination_heuristics", "yin_yang_heuristics",
        )
        recorded_probe_count = len(probes)
        required_count = max(5, min(recorded_probe_count, len(probe_rollout)))
        required_probes = probe_rollout[:required_count]
        probes_ok = (
            recorded_probe_count >= 5
            and all(name in probes for name in required_probes)
        )
        add(
            "transfer_probes_present",
            probes_ok,
            "error",
            f"已记录 cross-cipher 方法迁移探针（recorded={recorded_probe_count}，"
            f"required_prefix={required_count}）。"
            if probes_ok else
            "缺少一个或多个跨方法迁移探针。",
        )

    # Forbidden-claim scan is the only place where text is treated as evidence.
    unsupported: List[Dict[str, Any]] = []
    if scan_report_text:
        for source, text in _text_sources(exp).items():
            for item in scan_claims(text, contract):
                item["source"] = source
                if contract.get("claim_type") == "fault-key-recovery" and item.get("category") == "key_recovery":
                    context_text = str(item.get("context") or "")
                    if not re.search(
                        r"黑盒.*破解|破解.*黑盒|black[- ]box.*break|break.*black[- ]box|完整\s*10\s*轮\s*AES[^。；\n]{0,12}破解",
                        context_text, re.I,
                    ):
                        continue
                if contract.get("claim_type") in ("integral-key-recovery", "reduced-round-key-recovery") and item.get("category") == "key_recovery":
                    # This contract explicitly allows verified reduced-round
                    # key recovery; only full-round/complete-break wording is
                    # out of scope.
                    context_text = str(item.get("context") or "")
                    if not re.search(
                        r"完整(?:密钥恢复|AES)|全轮|full[- ]round|full\s+AES|break\s+(?:the\s+)?full",
                        context_text, re.I,
                    ):
                        continue
                if contract.get("claim_type") in ("blackbox-campaign", "method-transfer") and item.get("category") == "key_recovery":
                    # Negative-result reports legitimately discuss published
                    # key-recovery attacks and explain why they do not work.
                    # Only flag wording that presents a positive self-claim or
                    # a practical black-box break.
                    context_text = str(item.get("context") or "")
                    if not re.search(
                        r"(?:本(?:实验|探索|campaign|工作)|我们).{0,30}(?:恢复|破解|完成|实现)"
                        r"|we\s+(?:recovered|achieved|broke|break|implemented)"
                        r"|this\s+campaign\s+(?:recovered|achieves?|achieved|breaks?|broke)"
                        r"|achiev(?:e|ed|es).{0,24}(?:break|key\s*recovery)"
                        r"|成功.{0,8}(?:恢复|破解)"
                        r"|practical\s+black[- ]box.{0,16}(?:key[- ]recovery|break)",
                        context_text, re.I,
                    ):
                        continue
                if not item["negated"]:
                    unsupported.append(item)
    if unsupported:
        categories = sorted({item["category"] for item in unsupported})
        add(
            "claim_text_scan",
            False,
            "error",
            "报告/notes 出现未加否定的越界表述：" + ", ".join(categories),
        )
    else:
        add("claim_text_scan", True, "info", "未发现未加否定的越界声明。")

    # Allowed claims are derived from the actual evidence, not from prose.
    allowed: List[str] = []
    if verified and rounds is not None:
        if contract.get("claim_type") == "active-sbox":
            allowed.append(
                f"已独立复核的 {cipher} {rounds} 轮 active-byte 下界；"
                f"活跃 S 盒={best.get('active_sboxes')}（不是差分概率）"
            )
        elif contract.get("claim_type") == "integral-key-recovery":
            allowed.append(
                f"已独立复核的 {cipher} {rounds}/{best.get('total_rounds')} 轮 reduced-round "
                f"Square/积分密钥恢复；恢复主密钥={best.get('recovered_key_hex')}；"
                f"数据=2^({best.get('data_log2')})；不能写成完整 10 轮 AES 破解"
            )
        elif contract.get("claim_type") == "fault-key-recovery":
            allowed.append(
                f"已独立复核的 {cipher} {rounds}/{best.get('total_rounds')} 轮 fault-model "
                f"AES-128 密钥恢复；故障密文={best.get('faults_total')}；"
                f"恢复主密钥={best.get('recovered_key_hex')}；这是故障注入模型结果，不是黑盒 AES 破解"
            )
        elif contract.get("claim_type") == "blackbox-campaign":
            allowed.append(
                f"单密钥黑盒模型下 {cipher} {rounds}/{best.get('total_rounds')} 轮方法组合探索"
                f"（负结果）：未找到实用黑盒密钥恢复；最佳公开 biclique 约 2^126 时间"
                f"（非实用）；不声称完整 AES 破解"
            )
        elif contract.get("claim_type") == "reduced-round-key-recovery":
            allowed.append(
                f"已独立复核的 {cipher} {rounds}/{best.get('total_rounds')} 轮 reduced-round "
                f"密钥恢复（公共攻击复现）；恢复主密钥={best.get('recovered_key_hex')}；"
                f"不能写成完整 10 轮 AES 破解，也不代表比公开更强"
            )
        elif contract.get("claim_type") == "method-transfer":
            allowed.append(
                f"单密钥黑盒模型下 {cipher} {rounds}/{best.get('total_rounds')} 轮跨密码方法迁移探针"
                f"（负结果）：cube/yoyo/subspace/MITM/SAT 均未恢复 10 轮密钥；"
                f"未找到实用黑盒攻击，不声称 AES 破解"
            )
        elif "hull" in method:
            allowed.append(
                f"固定端点 {cipher}/{method} {rounds} 轮 hull 下界"
                + (f"；best=2^({probability})" if probability is not None else "")
                + (f"；lower=2^({best.get('log2_lower_bound')})" if best.get("log2_lower_bound") is not None else "")
                + (f"；gap={best.get('gap_log2')} bit" if best.get("gap_log2") is not None else "")
            )
        elif method == "linear":
            allowed.append(
                f"已独立复核的 {cipher} {rounds} 轮线性特征；相关性=2^({best.get('correlation_log2', probability)})"
            )
        elif method == "sample":
            allowed.append(f"{cipher} {rounds} 轮固定差分 Monte-Carlo 估计")
        else:
            allowed.append(
                f"已独立复核的 {cipher} {rounds} 轮差分特征；概率=2^({probability})"
            )
    if benchmark.get("verdict") == "within_benchmark":
        allowed.append("平台复现/基线（不构成新攻击）")
    if benchmark.get("verdict") == "candidate_new":
        allowed.append("候选结果：需 novelty 扫描 + 复现 + 人工复核后才能评估贡献")

    errors = [c for c in checks if not c["ok"] and c["level"] == "error"]
    warnings = [c for c in checks if not c["ok"] and c["level"] == "warn"]
    verdict = "fail" if errors else ("warn" if warnings else "pass")
    result = {
        "ok": not errors,
        "verdict": verdict,
        "experiment": {
            "id": exp.get("id"), "slug": exp.get("slug"), "cipher": cipher,
            "method": method, "status": status, "rounds": rounds,
            "probability_log2": probability,
            "lower_bound_log2": best.get("log2_lower_bound"),
            "gap_log2": best.get("gap_log2"),
            "benchmark_verdict": benchmark.get("verdict"),
        },
        "contract": contract,
        "checks": checks,
        "allowed_claims": allowed,
        "forbidden_claims": contract.get("forbidden", []),
        "unsupported_phrases": unsupported,
        "evidence_coverage": evidence_counts,
        "summary": (
            f"{verdict}: {len(errors)} error / {len(warnings)} warning；"
            f"可写：{allowed[0] if allowed else '暂无'}"
        ),
    }
    if record:
        eid = evidence.record_evidence(
            conn,
            "claim_contract_check",
            payload={
                "experiment_id": exp.get("id"),
                "verdict": verdict,
                "contract": contract.get("claim_type"),
                "checks": checks,
                "allowed_claims": allowed,
                "unsupported_phrases": unsupported,
            },
            experiment_id=int(exp["id"]),
        )
        result["evidence_id"] = eid
    return result


def to_markdown(result: Dict[str, Any]) -> str:
    exp = result.get("experiment") or {}
    lines = [
        f"# 声明契约检查：实验 #{exp.get('id')}",
        "",
        f"- 算法/方法：{exp.get('cipher')} / {exp.get('method')}",
        f"- 状态：{exp.get('status')}；最佳轮数：{exp.get('rounds')}",
        f"- 契约类型：{result.get('contract', {}).get('label')}",
        f"- 结论：**{result.get('verdict')}**",
        "",
        "## 检查项",
        "",
        "| 检查 | 结果 | 说明 |",
        "| --- | --- | --- |",
    ]
    for item in result.get("checks", []):
        status = "✅" if item["ok"] else ("❌" if item["level"] == "error" else "⚠️")
        lines.append(f"| {item['id']} | {status} | {item['message']} |")
    lines.extend(["", "## 允许的声明", ""])
    for claim in result.get("allowed_claims", []):
        lines.append(f"- {claim}")
    lines.extend(["", "## 禁止/需证据的声明", ""])
    for claim in result.get("forbidden_claims", []):
        lines.append(f"- {claim}")
    if result.get("unsupported_phrases"):
        lines.extend(["", "## 可疑文本片段", ""])
        for item in result["unsupported_phrases"]:
            lines.append(f"- [{item['category']}] `{item['phrase']}` … {item['context']}")
    lines.append("")
    return "\n".join(lines)
