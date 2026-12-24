from __future__ import annotations

import json
from typing import Any, Dict, List, Optional


def _fmt(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def experiment_markdown(experiment: Dict[str, Any], runs: List[Dict[str, Any]],
                        events: Optional[List[Dict[str, Any]]] = None) -> str:
    lines: List[str] = []
    lines.append(f"# 实验报告：{experiment.get('name') or experiment.get('slug')}")
    lines.append("")
    lines.append("## 1. 基本信息")
    lines.append("")
    lines.append("| 字段 | 值 |")
    lines.append("| --- | --- |")
    try:
        config = json.loads(experiment.get("config_json") or "{}")
    except (TypeError, ValueError):
        config = {}
    for key in ("slug", "cipher_slug", "variant", "method", "objective", "target_rounds", "status", "started_at", "finished_at"):
        lines.append(f"| {key} | {_fmt(experiment.get(key))} |")
    lines.append(f"| engine | {_fmt(config.get('engine', 'auto'))} |")
    lines.append("")
    is_linear = experiment.get("method") == "linear"
    value_label = "相关性 log2" if is_linear else "路径概率 log2"
    lines.append("## 2. 搜索记录")
    lines.append("")
    lines.append(f"| 轮数 | 状态 | 活跃 S 盒 | {value_label} | 用时(s) | 输入 | 输出 |")
    lines.append("| ---: | --- | ---: | ---: | ---: | --- | --- |")
    for run in runs:
        result = run.get("result") or {}
        lines.append(
            "| {round} | {status} | {active} | {prob} | {secs} | `{ind}` | `{out}` |".format(
                round=_fmt(run.get("round_index")),
                status=_fmt(run.get("status")),
                active=_fmt(result.get("active_sboxes")),
                prob=_fmt(result.get("correlation_log2", result.get("probability_log2"))),
                secs=_fmt(result.get("solve_seconds")),
                ind=result.get("input_diff") or result.get("input_mask") or "-",
                out=result.get("output_diff") or result.get("output_mask") or "-",
            )
        )
    lines.append("")
    best = experiment.get("best_result") or {}
    if best:
        lines.append("## 3. 最佳结果")
        lines.append("")
        lines.append(f"- 轮数：{_fmt(best.get('rounds'))}")
        lines.append(f"- 活跃 S 盒：{_fmt(best.get('active_sboxes'))}")
        if is_linear:
            lines.append(
                f"- 相关性：2^({_fmt(best.get('correlation_log2', best.get('probability_log2')))})"
                f"（符号 {_fmt(best.get('correlation_sign'))}）"
            )
            lines.append(f"- 输入掩码：`{best.get('input_mask', best.get('input_diff'))}`")
            lines.append(f"- 输出掩码：`{best.get('output_mask', best.get('output_diff'))}`")
        else:
            lines.append(f"- 路径概率：2^({_fmt(best.get('probability_log2'))})")
            lines.append(f"- 输入差分：`{best.get('input_diff')}`")
            lines.append(f"- 输出差分：`{best.get('output_diff')}`")
        lines.append("")
        lines.append("### 逐轮线性路径" if is_linear else "### 逐轮差分路径")
        lines.append("")
        trail = best.get("trail", [])
        if is_linear:
            lines.append("| 轮 | 输入掩码 | S 盒后 | pLayer 后 | 活跃 S 盒 |")
            lines.append("| ---: | --- | --- | --- | ---: |")
            for entry in trail:
                active = sum(1 for s in entry.get("sboxes", []) if s.get("din"))
                lines.append(
                    f"| {entry.get('round')} | `{entry.get('input_mask')}` | "
                    f"`{entry.get('after_sbox')}` | `{entry.get('after_p')}` | {active} |"
                )
        elif trail and "dx_in" in trail[0]:
            lines.append("| 轮 | dx_in | dy_in | dx_out | dy_out | log2p |")
            lines.append("| ---: | --- | --- | --- | --- | ---: |")
            for entry in trail:
                lines.append(
                    f"| {entry.get('round')} | `{entry.get('dx_in')}` | `{entry.get('dy_in')}` | "
                    f"`{entry.get('dx_out')}` | `{entry.get('dy_out')}` | {_fmt(entry.get('probability_log2'))} |"
                )
        else:
            lines.append("| 轮 | 输入差分 | S 盒后 | pLayer 后 | 活跃 S 盒 |")
            lines.append("| ---: | --- | --- | --- | --- |")
            for entry in trail:
                active = sum(1 for s in entry.get("sboxes", []) if s.get("din"))
                lines.append(
                    f"| {entry.get('round')} | `{entry.get('input_diff')}` | `{entry.get('after_sbox')}` | "
                    f"`{entry.get('after_p')}` | {active} |"
                )
        lines.append("")
        if best.get("verification"):
            lines.append(f"- 独立复核：`{best['verification']}`")
            lines.append("")
    if experiment.get("benchmark_comparison"):
        lines.append("## 4. 与基准库对比")
        lines.append("")
        bc = experiment["benchmark_comparison"]
        lines.append(f"- 已知最佳轮数：{_fmt(bc.get('best_known_rounds'))}")
        lines.append(f"- 本次已搜索轮数：{_fmt(bc.get('ours_rounds'))}")
        lines.append(f"- 结论：{bc.get('verdict')}")
        lines.append(f"- 说明：{bc.get('note')}")
        lines.append("")
    lines.append("## 5. 方法说明与可信度")
    lines.append("")
    cipher_slug = str(experiment.get("cipher_slug", "")).lower()
    if cipher_slug == "present" and experiment.get("method") == "linear":
        lines.append("- 模型：PRESENT 的线性掩码传播；S 盒使用 LAT 精确转移，pLayer 使用比特置换。")
        lines.append("- 目标函数：最小化总权重（-log2 |相关性|）；结果由 OR-Tools CP-SAT 求解。")
        lines.append("- 复核：对输出的每条路径重新计算 LAT 相关性与 pLayer，并保留相关性的符号。")
    elif cipher_slug == "present":
        lines.append("- 模型：PRESENT 的 XOR 差分传播；S 盒使用 DDT 精确转移，pLayer 使用比特置换。")
        lines.append("- 目标函数：加权偏 MaxSAT / CP-SAT 最小化总权重（-log2 概率）。")
        lines.append("- 复核：对输出的每条路径重新计算 DDT 概率与 pLayer，避免只依赖求解器模型。")
    elif cipher_slug == "gift" and experiment.get("method") == "linear":
        lines.append("- 模型：GIFT-64 的线性掩码传播；S 盒使用 LAT 精确转移，PermBits 使用比特置换。")
        lines.append("- 目标函数：CP-SAT 最小化总权重（-log2 |相关性|）。")
        lines.append("- 复核：对输出的每条路径重新计算 LAT 相关性与 PermBits，并保留符号。")
    elif cipher_slug == "gift":
        lines.append("- 模型：GIFT-64 的 XOR 差分传播；S 盒使用 DDT 精确转移，PermBits 使用比特置换。")
        lines.append("- 目标函数：CP-SAT 最小化总权重（-log2 概率）。")
        lines.append("- 复核：对输出的每条路径重新计算 DDT 概率与 PermBits，避免只依赖求解器模型。")
    elif cipher_slug == "simon":
        lines.append("- 模型：SIMON 的逐比特 XOR 差分传播；AND 门使用 active-AND 权重（非活跃门强制 XOR 关系）。")
        lines.append("- 搜索：CP-SAT 最小化活跃 AND 门总数；结果是 standard characteristic weight，不是完整密钥恢复。")
        lines.append("- 复核：重新计算每轮 active-AND 数量、y'=x 轮边界和非活跃门的 XOR 关系。")
    elif cipher_slug == "sm4":
        lines.append("- 模型：SM4 的 4 个 32-bit 字差分；每轮 4 个 8-bit S 盒使用精确 DDT，线性层 L 用旋转 XOR。")
        lines.append("- 搜索：CP-SAT 最小化 DDT 转移权重；结果是一条 reduced-round 差分特征，不是完整密钥恢复。")
        lines.append("- 复核：重新计算每个 S 盒 DDT 概率、L 层、x4=x0^L(y) 和轮边界。")
    elif cipher_slug == "speck":
        lines.append("- 模型：SPECK 的 XOR 差分传播；模加使用 carry DP 精确概率（Lipmaa-Moriai 等价）。")
        lines.append("- 搜索：stochastic beam search（启发式），结果是可用基线，不是全局最优证明。")
        lines.append("- 复核：对输出的每条路径重新计算模加概率与轮边界，避免只依赖搜索器。")
    else:
        lines.append("- 模型/复核：该算法暂无专用说明。")
    if is_linear:
        lines.append("- 结论边界：这是**线性特征（linear characteristic）**搜索，不等同于完整密钥恢复攻击；")
        lines.append("  与文献比较时需区分“线性区分器轮数”“相关性”与“密钥恢复轮数/复杂度”。")
    else:
        lines.append("- 结论边界：这是**差分特征（characteristic）**搜索，不等同于完整密钥恢复攻击；")
        lines.append("  与文献比较时需区分“区分器轮数”“特征概率”与“密钥恢复轮数/复杂度”。")
    lines.append("")
    if events:
        lines.append("## 6. 事件日志")
        lines.append("")
        for ev in events:
            lines.append(f"- `{ev.get('created_at')}` **{ev.get('role')}**：{ev.get('message')}")
        lines.append("")
    return "\n".join(lines) + "\n"


def aes_attack_markdown(experiment: Dict[str, Any], result: Dict[str, Any],
                        events: Optional[List[Dict[str, Any]]] = None) -> str:
    lines: List[str] = [
        f"# 实验报告：{experiment.get('name') or experiment.get('slug')}",
        "",
        "## 1. 基本信息",
        "",
        "| 字段 | 值 |",
        "| --- | --- |",
    ]
    for key in ("slug", "cipher_slug", "variant", "method", "objective", "target_rounds",
                "status", "started_at", "finished_at"):
        lines.append(f"| {key} | {_fmt(experiment.get(key))} |")
    try:
        config = json.loads(experiment.get("config_json") or "{}")
    except (TypeError, ValueError):
        config = {}
    lines.append(f"| engine | {_fmt(config.get('engine', 'square-integral'))} |")
    lines.append(f"| sets | {_fmt(config.get('sets'))} |")
    lines.append(f"| active_byte | {_fmt(config.get('active_byte'))} |")
    lines.append(f"| seed | {_fmt(config.get('seed'))} |")
    lines.append("")
    lines.append("## 2. 攻击结果")
    lines.append("")
    lines.append(f"- 状态：**{result.get('status')}**（verified={result.get('verified')}）")
    lines.append(f"- 轮数边界：{result.get('rounds')}/{result.get('total_rounds')} 轮")
    lines.append(f"- 区分器轮数：{result.get('distinguisher_rounds')} 轮（经典 3 轮 Square 积分性质）")
    lines.append(f"- 数据复杂度：{result.get('data')} 个选择明文（2^{result.get('data_log2')}），sets={result.get('sets')}")
    lines.append(f"- 时间模型：{result.get('time_ops')} 次平衡检查（2^{result.get('time_log2')}），实际用时 {result.get('solve_seconds')}s")
    if result.get("recovered_key_hex"):
        lines.append(f"- 恢复的主密钥：`{result.get('recovered_key_hex')}`")
        lines.append(f"- 恢复的末轮密钥：`{result.get('last_round_key_hex')}`")
    if result.get("error"):
        lines.append(f"- 错误：{result.get('error')}")
    lines.append(f"- 独立复核：`{json.dumps(result.get('verification'), ensure_ascii=False)}`")
    lines.append("")
    lines.append("## 3. 方法说明与边界")
    lines.append("")
    lines.append(f"- {result.get('model_boundary')}")
    lines.append("- 模型：纯 Python AES-128（FIPS-197 轮函数；前 3 轮完整，末轮省略 MixColumns）。")
    lines.append("- 积分性质：1 个活跃输入字节（256 个明文）经 3 个完整 AES 轮后，16 个输出字节的异或和均为 0。")
    lines.append("- 密钥恢复：对密文逐字节猜测末轮密钥，InvSubBytes 后做平衡和过滤，多集合求交集；恢复末轮密钥后反向展开 AES-128 密钥编排得到主密钥。")
    lines.append("- 复核：用恢复的主密钥重新加密样本明文并比对密文，同时检查主密钥展开的末轮密钥与恢复值一致。")
    lines.append("- 结论边界：**只破解 4 轮 reduced-round AES-128，不构成对 10 轮完整 AES-128 的破解**；AES-128 全轮最佳公开单密钥攻击为 biclique（2^126.18 时间，ePrint 2011/449），只有边际加速且不实用。")
    lines.append("")
    if experiment.get("benchmark_comparison"):
        bc = experiment["benchmark_comparison"]
        lines.append("## 4. 与基准库对比")
        lines.append("")
        lines.append(f"- 已知最佳轮数：{_fmt(bc.get('best_known_rounds'))}")
        lines.append(f"- 本次轮数：{_fmt(bc.get('ours_rounds'))}")
        lines.append(f"- 结论：{bc.get('verdict')}")
        lines.append(f"- 说明：{bc.get('note')}")
        lines.append("")
    if events:
        lines.append("## 5. 事件日志")
        lines.append("")
        for ev in events:
            lines.append(f"- `{ev.get('created_at')}` **{ev.get('role')}**：{ev.get('message')}")
        lines.append("")
    return "\n".join(lines) + "\n"


def aes_fault_markdown(experiment: Dict[str, Any], result: Dict[str, Any],
                       events: Optional[List[Dict[str, Any]]] = None) -> str:
    lines: List[str] = [
        f"# 实验报告：{experiment.get('name') or experiment.get('slug')}",
        "",
        "## 1. 基本信息",
        "",
        "| 字段 | 值 |",
        "| --- | --- |",
    ]
    for key in ("slug", "cipher_slug", "variant", "method", "objective", "target_rounds",
                "status", "started_at", "finished_at"):
        lines.append(f"| {key} | {_fmt(experiment.get(key))} |")
    try:
        config = json.loads(experiment.get("config_json") or "{}")
    except (TypeError, ValueError):
        config = {}
    lines.append(f"| engine | {_fmt(config.get('engine', 'single-bit-dfa'))} |")
    lines.append(f"| faults_per_byte | {_fmt(config.get('faults_per_byte'))} |")
    lines.append(f"| seed | {_fmt(config.get('seed'))} |")
    lines.append("")
    lines.append("## 2. 攻击结果")
    lines.append("")
    lines.append(f"- 状态：**{result.get('status')}**（verified={result.get('verified')}）")
    lines.append(f"- 轮数：{result.get('rounds')}/{result.get('total_rounds')} 轮")
    lines.append(f"- 故障密文数：{result.get('faults_total')}（每字节位置 {result.get('faults_per_byte')} 次单比特故障）")
    lines.append(f"- 恢复主密钥：`{result.get('recovered_key_hex')}`")
    lines.append(f"- 恢复末轮密钥：`{result.get('last_round_key_hex')}`")
    lines.append(f"- 独立复核：`{json.dumps(result.get('verification'), ensure_ascii=False)}`")
    if result.get("error"):
        lines.append(f"- 错误：{result.get('error')}")
    lines.append("")
    lines.append("## 3. 故障模型与边界")
    lines.append("")
    lines.append(f"- 故障模型：{result.get('fault_model')}")
    lines.append(f"- 边界：{result.get('model_boundary')}")
    lines.append("- 结论：只在**单比特末轮输入故障注入模型**下恢复了完整 10 轮 AES-128 主密钥；"
                 "不是标准黑盒 AES 破解，无故障访问时 AES-128 仍安全。")
    lines.append("")
    if experiment.get("benchmark_comparison"):
        bc = experiment["benchmark_comparison"]
        lines.append("## 4. 与基准库对比")
        lines.append("")
        lines.append(f"- 已知最佳轮数：{_fmt(bc.get('best_known_rounds'))}")
        lines.append(f"- 本次轮数：{_fmt(bc.get('ours_rounds'))}")
        lines.append(f"- 结论：{bc.get('verdict')}")
        lines.append(f"- 说明：{bc.get('note')}")
        lines.append("")
    if events:
        lines.append("## 5. 事件日志")
        lines.append("")
        for ev in events:
            lines.append(f"- `{ev.get('created_at')}` **{ev.get('role')}**：{ev.get('message')}")
        lines.append("")
    return "\n".join(lines) + "\n"


def aes_blackbox_campaign_markdown(experiment: Dict[str, Any], result: Dict[str, Any],
                                   events: Optional[List[Dict[str, Any]]] = None) -> str:
    lines: List[str] = [
        f"# 实验报告：{experiment.get('name') or experiment.get('slug')}",
        "",
        "## 1. 基本信息",
        "",
        "| 字段 | 值 |",
        "| --- | --- |",
    ]
    for key in ("slug", "cipher_slug", "variant", "method", "objective", "target_rounds",
                "status", "started_at", "finished_at"):
        lines.append(f"| {key} | {_fmt(experiment.get(key))} |")
    try:
        config = json.loads(experiment.get("config_json") or "{}")
    except (TypeError, ValueError):
        config = {}
    lines.append(f"| engine | {_fmt(config.get('engine', 'campaign-audit'))} |")
    lines.append(f"| seed | {_fmt(config.get('seed'))} |")
    lines.append("")
    lines.append("## 2. 探索结论（负结果）")
    lines.append("")
    lines.append(f"- 结果状态：**{result.get('status')}**（verified={result.get('verified')}）")
    lines.append(f"- 是否找到实用黑盒 10 轮攻击：**{result.get('practical_blackbox_break')}**")
    lines.append("- 是否恢复黑盒 10 轮密钥：**否**（未恢复任何密钥，`recovered_key_hex=null`）")
    lines.append(f"- 模型边界：{result.get('model_boundary')}")
    lines.append(f"- 结论摘要：{result.get('conclusion')}")
    lines.append("")
    best = result.get("best_known_blackbox") or {}
    lines.append("## 3. 公开最佳单密钥 10 轮参照")
    lines.append("")
    lines.append(f"- 方法：{best.get('attack')}")
    lines.append(f"- 轮数：{best.get('rounds')}/{best.get('total_rounds')} 轮；"
                 f"时间 = 2^({best.get('time_log2')}) {best.get('time_units')}；"
                 f"数据 = 2^({best.get('data_log2')})；内存 = 2^({best.get('memory_log2')})")
    lines.append(f"- 相对 2^128 穷举的加速：约 {best.get('speedup_over_bruteforce_bits')} bit（不实用）")
    lines.append(f"- 边界：{best.get('boundary')}")
    for item in best.get("improved_variants") or []:
        lines.append(f"- 改进变体：{item.get('source')}：time=2^({item.get('time_log2')})，"
                     f"data=2^({item.get('data_log2')})；{item.get('note')}")
    lines.append("")
    lines.append("## 4. 考虑的方法族与本地/文献状态")
    lines.append("")
    lines.append("| 方法族 | 黑盒单密钥 | 最佳 AES-128 轮数 | 时间 log2 | 数据 log2 | 是否达 10 轮 AES-128 | 是否实用 |")
    lines.append("| --- | --- | ---: | ---: | ---: | --- | --- |")
    for m in result.get("methods_considered") or []:
        b = m.get("best_aes128") or {}
        lines.append(
            f"| {m.get('name')} | {m.get('blackbox_single_key')} | "
            f"{_fmt(m.get('best_aes128_rounds'))} | {_fmt(b.get('time_log2'))} | "
            f"{_fmt(b.get('data_log2'))} | {m.get('reaches_full_10_aes128')} | "
            f"{m.get('practical_full_10_aes128')} |"
        )
    lines.append("")
    lines.append("## 5. 尝试的方法组合与结果")
    lines.append("")
    lines.append("| 组合 | 覆盖 AES-128 轮数 | 时间 log2 | 数据 log2 | 预算差距 bit | 是否实用 10 轮 | 结果说明 |")
    lines.append("| --- | ---: | ---: | ---: | ---: | --- | --- |")
    for item in result.get("combination_attempts") or []:
        lines.append(
            f"| {item.get('name')} | {_fmt(item.get('rounds_reached_aes128'))} | "
            f"{_fmt(item.get('time_log2'))} | {_fmt(item.get('data_log2'))} | "
            f"{_fmt(item.get('budget_gap_bits'))} | {item.get('practical_full_10_aes128')} | "
            f"{item.get('outcome')} |"
        )
    lines.append("")
    lines.append(f"注：预算差距按显式的启发式阈值 2^({result.get('practical_budget_log2_heuristic')}) 时间/数据估算，"
                 "不同时间单位（encryptions/additions）不能直接等同；它只用于展示与实用预算的差距，不是安全性下界证明。")
    lines.append("")
    probes = result.get("local_probes") or {}
    lines.append("## 6. 本地可复核探针")
    lines.append("")
    integral = probes.get("full_round_integral") or {}
    lines.append(f"### 6.1 10 轮积分平衡探针")
    lines.append("")
    lines.append(f"- status={integral.get('status')}，balanced_bytes={integral.get('balanced_bytes_count')}/16，"
                 f"trials={integral.get('trials')}，data_per_trial={integral.get('data_per_trial')}")
    lines.append(f"- 边界：{integral.get('model_boundary')}")
    lines.append("")
    active = probes.get("wide_trail") or {}
    lines.append(f"### 6.2 10 轮 wide-trail 活跃 S 盒探针（CP-SAT）")
    lines.append("")
    lines.append(f"- status={active.get('status')}，active_sboxes={active.get('active_sboxes')}，"
                 f"verified={active.get('verified')}，optimality_proved={active.get('optimality_proved')}，"
                 f"solve_seconds={active.get('solve_seconds')}")
    lines.append(f"- 边界：{active.get('model_boundary')}")
    lines.append("")
    local = probes.get("local_inversion") or {}
    lines.append(f"### 6.3 局部反演 / cycle finding 小规模复现与成本审计")
    lines.append("")
    lines.append(f"- 论文：{local.get('paper')}")
    for run in local.get("runs") or []:
        lines.append(
            f"- n={run.get('unknown_bits')} unknown bits（{run.get('n_known_key_bits')} bits known）："
            f"trials={run.get('trials')}，periodic={run.get('periodic_trials')}，"
            f"quasi-periodic={run.get('quasi_periodic_trials')}，timed_out={run.get('timed_out_trials')}，"
            f"recovered_key_matches={run.get('recovered_key_matches')}，median_period={run.get('median_period')}"
        )
    cost = local.get("cost_audit") or {}
    lines.append(f"- 全 128-bit 成本审计：预期顺序黑盒调用 ~2^({cost.get('full_128_expected_sequential_aes_calls_log2')})；"
                 f"起始点位于周期上的概率 ~2^({cost.get('full_128_cyclic_start_probability_log2')})；"
                 f"1024 个候选周期检查约 2^({cost.get('full_128_period_search_total_calls_log2_with_1024_candidates')}) 次调用。")
    lines.append(f"- fast powering 审计：{cost.get('fast_power_leaf_calls_2_pow_k')}；"
                 "平方代码树不减少黑盒叶子调用，因此不是多项式时间验证。")
    lines.append(f"- 边界：{local.get('model_boundary')}")
    lines.append("")
    lines.append("## 7. 被排除的非黑盒模型")
    lines.append("")
    for item in result.get("excluded_methods") or []:
        lines.append(f"- **{item.get('name')}**（blackbox_single_key={item.get('blackbox_single_key')}）：{item.get('reason')}")
    lines.append("")
    if experiment.get("benchmark_comparison"):
        bc = experiment["benchmark_comparison"]
        lines.append("## 8. 基准库对比")
        lines.append("")
        lines.append(f"- 已知最佳轮数：{_fmt(bc.get('best_known_rounds'))}；本次轮数：{_fmt(bc.get('ours_rounds'))}；"
                     f"结论：{bc.get('verdict')}")
        lines.append(f"- 说明：{bc.get('note')}")
        lines.append("")
    lines.append("## 9. 最终判断")
    lines.append("")
    lines.append("- 本探索没有找到任何实用的单密钥黑盒 10 轮 AES-128 密钥恢复方法，也没有恢复密钥。")
    lines.append("- 不能把本探索、fault-model DFA、related-key 或实现特定结果说成“标准黑盒 AES 已被破解”；这类表述是越界的。")
    lines.append("- 当前唯一到达 10/10 轮的单密钥黑盒路径仍是 biclique，时间约 2^126（相对 2^128 仅快 1.8–2.4 bit），不构成实用威胁。")
    lines.append("")
    if events:
        lines.append("## 10. 事件日志")
        lines.append("")
        for ev in events:
            lines.append(f"- `{ev.get('created_at')}` **{ev.get('role')}**：{ev.get('message')}")
        lines.append("")
    return "\n".join(lines) + "\n"


def aes_method_transfer_markdown(experiment: Dict[str, Any], result: Dict[str, Any],
                                 events: Optional[List[Dict[str, Any]]] = None) -> str:
    lines: List[str] = [
        f"# 实验报告：{experiment.get('name') or experiment.get('slug')}",
        "",
        "## 1. 基本信息",
        "",
        "| 字段 | 值 |",
        "| --- | --- |",
    ]
    for key in ("slug", "cipher_slug", "variant", "method", "objective", "target_rounds",
                "status", "started_at", "finished_at"):
        lines.append(f"| {key} | {_fmt(experiment.get(key))} |")
    try:
        config = json.loads(experiment.get("config_json") or "{}")
    except (TypeError, ValueError):
        config = {}
    lines.append(f"| engine | {_fmt(config.get('engine', 'transfer-lab'))} |")
    lines.append(f"| seed | {_fmt(config.get('seed'))} |")
    lines.append(f"| sat_timeout | {_fmt(config.get('sat_timeout'))} |")
    lines.append("")
    lines.append("## 2. 迁移实验结论（负结果）")
    lines.append("")
    lines.append(f"- 结果状态：**{result.get('status')}**（verified={result.get('verified')}）")
    lines.append(f"- 是否找到实用黑盒 10 轮攻击：**{result.get('practical_blackbox_break')}**")
    lines.append("- 是否恢复黑盒 10 轮密钥：**否**（`recovered_key_hex=null`）")
    lines.append(f"- 模型边界：{result.get('model_boundary')}")
    lines.append(f"- 结论摘要：{result.get('conclusion')}")
    lines.append("")
    lines.append("## 3. 跨密码方法迁移矩阵")
    lines.append("")
    lines.append("| 方法 | 来源领域 | AES 探针 | 观察 | 结果 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for row in result.get("transfer_matrix") or []:
        lines.append(
            f"| {row.get('method')} | {row.get('source_domain')} | {row.get('aes_probe')} | "
            f"{row.get('max_rounds_observed')} | {row.get('outcome')} |"
        )
    lines.append("")
    probes = result.get("probes") or {}
    lines.append("## 4. 本地探针结果")
    lines.append("")
    cube = probes.get("cube_attack") or {}
    control = cube.get("control_3_round_full_mix") or {}
    lines.append("### 4.1 Cube attack / 高阶差分（流密码迁移）")
    lines.append("")
    lines.append(f"- 3 轮 Square 对照：all_zero={control.get('all_zero')}，"
                 f"zero_output_bytes={control.get('zero_output_bytes')}/16")
    for row in cube.get("full_10_round_cubes") or []:
        lines.append(f"- 10 轮随机 cube dim={row.get('dimension')}：zero_output_bytes="
                     f"{row.get('zero_output_bytes')}/16，all_zero={row.get('all_zero')}")
    lines.append(f"- 是否找到 10 轮全零 cube：{cube.get('full_10_all_zero_cube_found')}；"
                 f"边界：{cube.get('boundary')}")
    lines.append("")
    yoyo = probes.get("yoyo_game") or {}
    lines.append("### 4.2 Yoyo game（Skipjack/Feistel/通用 SPN 迁移）")
    lines.append("")
    for key in ("4", "5", "10"):
        row = (yoyo.get("rounds_tested") or {}).get(key) or {}
        lines.append(f"- {key} 轮：zero_pattern_matches={row.get('zero_pattern_matches')}/"
                     f"{row.get('trials')}，all_match={row.get('all_match')}")
    lines.append(f"- 边界：{yoyo.get('boundary')}")
    lines.append("")
    subspace = probes.get("subspace_trail") or {}
    lines.append("### 4.3 Subspace trail / invariant subspace（AES-like/PRINCE 类迁移）")
    lines.append("")
    spaces = subspace.get("spaces") or {}
    lines.append(f"- C0={spaces.get('C0_positions')}，D0={spaces.get('D0_positions')}，"
                 f"ID0={spaces.get('ID0_positions')}，M0 维数={spaces.get('M0_dimension_bits')} bit")
    lines.append(f"- D0→C0(1轮)={subspace.get('D0_to_C0_round1')}，"
                 f"C0→M0(1轮)={subspace.get('C0_to_M0_round1')}，"
                 f"D0→M0(2轮)={subspace.get('D0_to_M0_round2')}")
    lines.append(f"- 下一轮差分生成秩={subspace.get('next_round_difference_rank')}，"
                 f"是否仍为 32 维子空间轨迹={subspace.get('extends_beyond_2_rounds')}")
    lines.append(f"- 边界：{subspace.get('boundary')}")
    lines.append("")
    dep = probes.get("dependency_mitm") or {}
    lines.append("### 4.4 Value-MITM / 字节依赖分析（hash preimage MITM 迁移）")
    lines.append("")
    lines.append(f"- 每轮轮密钥字节依赖主密钥字节数（首字节）：{dep.get('round_key_byte_dependency_sizes')}")
    lines.append(f"- 状态字节最小依赖主密钥字节数（1..10 轮）：{dep.get('forward_min_key_bytes_by_round')}")
    lines.append(f"- 全 16 字节扩散轮：{dep.get('diffusion_round_all16')}；"
                 f"存在 disjoint value-MITM split：{dep.get('disjoint_value_mitm_boundary_found')}")
    lines.append(f"- 边界：{dep.get('boundary')}")
    lines.append("")
    wide = probes.get("wide_trail_bounds") or {}
    lines.append("### 4.4b Wide-trail 差分/线性界（经典差分/线性迁移）")
    lines.append("")
    sbox = wide.get("sbox_bounds") or {}
    lines.append(f"- AES S-box 最大 DDT={sbox.get('ddt_max')}（DP=2^{wide.get('dp_log2_per_active_sbox')}），"
                 f"最大非零 LAT={sbox.get('lat_max_abs_nonzero')}（corr=2^{wide.get('correlation_log2_per_active_sbox')}）")
    for row in wide.get("rounds") or []:
        lines.append(f"- {row.get('rounds')} 轮：活跃 S 盒下界={row.get('active_sbox_lower_bound')}，"
                     f"单 trail DP log2={row.get('single_trail_dp_log2')}，"
                     f"corr log2={row.get('single_trail_correlation_log2')}，"
                     f"差分数据 log2={row.get('single_trail_differential_data_log2')}，"
                     f"线性数据 log2={row.get('single_trail_linear_data_log2')}，"
                     f"beats_bruteforce={row.get('beats_bruteforce_2_128')}")
    lines.append(f"- 边界：{wide.get('boundary')}")
    lines.append("")
    struct = probes.get("structure_search") or {}
    imp = struct.get("impossible_differential") or {}
    ks = struct.get("key_schedule_bridge") or {}
    lines.append("### 4.4d 结构区分器与密钥编排桥接搜索")
    lines.append("")
    lines.append(f"- 4 轮 impossible differential：forward active counts={imp.get('forward_active_counts')}，"
                 f"试测对={imp.get('pairs_tested_4_round')}，zero diagonal hits={imp.get('zero_diagonal_hits')}，"
                 f"verified={imp.get('verified')}")
    lines.append(f"- 密钥编排桥接：samples={ks.get('samples')}，round_key_bits={ks.get('round_key_bits')}，"
                 f"linear_rank={ks.get('linear_rank')}，affine_rank={ks.get('affine_rank')}，"
                 f"linear_relations={ks.get('linear_relations_count')}，"
                 f"expected_rank={ks.get('expected_schedule_linear_rank')}，"
                 f"extra_hidden_linear_bridge={ks.get('extra_hidden_linear_bridge_found')}")
    lines.append(f"- 边界：{ks.get('boundary')}")
    kd = struct.get("key_schedule_differential") or {}
    lines.append(f"- Key-schedule 稀疏差分 activity 搜索：status={kd.get('status')}，"
                 f"min_active_subword_sboxes={kd.get('min_active_subword_sboxes')}，"
                 f"verified={kd.get('verified')}；边界：{kd.get('boundary')}")
    kex = struct.get("key_schedule_differential_exact") or {}
    kex_ddt = kex.get("ddt_realization") or {}
    kex_wit = kex.get("witness") or {}
    lines.append(f"- Key-schedule DDT 可实现性（精确 byte-XOR 模型 + AES S-box DDT）："
                 f"exact min active SubWord S-boxes={kex.get('exact_min_active_subword_sboxes')}，"
                 f"DDT-valid active={kex.get('active_sbox_count')}，ddt_counts={kex.get('ddt_counts')}，"
                 f"trail probability=2^{kex.get('trail_probability_log2')}"
                 f"（upper bound=2^{kex.get('probability_upper_bound_log2')}，"
                 f"global_optimal={kex.get('global_probability_optimal')}），"
                 f"master-key diff={kex_ddt.get('master_key_difference_hex')}，"
                 f"witness verified={kex_wit.get('verified')}，"
                 f"witness base key={kex_wit.get('base_key_hex')}；"
                 f"边界：{kex.get('boundary')}")
    rkc = struct.get("related_key_cipher_differential") or {}
    lines.append(f"- Related-key cipher 差分延伸界（固定 key-schedule trail 轮密钥差分的精确 byte-XOR activity 松弛）："
                 f"status={rkc.get('status')}，best active={rkc.get('best_active_cipher_sboxes_found')}，"
                 f"proven active cipher S-boxes lower bound={rkc.get('active_cipher_sboxes_lower_bound')}，"
                 f"single-trail DP<=2^{rkc.get('min_single_trail_dp_log2_upper_bound')}，"
                 f"data>=2^{rkc.get('single_trail_data_lower_bound_log2')}，"
                 f"beats_bruteforce_2_128={rkc.get('beats_bruteforce_2_128')}；"
                 f"边界：{rkc.get('boundary')}")
    rkb = struct.get("related_key_boomerang_split") or {}
    lines.append(f"- Related-key boomerang 分拆界（3+7/5+5/7+3）："
                 f"min total active lower bound={rkb.get('min_total_active_sboxes_lower_bound')}，"
                 f"min standard boomerang data log2 lower bound={rkb.get('min_standard_boomerang_data_log2_lower_bound')}；"
                 f"splits={[(sp.get('upper_rounds'), sp.get('lower_rounds'), sp.get('total_active_sboxes_lower_bound'), sp.get('standard_boomerang_data_log2_lower_bound'), sp.get('verified')) for sp in rkb.get('splits') or []]}；"
                 f"边界：{rkb.get('boundary')}")
    lines.append("")
    alg = probes.get("algebraic_structure") or {}
    alg_sbox = alg.get("sbox") or {}
    alg_eq = alg.get("equation_system") or {}
    lines.append("### 4.4e 非线性代数结构 / S-box 二次关系与方程规模")
    lines.append("")
    lines.append(f"- S-box 坐标次数：{alg_sbox.get('sbox_coordinate_degrees')}，"
                 f"degree={alg_sbox.get('sbox_degree')}；线性关系={alg_sbox.get('linear_relations')}，"
                 f"二次关系={alg_sbox.get('quadratic_relations')}（{alg_sbox.get('quadratic_monomial_count')} 个单项式，秩 {alg_sbox.get('quadratic_rank')}）")
    lines.append(f"- 10 轮 key-schedule + cipher：S-box={alg_eq.get('total_sboxes')} 个，"
                 f"二次方程≈{alg_eq.get('total_quadratic_equations_10_rounds')}，"
                 f"degree<=2 线性化单项式≈{alg_eq.get('cipher_degree_le2_monomials_estimate')}，"
                 f"ratio≈{alg_eq.get('equation_to_monomial_ratio_estimate')}")
    lines.append(f"- 边界：{alg_eq.get('boundary')}")
    lines.append("")
    idi = probes.get("internal_differential") or {}
    idi_ks = idi.get("key_schedule_symmetry_break") or {}
    idi_std = idi.get("standard_key_symmetry_break") or {}
    idi_weak = idi.get("weak_key_symmetry_demo") or {}
    idi_rot = idi.get("rotational_cryptanalysis") or {}
    lines.append("### 4.4f 内部差分（并行分量对称）与旋转对称迁移审计（Keccak/Grøstl/ECHO/PAEQ/ARX 方向）")
    lines.append("")
    lines.append(f"- 与 AES 线性层交换的字节置换：{idi.get('commuting_byte_permutations')}；"
                 f"不交换的自然置换：{idi.get('noncommuting_natural_byte_permutations')}")
    lines.append(f"- 对称子空间：{[(x.get('name'), x.get('dimension_bits'), x.get('linear_layer_invariant'), x.get('subbytes_invariant')) for x in idi.get('internal_symmetry_subspaces') or []]}")
    lines.append(f"- 对称主密钥的轮密钥对称计数（period1/period2，轮 0..10）：{idi_ks.get('round_keys_symmetric_by_round')}；"
                 f"round0 后是否全部破坏={idi_ks.get('symmetric_round_keys_after_round0')}")
    lines.append(f"- 标准密钥：初始明文对称 {idi_std.get('initial_plaintext_symmetric_count')}/{idi_std.get('trials')}，"
                 f"初始 AddRoundKey 后对称存活 {idi_std.get('after_initial_addroundkey_symmetric_count')}/{idi_std.get('trials')}，"
                 f"内部差分零值计数 initial/r1/r10={idi_std.get('internal_difference_zero_after_initial_ark_count')}/"
                 f"{idi_std.get('internal_difference_zero_after_round1_count')}/"
                 f"{idi_std.get('internal_difference_zero_after_round10_count')}，"
                 f"内部差分平均活跃字节 initial/r1/r10="
                 f"{idi_std.get('internal_difference_avg_active_bytes_initial_ark')}/"
                 f"{idi_std.get('internal_difference_avg_active_bytes_round1')}/"
                 f"{idi_std.get('internal_difference_avg_active_bytes_round10')}（随机基线 {idi_std.get('random_baseline_avg_active_bytes_8')}/8）")
    lines.append(f"- 弱密钥对称示例：K0 对称={idi_weak.get('round_key_0_symmetric')}，K1 对称={idi_weak.get('round_key_1_symmetric')}，"
                 f"初始 ARK 后对称={idi_weak.get('state_symmetric_after_initial_ark')}，"
                 f"第 1 轮函数后（加 K1 前）对称={idi_weak.get('state_symmetric_after_round1_functions_before_k1')}，"
                 f"第 1 轮 AddRoundKey 后对称={idi_weak.get('state_symmetric_after_round1_addroundkey')}，"
                 f"10 轮后对称={idi_weak.get('state_symmetric_after_full_10_rounds')}")
    lines.append(f"- 旋转密码分析迁移：S-box 字节比特旋转匹配数={idi_rot.get('sbox_rotation_match_counts_out_of_256')}，"
                 f"exact symmetries={idi_rot.get('sbox_exact_rotation_symmetries_r')}，"
                 f"MixColumns commuting rotations={idi_rot.get('mixcolumns_bit_rotation_commuting_r')}；"
                 f"结论：{idi_rot.get('outcome')}")
    lines.append(f"- 边界：{idi.get('boundary')}")
    lines.append("")
    hs = probes.get("hybrid_splices") or {}
    hs_bct = hs.get("bct_boomerang_connectivity") or {}
    hs_weak = hs.get("weak_key_symmetry_run") or {}
    hs_persist = hs_weak.get("zero_key_symmetry_persistence") or {}
    lines.append("### 4.4g BCT boomerang 连通性、弱密钥对称轮密钥连续串与结构拼接")
    lines.append("")
    lines.append(f"- S-box BCT：bct_max={hs_bct.get('bct_max')}，boomerang_uniformity={hs_bct.get('boomerang_uniformity')}，"
                 f"nonzero_bct_pairs={hs_bct.get('nonzero_bct_pairs')}（期望 {hs_bct.get('expected_nonzero_pairs')}），"
                 f"histogram={hs_bct.get('bct_histogram_counts')}，example_max_pair={hs_bct.get('example_max_pair')}，"
                 f"switch prob log2={hs_bct.get('bct_max_probability_log2')} vs DDT max log2={hs_bct.get('ddt_max_probability_log2')}")
    lines.append(f"- 弱密钥列对称轮密钥连续串（周期 2）：all_four_consecutive_windows_unsat="
                 f"{hs_weak.get('all_four_consecutive_windows_unsat')}，"
                 f"max_consecutive_symmetric_round_keys={hs_weak.get('max_consecutive_symmetric_round_keys')}，"
                 f"三连续示例={[(x.get('key_hex'), x.get('symmetric_rounds_period2')) for x in hs_weak.get('three_consecutive_examples') or []]}")
    lines.append(f"- zero-key 对称持久性：轮密钥对称={hs_persist.get('round_keys_symmetric_period2')}，"
                 f"状态对称 initial/r1/r2/r3/r10="
                 f"{hs_persist.get('state_symmetric_after_initial_ark')}/"
                 f"{hs_persist.get('state_symmetric_after_round1')}/"
                 f"{hs_persist.get('state_symmetric_after_round2')}/"
                 f"{hs_persist.get('state_symmetric_after_round3')}/"
                 f"{hs_persist.get('state_symmetric_after_round10')}")
    lines.append(f"- 拼接评估：{[(x.get('name'), x.get('practical_10_round_blackbox_break')) for x in hs.get('splice_assessments') or []]}")
    lines.append(f"- 边界：{hs.get('boundary')}")
    lines.append("")
    ss = probes.get("self_similarity") or {}
    lines.append("### 4.4h Key-schedule 不动点与 slide / 自相似攻击审计")
    lines.append("")
    lines.append(f"- weak_key_count={ss.get('weak_key_count')}，"
                 f"distinct_fixed_round_key_states={ss.get('distinct_fixed_round_key_states')}，"
                 f"distinct_weak_master_keys={ss.get('distinct_weak_master_keys')}，"
                 f"max_consecutive_equal_round_keys={ss.get('max_consecutive_equal_round_keys')}，"
                 f"no_three_equal_round_keys={ss.get('no_three_equal_round_keys')}，"
                 f"weak_key_class_fraction_log2={ss.get('weak_key_class_fraction_log2')}，"
                 f"periodic_key_schedule_for_10_rounds={ss.get('periodic_key_schedule_for_10_rounds')}，"
                 f"slide_attack_transferable={ss.get('slide_attack_transferable')}")
    lines.append(f"- 不动点弱密钥表：{[(e.get('expansion_round'), e.get('rcon_hex'), e.get('master_key_hex'), e.get('round_keys_equal_pair_indices'), e.get('verified')) for e in ss.get('fixed_point_entries') or []]}")
    lines.append(f"- 边界：{ss.get('boundary')}")
    lines.append("")
    dl = probes.get("differential_linear") or {}
    dl_t = dl.get("dlct") or {}
    lines.append("### 4.4i AES S-box 差分-线性连通表（DLCT）审计")
    lines.append("")
    lines.append(f"- dlct_max_abs_nontrivial={dl_t.get('dlct_max_abs_nontrivial')}，"
                 f"dlct_uniformity_nontrivial={dl_t.get('dlct_uniformity_nontrivial')}，"
                 f"normalized bias log2={dl_t.get('dlct_max_normalized_bias_log2')}，"
                 f"histogram={dl_t.get('dlct_histogram_nontrivial')}，"
                 f"nonzero/zero/total pairs={dl_t.get('nonzero_b_dlct_pairs')}/"
                 f"{dl_t.get('zero_b_dlct_pairs')}/{dl_t.get('total_nontrivial_pairs')}，"
                 f"example_max_pair={dl_t.get('example_max_pair')}，"
                 f"LAT max={dl_t.get('lat_max_abs_nonzero')}，DDT max={dl_t.get('ddt_max_nontrivial')}")
    lines.append(f"- 边界：{dl.get('boundary')}")
    lines.append("")
    mx = probes.get("mixture_exchange") or {}
    lines.append("### 4.4j Mixture differential / exchange 交换恒等式与 4 轮交换-差分关系审计")
    lines.append("")
    lines.append(f"- trials={mx.get('trials')}，"
                 f"lemma1_1r_diag_to_col={mx.get('lemma1_one_round_diagonal_to_column_matches')}，"
                 f"lemma2_1r_col_to_mixed={mx.get('lemma2_one_round_column_to_mixed_matches')}，"
                 f"theorem1_2r_diag_to_mixed={mx.get('theorem1_two_round_diagonal_to_mixed_matches')}，"
                 f"4r_exchange_difference={mx.get('four_round_exchange_difference_relation_matches')}，"
                 f"nontrivial_zero_column_events={mx.get('four_round_nontrivial_zero_column_events_sampled')}，"
                 f"all_identities_hold={mx.get('all_identities_hold')}")
    lines.append(f"- 边界：{mx.get('boundary')}")
    lines.append("")
    aim = probes.get("algebraic_immunity") or {}
    lines.append("### 4.4k S-box 代数免疫 / 低次零化子审计")
    lines.append("")
    lines.append(f"- coordinate_ai_degrees={aim.get('coordinate_ai_degrees')}，"
                 f"all_nonzero_output_combinations={aim.get('all_nonzero_output_combinations')}，"
                 f"ai_histogram_nonzero_combinations={aim.get('ai_histogram_nonzero_combinations')}，"
                 f"min/max AI={aim.get('min_ai_nonzero_combinations')}/{aim.get('max_ai_nonzero_combinations')}，"
                 f"degree_le3_annihilator_exists={aim.get('degree_le3_annihilator_exists')}")
    lines.append(f"- 边界：{aim.get('boundary')}")
    lines.append("")
    dv = probes.get("divination_heuristics") or {}
    lines.append("### 4.4l 中国玄学/术数启发式对照审计（梅花易数/六爻/奇门/干支五行/先后天八卦）")
    lines.append("")
    for name, row in (dv.get("methods") or {}).items():
        lines.append(
            f"- {name} ({row.get('label')})：reproducible={row.get('reproducible')}，"
            f"different_context_varies={row.get('different_context_varies')}，"
            f"key_byte_rank_mean={row.get('key_byte_rank_mean_out_of_256')}/256"
            f"（uniform 127.5，z={row.get('key_byte_rank_z_score')}，"
            f"first16_hits={row.get('key_byte_rank_first16_hits')}），"
            f"hamming_mean={row.get('candidate_key_hamming_mean_out_of_128')}/128"
            f"（uniform 64，z={row.get('hamming_z_score')}），"
            f"16-bit cube bits={row.get('cube_16bit_bits')}，"
            f"10-round cube zero bytes={row.get('cube_10round_zero_output_bytes')}，"
            f"all_zero={row.get('cube_10round_all_zero')}，"
            f"stream bit mean={row.get('stream_64_byte_bit_mean')}"
        )
    lines.append(f"- 边界：{dv.get('boundary')}")
    lines.append("")
    yy = probes.get("yin_yang_heuristics") or {}
    lines.append("### 4.4m 阴阳/太极/五行生克/洛书对宫/卦变启发式对照审计")
    lines.append("")
    for name, row in (yy.get("methods") or {}).items():
        lines.append(
            f"- {name} ({row.get('label')})：reproducible={row.get('reproducible')}，"
            f"different_context_varies={row.get('different_context_varies')}，"
            f"key_byte_rank_mean={row.get('key_byte_rank_mean_out_of_256')}/256"
            f"（z={row.get('key_byte_rank_z_score')}），"
            f"complement_pair_rank_mean={row.get('complement_pair_rank_mean_out_of_256')}/256"
            f"（z={row.get('complement_pair_rank_z_score')}），"
            f"hamming_mean={row.get('candidate_key_hamming_mean_out_of_128')}/128"
            f"（z={row.get('hamming_z_score')}），"
            f"16-bit cube bits={row.get('cube_16bit_bits')}，"
            f"10-round cube zero bytes={row.get('cube_10round_zero_output_bytes')}，"
            f"all_zero={row.get('cube_10round_all_zero')}，"
            f"stream bit mean={row.get('stream_64_byte_bit_mean')}"
        )
    lines.append(f"- S-box 对立对称审计：{yy.get('sbox_opposition_audit')}")
    lines.append(f"- cipher 互补审计：{yy.get('cipher_complement_audit')}")
    lines.append(f"- 边界：{yy.get('boundary')}")
    lines.append("")
    ext = probes.get("round_extension") or {}
    kd = ext.get("known_final_key_demo") or {}
    lines.append("### 4.4c 6–10 轮扩展 / 末轮剥离审计（从 5 轮 retracing 向上推进）")
    lines.append("")
    lines.append(f"- 6→5 轮末轮剥离等价校验：{ext.get('stripping_equivalence_verified')}")
    lines.append(f"- 需要猜测的末轮密钥字节/位数：{ext.get('final_round_key_bytes_needed')} 字节 / "
                 f"{ext.get('final_round_key_bits_needed')} bit；单字节 K6 翻转影响 inner 状态数="
                 f"{ext.get('single_byte_k6_flips_changing_inner_state')}/16")
    lines.append(f"- 已知真实 K6 的扩展演示：verified={kd.get('verified')}，"
                 f"recovered_key={kd.get('recovered_key_hex')}，key_matched={kd.get('key_matched')}，"
                 f"elapsed={kd.get('elapsed_seconds')}s（需要已知 K6，不是 6 轮无密钥攻击）")
    lines.append(f"- 边界：{kd.get('boundary')}")
    for row in ext.get("boomerang_single_trail_bounds") or []:
        lines.append(f"- {row.get('rounds')} 轮 single-trail：best_split={row.get('best_split')}，"
                     f"standard boomerang data=2^{row.get('standard_boomerang_single_trail_data_log2')}，"
                     f"retracing data=2^{row.get('retracing_single_trail_data_log2')}，"
                     f"below_2^128={row.get('below_bruteforce_2_128')}")
    lines.append(f"- 审计边界：{ext.get('boundary')}")
    lines.append("")
    sat = probes.get("sat_bounded") or {}
    lines.append("### 4.5 限时 SAT / 代数方程（代数密码分析迁移）")
    lines.append("")
    for entry in sat.get("entries") or []:
        lines.append(f"- {entry.get('rounds')} 轮：status={entry.get('status')}，"
                     f"vars={entry.get('num_vars')}，clauses={entry.get('num_clauses')}，"
                     f"encode={entry.get('encode_seconds')}s，solve={entry.get('solve_seconds')}s，"
                     f"timeout={entry.get('timeout_seconds')}s")
    for entry in sat.get("partial_key_scaling") or []:
        lines.append(f"- 10 轮部分密钥缩放：未知位数={entry.get('unknown_bits')}（已知 {entry.get('known_bits')} 位），"
                     f"status={entry.get('status')}，solve={entry.get('solve_seconds')}s")
    lines.append(f"- 10 轮是否被 SAT 解出：{sat.get('full_10_solved')}；边界：{sat.get('boundary')}")
    lines.append("")
    lines.append("## 5. 构思的杂糅算法尝试")
    lines.append("")
    for item in result.get("hybrid_attempts") or []:
        lines.append(f"- **{item.get('name')}**：{item.get('idea')} → {item.get('outcome')} "
                     f"（practical_10_round_blackbox_break={item.get('practical_10_round_blackbox_break')}）")
    lines.append("")
    if events:
        lines.append("## 6. 事件日志")
        lines.append("")
        for ev in events:
            lines.append(f"- `{ev.get('created_at')}` **{ev.get('role')}**：{ev.get('message')}")
        lines.append("")
    return "\n".join(lines) + "\n"


def aes_retracing_boomerang_markdown(experiment: Dict[str, Any], result: Dict[str, Any],
                                     events: Optional[List[Dict[str, Any]]] = None) -> str:
    lines: List[str] = [
        f"# 实验报告：{experiment.get('name') or experiment.get('slug')}",
        "",
        "## 1. 基本信息",
        "",
        "| 字段 | 值 |",
        "| --- | --- |",
    ]
    for key in ("slug", "cipher_slug", "variant", "method", "objective", "target_rounds",
                "status", "started_at", "finished_at"):
        lines.append(f"| {key} | {_fmt(experiment.get(key))} |")
    try:
        config = json.loads(experiment.get("config_json") or "{}")
    except (TypeError, ValueError):
        config = {}
    lines.append(f"| engine | {_fmt(config.get('engine', 'retracing-boomerang-yoyo'))} |")
    lines.append(f"| seed | {_fmt(config.get('seed'))} |")
    lines.append("")
    lines.append("## 2. 攻击结果（5/10 轮 reduced-round）")
    lines.append("")
    lines.append(f"- 状态：**{result.get('status')}**（verified={result.get('verified')}，key_matched={result.get('key_matched')}）")
    lines.append(f"- 轮数：{result.get('rounds')}/{result.get('total_rounds')} 轮（标准 5 轮 AES-128；不是 10 轮完整 AES）")
    lines.append(f"- 恢复主密钥：`{result.get('recovered_key_hex')}`")
    lines.append(f"- 独立复核：`{json.dumps(result.get('verification'), ensure_ascii=False)}`")
    lines.append(f"- 观察用时：{result.get('observed_seconds')}s")
    lines.append(f"- 来源：{result.get('attack_source')}")
    lines.append(f"- 模型边界：{result.get('model_boundary')}")
    lines.append("")
    lines.append("## 3. 四次列旋转与子密钥恢复")
    lines.append("")
    for col in result.get("columns") or []:
        lines.append(
            f"- shift={col.get('shift')}：status={col.get('status')}，seed={col.get('seed')}，"
            f"base_pair={col.get('base_pair_index')}，row={col.get('row_index')}，"
            f"friends={col.get('friend_indices')}，candidates={col.get('candidate_count')}，"
            f"chosen={col.get('chosen_candidate')}，elapsed={col.get('elapsed_seconds')}s"
        )
    lines.append("")
    if experiment.get("benchmark_comparison"):
        bc = experiment["benchmark_comparison"]
        lines.append("## 4. 基准对比")
        lines.append("")
        lines.append(f"- 公开最佳轮数：{_fmt(bc.get('best_known_rounds'))}；本次轮数：{_fmt(bc.get('ours_rounds'))}；"
                     f"结论：{bc.get('verdict')}")
        lines.append(f"- 说明：{bc.get('note')}")
        lines.append("")
    lines.append("## 5. 边界声明")
    lines.append("")
    lines.append("- 该结果只是公开 5/10 轮 retracing boomerang / yoyo 攻击的平台复现；需要 adaptive chosen plaintext/ciphertext 能力。")
    lines.append("- 不能写成完整 10 轮 AES 破解，也不声称比公开文献更强；完整 10 轮黑盒 AES-128 仍未被实用破解。")
    lines.append("")
    if events:
        lines.append("## 6. 事件日志")
        lines.append("")
        for ev in events:
            lines.append(f"- `{ev.get('created_at')}` **{ev.get('role')}**：{ev.get('message')}")
        lines.append("")
    return "\n".join(lines) + "\n"


def summary_markdown(rows: List[Dict[str, Any]], generated_at: str = "") -> str:
    lines = ["# 实验最佳结果汇总", ""]
    if generated_at:
        lines.append(f"> generated_at: `{generated_at}`")
        lines.append("")
    lines.append("| 算法 | 方法 | 实验数 | 最远轮数 | 值 log2 | 下界 log2 | 活跃盒 | 代表实验 |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |")
    for row in rows:
        lines.append(
            "| {cipher} | {method} | {n} | {rounds} | {value} | {lower} | {active} | #{eid} `{slug}` |".format(
                cipher=row.get("cipher"),
                method=row.get("method"),
                n=row.get("experiments"),
                rounds=row.get("best_rounds"),
                value=_fmt(row.get("probability_log2")),
                lower=_fmt(row.get("lower_bound_log2")),
                active=_fmt(row.get("active_sboxes")),
                eid=row.get("experiment_id"),
                slug=row.get("experiment_slug"),
            )
        )
    lines.append("")
    lines.append("> 该表由平台数据库生成；同一算法/方法选择轮数最远的已完成实验。")
    lines.append("")
    return "\n".join(lines)


def comparison_markdown(experiment: Dict[str, Any], rows: List[Dict[str, Any]],
                        engines: List[str]) -> str:
    lines = [f"# 跨后端比较：{experiment.get('slug')}", "", "## 1. 基本信息", ""]
    lines.append(f"- cipher: `{experiment.get('cipher_slug')}`")
    lines.append(f"- method: `{experiment.get('method')}`")
    lines.append(f"- engines: `{', '.join(engines)}`")
    lines.append(f"- target_rounds: {experiment.get('target_rounds')}")
    lines.append("")
    lines.append("## 2. 逐轮结果")
    lines.append("")
    header = "| 轮数 | 一致 | " + " | ".join(engines) + " |"
    lines.append(header)
    lines.append("| ---: | --- | " + " | ".join("---" for _ in engines) + " |")
    for row in rows:
        cells = []
        for engine in engines:
            info = row.get(engine) or {}
            cells.append(
                f"{info.get('status', '-')} / 2^({info.get('probability_log2', '-')}) / "
                f"{info.get('seconds', '-')}s"
            )
        lines.append(f"| {row.get('rounds')} | {row.get('agree')} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("> `feasible` 不等于 `optimal`；超时/error 也保留为失败模式，不能从结果表中删除。")
    lines.append("")
    return "\n".join(lines) + "\n"


def sample_markdown(experiment: Dict[str, Any], result: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append(f"# 差分采样实验报告：{experiment.get('slug')}")
    lines.append("")
    lines.append("## 1. 基本信息")
    lines.append("")
    for key in ("slug", "cipher_slug", "method", "target_rounds", "status", "started_at", "finished_at"):
        lines.append(f"- {key}: {_fmt(experiment.get(key))}")
    lines.append("")
    lines.append("## 2. 固定差分概率估计")
    lines.append("")
    lines.append(f"- 输入差分: `{result.get('input_diff')}`")
    lines.append(f"- 输出差分: `{result.get('output_diff')}`")
    lines.append(f"- 样本数: {_fmt(result.get('samples'))}")
    lines.append(f"- 命中数: {_fmt(result.get('matches'))}")
    lines.append(f"- 概率: 2^({_fmt(result.get('probability_log2'))})")
    lines.append(f"- 设备: {_fmt(result.get('device'))}")
    lines.append(f"- 随机种子: {_fmt(result.get('seed', '-'))}")
    lines.append("")
    lines.append("> 这是固定输入/输出差分的 Monte Carlo 估计，包含多 trail 聚类；")
    lines.append("> 不是单条 trail 的精确权重，也不是完整密钥恢复攻击。")
    lines.append("")
    return "\n".join(lines) + "\n"


def hull_markdown(experiment: Dict[str, Any], result: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append(f"# Hull 实验报告：{experiment.get('slug')}")
    lines.append("")
    lines.append("## 1. 基本信息")
    lines.append("")
    for key in ("slug", "cipher_slug", "method", "target_rounds", "status", "started_at", "finished_at"):
        lines.append(f"- {key}: {_fmt(experiment.get(key))}")
    lines.append("")
    lines.append("## 2. 聚类结果")
    lines.append("")
    lines.append(f"- best: 2^({_fmt(result.get('best_log2'))})")
    lines.append(f"- lower bound: 2^({_fmt(result.get('log2_lower_bound'))})")
    lines.append(f"- gap: {_fmt(result.get('gap_log2'))} bit")
    lines.append(f"- trails: {_fmt(result.get('trail_count'))}")
    lines.append(f"- input: `{result.get('input_diff') or result.get('input_mask')}`")
    lines.append(f"- output: `{result.get('output_diff') or result.get('output_mask')}`")
    lines.append("")
    lines.append(f"> {result.get('note') or '这是聚类枚举下界，不是完整 hull 证明。'}")
    lines.append("")
    trails = result.get("trails") or []
    if trails:
        lines.append("## 3. trail 汇总")
        lines.append("")
        lines.append("| # | value log2 | active S-boxes |")
        lines.append("| ---: | ---: | ---: |")
        for i, t in enumerate(trails, 1):
            val = t.get("probability_log2", t.get("correlation_log2"))
            lines.append(f"| {i} | {_fmt(val)} | {_fmt(t.get('active_sboxes'))} |")
        lines.append("")
    return "\n".join(lines) + "\n"
