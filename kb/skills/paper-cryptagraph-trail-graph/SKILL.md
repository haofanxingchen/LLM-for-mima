---
name: paper-cryptagraph-trail-graph
description: Paper reproduction playbook for Hall-Andersen & Vejre (FSE 2019, ePrint 2018/764) layered trail-graph representation and k-best linear-hull clustering.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, cryptagraph, linear-hull, trail-graph, clustering, hallandersen2018cryptagraph]
---

# 论文复现指南：分层路径图（Cryptagraph）与 Linear-Hull 聚类

## 1. 论文信息与边界声明
- **论文**：Mathias Hall-Andersen, Philip S. Vejre, *"Generating Graphs Packed with Paths"*（FSE 2019 / `eprint-2018-764` / `hallandersen2018cryptagraph`，开源工具 `cryptagraph`）。
- **目标对象**：SPN/轻量级密码的差分/线性路径聚合（平台当前接入 PRESENT / GIFT 的 `linear-hull --engine trail-graph`）。
- **严格边界**：给出的是**已发现子图上的线性壳相关性下界/聚合估计**，不是穷尽全状态空间的精确线性壳总和；不可将固定掩码对的 hull 下界直接宣称为全轮攻击复杂度。

## 2. 论文核心思想
1. **为什么单条最优特征不够**：对 PRESENT、GIFT 等轻量级密码，同一对固定输入/输出掩码 `(α, β)` 之间往往存在大量同权重或次优权重的中间特征（linear hull / differential clustering），单条最优 trail 会显著低估真实相关性。
2. **多阶段有向图（Layered Mask-State Graph）**：把每一轮的输入/输出掩码视为一层顶点，把单轮合法转移及其相关性权重（`|corr| = 2^{-w}`）视为有向边。
3. **跨路径自动重组（Path Recombination）**：即使最初只枚举了 `M` 条基础特征，把它们合并成分层图后，不同路径在中间轮共享的掩码节点会自动拼接出大量**新合法路径**（往往远多于原始 `M` 条），再用 k-best 最短路径算法与动态规划即可高效聚合 hull 潜力（`ELP = ∑ corr_i^2`）。

## 3. 平台复现思路
- **核心模块**：`src/symagent/analysis/trail_graph.py`
  1. 先调用现有 CP-SAT 线性搜索收集给定固定端点的种子特征集合；
  2. 将每条特征拆解为逐轮 `(r, mask_in) -> (r+1, mask_out)` 带权有向边，合并构造分层 DAG；
  3. 在图上运行 k-best 路径搜索，自动发现原始枚举未直接输出的重组路径，并按中间层掩码统计聚合度；
  4. 对图上提取的每条路径做独立的 LAT / 线性层一致性复核，确保零非法边混入，输出单特征最优权重、聚合相关性估计与 clustering gap。

## 4. 复现关键要点与易错陷阱
- **符号抵消（Sign Cancellation）风险**：线性壳的真实相关性是带符号求和 `∑ corr_i`（在独立轮密钥假设下，平方相关性期望 `ELP = ∑ corr_i^2`）。报告必须明确区分**绝对值/平方和期望（ELP）**与固定密钥下的符号抵消效应。
- **边权重精度**：LAT 权重应使用对数域精确整数/有理权重累加，避免浮点下溢；在汇总 `ELP` 时再使用 `logsumexp` 转换。
- **独立复核不可省**：所有重组出的新路径必须重新校验每轮 S 盒 LAT 非零性与比特置换映射，防止构图索引错位制造幽灵路径。

## 5. 复现命令与关联文件
```powershell
symagent linear-hull --cipher present --rounds 5 --engine trail-graph
pytest tests/test_trail_graph.py tests/test_present_linear_hull.py
```
- 实现：`src/symagent/analysis/trail_graph.py`、`src/symagent/analysis/present_linear_hull.py`、`src/symagent/analysis/gift_linear_hull.py`
- 测试：`tests/test_trail_graph.py`
- 文档：`docs/clustering.md`、`docs/platform-optimization-2026-12.md`
