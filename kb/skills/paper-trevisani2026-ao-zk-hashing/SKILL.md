---
name: paper-trevisani2026-ao-zk-hashing
description: "Paper reproduction playbook for Stefano Trevisani, Elena Andreeva, Rishiraj Bhattacharyya, Arnab Roy (2026, eprint-2026-1271) - Boosting Efficiency and Security in Arithmetization-Oriented Hashing for Zero-Knowledge P..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, ANEMOI, 1.2-H, eprint-2026-1271]
---

# 论文复现指南：Boosting Efficiency and Security in Arithmetization-Oriented Hashing for Zero-Knowledge Proof Systems（2026）

## 1. 论文信息与边界声明
- **论文**：Stefano Trevisani, Elena Andreeva, Rishiraj Bhattacharyya, Arnab Roy, *"Boosting Efficiency and Security in Arithmetization-Oriented Hashing for Zero-Knowledge Proof Systems"*（ePrint 2026/1271，2026；分类 `1.2-H`；库内 slug `eprint-2026-1271`）。
- **原始链接**：https://eprint.iacr.org/2026/1271
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`poseidon2, anemoi`。
- **严格边界**：联合核验 Poseidon2 与 Anemoi 两类零知识算术化友好哈希原语的缩减轮代数结构与验证接口；非完整 SNARK 约束编译。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `poseidon2, anemoi` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Cryptographic compression functions are a core component of vector commitment schemes, including Merkle tree commitments, which are widely used in modern ZK-SNARK and STARK frameworks. Arithmetization-Oriented (AO) compression functions minimize multiplicative complexity over the framework's native field F_p, making them significantly more efficient than bit-oriented designs in algebraic circuits. To date, AO compression functions have been almost exclusively constructed by applying the...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-06-17，已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_393_trevisani2026_ao_zk_hash`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper eprint-2026-1271`）。
- **实测核心指标**：
  - `poseidon2_ok`: `True`
  - `anemoi_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **Poseidon2 / AO 素域算术与 CICO 边界**：算术化友好密码基于大素域 $\mathbb{F}_p$ 幂映射 $x^\alpha$，缩减轮小素域（如 $p=257$）的插值/Graeffe/Gröbner 验证用于检验代数增长规律，外推至 64–256 位素域时必须计入 NTT 访存与 Macaulay 矩阵内存下界。
- **Anemoi Flystel 开放/闭式结构**：Anemoi 的 Flystel S 盒同时支持低次正逆向关系（用于 ZK 约束），代数攻击建模时常引入中间变量消去高次幂以降低 Gröbner 基正则度。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1271
symagent repro-paper eprint-2026-1271 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
