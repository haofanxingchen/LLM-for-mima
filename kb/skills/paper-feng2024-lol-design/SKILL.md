---
name: paper-feng2024-lol-design
description: "Paper reproduction playbook for Dengguo Feng, Chenhui Jin, et al. (2024, m47-feng2024-lol) - LOL: A Highly Flexible Framework for Designing Stream Ciphers"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, LOL, 1.3-design-stream, m47-feng2024-lol]
---

# 论文复现指南：LOL: A Highly Flexible Framework for Designing Stream Ciphers（2024）

## 1. 论文信息与边界声明
- **论文**：Dengguo Feng, Chenhui Jin, et al., *"LOL: A Highly Flexible Framework for Designing Stream Ciphers"*（Science China Information Sciences (SCIS 2024) / ePrint 2023/1234，2024；分类 `1.3-design-stream`；库内 slug `m47-feng2024-lol`）。
- **原始链接**：https://eprint.iacr.org/2023/1234
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`lol`。
- **严格边界**：核验 LOL 流密码框架（LOL-MINI 与 LOL-DOUBLE 双变体）密钥流非退化与双向加解密一致性。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `lol` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Introduces the LOL stream cipher framework (LOL-MINI and LOL-DOUBLE) combining GF(2^16) word-oriented LFSRs with AES-NI accelerated FSMs.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_444_m47_lol`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper m47-feng2024-lol`）。
- **实测核心指标**：
  - `lol_mini_ok`: `True`
  - `lol_double_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **LOL 框架变体区分（LOL-MINI vs LOL-DOUBLE）**：两个变体的 FSM 状态宽度与线性反馈参数不同，针对 LOL-MINI 的快速相关复杂度不可直接套用到 LOL-DOUBLE 或 LOL 2.0。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-feng2024-lol
symagent repro-paper m47-feng2024-lol --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
