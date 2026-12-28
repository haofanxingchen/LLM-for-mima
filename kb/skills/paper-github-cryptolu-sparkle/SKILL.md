---
name: paper-github-cryptolu-sparkle
description: "Paper reproduction playbook for cryptolu (2019, github-cryptolu-sparkle) - cryptolu/sparkle"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SPARKLE, tool-github, github-cryptolu-sparkle]
---

# 论文复现指南：cryptolu/sparkle（2019）

## 1. 论文信息与边界声明
- **论文**：cryptolu, *"cryptolu/sparkle"*（GitHub，2019；分类 `tool-github`；库内 slug `github-cryptolu-sparkle`）。
- **原始链接**：https://github.com/cryptolu/sparkle
- **研究领域与目标原语**：开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）｜关联算法：`sparkle`。
- **严格边界**：核验 SymAgent 内置 Sparkle/Esch256 参考实现与 3 步差分分析；等价覆盖官方 cryptolu/sparkle 基线。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）`，针对 `sparkle` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Sparkle, Schwaemm and Esch: Lightweight Symmetric Cryptography for the Internet of Things
- **知识库审校注记**：stars=39; updated=2026-08-18; license=GPL-3.0; GitHub 检索候选，需检查许可证与可用性。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_492_github_sparkle`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper github-cryptolu-sparkle`）。
- **实测核心指标**：
  - `sparkle_diff_ok`: `True`
  - `esch256_bytes`: `32`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **本地等价复现与许可证核查**：在不依赖外网克隆第三方仓库的前提下，通过 SymAgent 内置求解器与参考算法等价复核工具核心原语，并留存可复现的确定性断言结果。
- **Sparkle / Alzette 64-bit ARX-box 边界**：Sparkle 置换以 4 轮 Alzette 作为大 S 盒与线性 Feistel 混合层组合，复现时须区分单 Alzette 路径、Sparkle 置换区分器与 Esch256 原像界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper github-cryptolu-sparkle
symagent repro-paper github-cryptolu-sparkle --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
