---
name: paper-github-hadipourh-zeroplus
description: "Paper reproduction playbook for hadipourh (2023, github-hadipourh-zeroplus) - hadipourh/zeroplus"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, tool-github, github-hadipourh-zeroplus]
---

# 论文复现指南：hadipourh/zeroplus（2023）

## 1. 论文信息与边界声明
- **论文**：hadipourh, *"hadipourh/zeroplus"*（GitHub，2023；分类 `tool-github`；库内 slug `github-hadipourh-zeroplus`）。
- **原始链接**：https://github.com/hadipourh/zeroplus
- **研究领域与目标原语**：开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）｜关联算法：`present`。
- **严格边界**：运行 SymAgent 内置 CP-SAT 不可能差分与零相关线性统一证明器（PRESENT 4 轮）；等价覆盖 zeroplus 核心功能。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Improved Search for Integral, Impossible Differential and Zero-Correlation Attacks: Application to Ascon, ForkSKINNY, SKINNY, MANTIS, PRESENT and QARMAv2
- **知识库审校注记**：stars=14; updated=2026-07-17; license=MIT; GitHub 检索候选，需检查许可证与可用性。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_493_github_zeroplus`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`1.138s`（命令：`symagent repro-paper github-hadipourh-zeroplus`）。
- **实测核心指标**：
  - `zeroplus_id_4r_proved`: `True`
  - `zeroplus_zc_4r_proved`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **本地等价复现与许可证核查**：在不依赖外网克隆第三方仓库的前提下，通过 SymAgent 内置求解器与参考算法等价复核工具核心原语，并留存可复现的确定性断言结果。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper github-hadipourh-zeroplus
symagent repro-paper github-hadipourh-zeroplus --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
