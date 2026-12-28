---
name: paper-github-emt173-gift-sat
description: "Paper reproduction playbook for emt173 (2026, github-emt173-integrated-differential-cryptanalysis-of-the-gift-block-ciph) - emt173/Integrated-Differential-Cryptanalysis-of-the-GIFT-Block-Cipher"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GIFT, tool-github, github-emt173-integrated-differential-cryptanalysis-of-the-gift-block-ciph]
---

# 论文复现指南：emt173/Integrated-Differential-Cryptanalysis-of-the-GIFT-Block-Cipher（2026）

## 1. 论文信息与边界声明
- **论文**：emt173, *"emt173/Integrated-Differential-Cryptanalysis-of-the-GIFT-Block-Cipher"*（GitHub，2026；分类 `tool-github`；库内 slug `github-emt173-integrated-differential-cryptanalysis-of-the-gift-block-ciph`）。
- **原始链接**：https://github.com/emt173/Integrated-Differential-Cryptanalysis-of-the-GIFT-Block-Cipher
- **研究领域与目标原语**：开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）｜关联算法：`gift`。
- **严格边界**：使用 PySAT Glucose3 构造 GIFT 4-bit S 盒精确 DDT CNF 约束并验真最大概率项（6/16）与不可达项；不含全轮联合密钥猜测模型。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）`，针对 `gift` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：实现了针对轻量级分组密码 GIFT-64基于SAT的一体化差分分析。在自动化模型中引入标签机制，将差分概率与等效密钥猜测量纳入同一约束框架，实现了对搜索 空间的全局联合寻优，规避了传统搜索易陷入局部最优的陷阱。
- **知识库审校注记**：stars=0; updated=2026-05-18; license=unknown; GitHub 检索候选，需检查许可证与可用性。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_495_github_gift_sat_integrated`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper github-emt173-integrated-differential-cryptanalysis-of-the-gift-block-ciph`）。
- **实测核心指标**：
  - `gift_sat_clauses`: `157`
  - `max_ddt6_pair`: `["0x4", "0x7"]`
  - `sat_ok`: `True`
  - `unsat_bad`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **本地等价复现与许可证核查**：在不依赖外网克隆第三方仓库的前提下，通过 SymAgent 内置求解器与参考算法等价复核工具核心原语，并留存可复现的确定性断言结果。
- **GIFT S 盒与密钥注入位置**：GIFT 4-bit S 盒为硬件极简牺牲了差分均匀度（精确 DU=6 而非 4）；且 GIFT-64 轮密钥仅异或至每个半字节的低 2 位，相关密钥/单密钥分析不可混用。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper github-emt173-integrated-differential-cryptanalysis-of-the-gift-block-ciph
symagent repro-paper github-emt173-integrated-differential-cryptanalysis-of-the-gift-block-ciph --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
