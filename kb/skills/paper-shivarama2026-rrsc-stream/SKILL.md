---
name: paper-shivarama2026-rrsc-stream
description: "Paper reproduction playbook for Shivarama K. N., Susil Kumar Bishoi (2026, eprint-2026-601) - Cryptanalysis of the Lightweight Stream Cipher RRSC"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.1-G, eprint-2026-601]
---

# 论文复现指南：Cryptanalysis of the Lightweight Stream Cipher RRSC（2026）

## 1. 论文信息与边界声明
- **论文**：Shivarama K. N., Susil Kumar Bishoi, *"Cryptanalysis of the Lightweight Stream Cipher RRSC"*（ePrint 2026/601，2026；分类 `1.1-G`；库内 slug `eprint-2026-601`）。
- **原始链接**：https://eprint.iacr.org/2026/601
- **研究领域与目标原语**：结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）｜关联算法：`aes`。
- **严格边界**：核验 128-bit 完整雪崩扩散对照基准及密钥更新冗余导致 2^128→2^96 有效熵降（32-bit 缺口）分析框架；非完整 RRSC 实现。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：This paper presents a security evaluation of the RRSC lightweight stream cipher in its 64-bit and 128-bit variants. The analysis examines the key update process, internal component interactions, and diffusion behavior during initialization, supported by an avalanche study. Based on these observations, several cryptanalytic scenarios are explored, including time-memory-data trade-off attacks, full key-recovery attacks in the known-plaintext setting, and partial key-recovery attacks targeting the linear feedback shift register and nonlinear feedback shift register components. It is shown that the effective key space is reduced from \(2^{128}\) to \(2^{96}\) for the 128-bit variant and from \(2^{64}\) to \(2^{48}\) for the 64-bit variant.
- **知识库审校注记**：ePrint 搜索自动采集（2026-03-26，keyword=key recovery/medium）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_364_rrsc2026_stream_entropy`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2026-601`）。
- **实测核心指标**：
  - `effective_key_drop_bits`: `32`
  - `reference_full_avalanche_hw_128b`: `70`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **攻击前提与密钥空间边界**：滑移、不变子空间与弱密钥攻击强依赖特定轮常量或弱密钥子集；双团（Biclique）仅提供相对穷举的常数比特加速（如 1–2 bit），不可误述为实用级破解。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-601
symagent repro-paper eprint-2026-601 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
