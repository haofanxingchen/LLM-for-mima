---
name: paper-beyne2026-blink-weakkey
description: "Paper reproduction playbook for Tim Beyne (2026, eprint-2026-624) - Weak-key cryptanalysis of Blink"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, MIDORI, 1.1-G, eprint-2026-624]
---

# 论文复现指南：Weak-key cryptanalysis of Blink（2026）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, *"Weak-key cryptanalysis of Blink"*（ePrint 2026/624，2026；分类 `1.1-G`；库内 slug `eprint-2026-624`）。
- **原始链接**：https://eprint.iacr.org/2026/624
- **研究领域与目标原语**：结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）｜关联算法：`midori`。
- **严格边界**：在 Midori64/Blink 共享对合 S 盒 Sb0 上穷举检测全部 35 个 2 维仿射子空间陪集并确认存在精确不变陪集；仅限弱密钥类。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）`，针对 `midori` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：We describe a weak-key attack on Blink; the attack is based on the same strategy as our attack on Midori-64 from Asiacrypt 2018.
- **知识库审校注记**：2024+ 文献覆盖条目；仅用于近年文献覆盖，不代表新增攻击记录。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_365_beyne2026_blink_weakkey`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper eprint-2026-624`）。
- **实测核心指标**：
  - `midori_sb0_involutional`: `True`
  - `invariant_2dim_cosets_found`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **攻击前提与密钥空间边界**：滑移、不变子空间与弱密钥攻击强依赖特定轮常量或弱密钥子集；双团（Biclique）仅提供相对穷举的常数比特加速（如 1–2 bit），不可误述为实用级破解。
- **Midori/Blink 弱密钥不变子空间边界**：Midori64 的对合 S 盒 `Sb0` 存在仿射/非线性不变量，但仅对特定弱密钥类（如 $2^{32}$ 或 $2^{96}$ 弱密钥子集）成立，切勿混淆为全密钥空间破解。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-624
symagent repro-paper eprint-2026-624 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
