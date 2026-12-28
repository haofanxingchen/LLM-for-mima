---
name: paper-liu2026-wishful-cryptanalysis
description: "Paper reproduction playbook for Guoxiao Liu, Keting Jia, Hongbo Yu, Zongyue Wang, Tianshuo Cong, Junfeng Fan, Anyu Wang, Xiaoyun Wang (2026, eprint-2026-2965) - Do Alice and Bob Dream of the Oracle? Wishful Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-G, eprint-2026-2965]
---

# 论文复现指南：Do Alice and Bob Dream of the Oracle? Wishful Cryptanalysis（2026）

## 1. 论文信息与边界声明
- **论文**：Guoxiao Liu, Keting Jia, Hongbo Yu, Zongyue Wang, Tianshuo Cong, Junfeng Fan, Anyu Wang, Xiaoyun Wang, *"Do Alice and Bob Dream of the Oracle? Wishful Cryptanalysis"*（ePrint 2026/2965，2026；分类 `1.1-G`；库内 slug `eprint-2026-2965`）。
- **原始链接**：https://eprint.iacr.org/2026/2965
- **研究领域与目标原语**：结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）｜关联算法：`present`。
- **严格边界**：演示可执行真值预言机驱动的假设证伪与证实闭环（在 PRESENT S 盒上自动证伪 APN 假设并证实 DU=4）；非端到端自主 LLM 发现。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：For two millennia, offense and defense have forged cryptographic security boundaries. Tools automated calculation and search, while humans drove discovery. Foundation models now mark a shift from automated computation to intelligent scientific discovery. Because cryptanalysis rests on exact mathematical definitions and immediately executable truth, it offers a proving ground for autonomous intelligence to move past security reliant on scarce human attention and explore structures beyond...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-11-20，需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_362_liu2026_wishful_cryptanalysis`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper eprint-2026-2965`）。
- **实测核心指标**：
  - `refuted_false_hypothesis_apn`: `True`
  - `confirmed_true_hypothesis_du4`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **攻击前提与密钥空间边界**：滑移、不变子空间与弱密钥攻击强依赖特定轮常量或弱密钥子集；双团（Biclique）仅提供相对穷举的常数比特加速（如 1–2 bit），不可误述为实用级破解。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-2965
symagent repro-paper eprint-2026-2965 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
