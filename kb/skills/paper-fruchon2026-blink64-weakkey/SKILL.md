---
name: paper-fruchon2026-blink64-weakkey
description: "Paper reproduction playbook for Merlin Fruchon, Florent Mazelet (2026, eprint-2026-3168) - Practical Master-Key Recovery against Blink64 in the Weak-Key Setting"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, MIDORI, 1.1-G, eprint-2026-3168]
---

# 论文复现指南：Practical Master-Key Recovery against Blink64 in the Weak-Key Setting（2026）

## 1. 论文信息与边界声明
- **论文**：Merlin Fruchon, Florent Mazelet, *"Practical Master-Key Recovery against Blink64 in the Weak-Key Setting"*（ePrint 2026/3168，2026；分类 `1.1-G`；库内 slug `eprint-2026-3168`）。
- **原始链接**：https://eprint.iacr.org/2026/3168
- **研究领域与目标原语**：结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）｜关联算法：`midori`。
- **严格边界**：在 Midori64/Blink64 共享结构上验证不变子空间弱密钥性质与加解密一致性；仅限弱密钥类，非全密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）`，针对 `midori` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：$\texttt{Blink}$ is a family of tweakable block ciphers optimised for ultra-low latency. It was originally designed to be an instance of the Three-Hash Framework (THF), a beyond-birthday-bound mode of operation. Due to its similarities with Midori64, the designers studied how Midori64 weaknesses would apply to $\texttt{Blink}$. They added countermeasures regarding invariant subspaces by using adapted round constants, and provided lower bounds regarding the resistance to several...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-12-02，需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_363_fruchon2026_blink64_weakkey`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper eprint-2026-3168`）。
- **实测核心指标**：
  - `midori_blink_invariant_ok`: `True`
  - `midori64_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **攻击前提与密钥空间边界**：滑移、不变子空间与弱密钥攻击强依赖特定轮常量或弱密钥子集；双团（Biclique）仅提供相对穷举的常数比特加速（如 1–2 bit），不可误述为实用级破解。
- **Midori/Blink 弱密钥不变子空间边界**：Midori64 的对合 S 盒 `Sb0` 存在仿射/非线性不变量，但仅对特定弱密钥类（如 $2^{32}$ 或 $2^{96}$ 弱密钥子集）成立，切勿混淆为全密钥空间破解。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-3168
symagent repro-paper eprint-2026-3168 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
