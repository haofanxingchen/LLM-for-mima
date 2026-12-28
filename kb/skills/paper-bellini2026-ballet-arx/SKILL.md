---
name: paper-bellini2026-ballet-arx
description: "Paper reproduction playbook for Emanuele Bellini, Gabriele Bellini, Alessandro De Piccoli, Michela Gallone, David Gerault, Yun Ju Huang, Paul Huynh, Matteo Onger, Simone Pelizzola, Andrea Visconti (2026, eprint-2026-5..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, CHASKEY, 1.1-A, eprint-2026-501]
---

# 论文复现指南：More Brisés in Ballet: Extending Differential and Linear Cryptanalysis（2026）

## 1. 论文信息与边界声明
- **论文**：Emanuele Bellini, Gabriele Bellini, Alessandro De Piccoli, Michela Gallone, David Gerault, Yun Ju Huang, Paul Huynh, Matteo Onger, Simone Pelizzola, Andrea Visconti, *"More Brisés in Ballet: Extending Differential and Linear Cryptanalysis"*（ePrint 2026/501，2026；分类 `1.1-A`；库内 slug `eprint-2026-501`）。
- **原始链接**：https://eprint.iacr.org/2026/501
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`speck, chaskey`。
- **严格边界**：构建 Ballet 类 Lay-Massey ARX 轮函数原型并验证 64/64 双向可逆性、差值不变量 (x'-y')=(x-y) 及 32-bit 模加 MSB 抵消；非完整 Ballet 密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `speck, chaskey` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：对 Ballet（Lay-Massey ARX、线性密钥编排）给出首批经典密钥恢复攻击， 扩展差分与线性分析；Ballet 是中国密码算法竞赛 2018–2020 对称组优胜者。
- **知识库审校注记**：Ballet 尚未加入算法库；如后续扩展中文算法可补 cipher 档案。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_276_bellini2026_ballet`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2026-501`）。
- **实测核心指标**：
  - `lay_massey_roundtrip_passed`: `64`
  - `lay_massey_diff_invariant_passed`: `64`
  - `arx_msb_cancel_prob`: `1.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **SPECK ARX 模加进位与旋转方向**：SPECK32/64 采用 `ROR(7)` / `ROL(2)` 与大端字解析，模加差分概率需用 Lipmaa–Moriai 精确公式，不可简化为纯 XOR 线性模型。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-501
symagent repro-paper eprint-2026-501 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
