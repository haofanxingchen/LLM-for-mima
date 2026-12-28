---
name: paper-khairallah2026-haifa-xor-combiner
description: "Paper reproduction playbook for Mustafa Khairallah (2026, arxiv-2612-38046) - Into the Graph-Verse: 2n/3-Bit Preimage Resistance of the XOR Combiner of HAIFA-Like Hash Functions"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, 1.1-J, arxiv-2612-38046]
---

# 论文复现指南：Into the Graph-Verse: 2n/3-Bit Preimage Resistance of the XOR Combiner of HAIFA-Like Hash Functions（2026）

## 1. 论文信息与边界声明
- **论文**：Mustafa Khairallah, *"Into the Graph-Verse: 2n/3-Bit Preimage Resistance of the XOR Combiner of HAIFA-Like Hash Functions"*（arXiv 2612.38046，2026；分类 `1.1-J`；库内 slug `arxiv-2612-38046`）。
- **原始链接**：https://arxiv.org/abs/2612.38046
- **研究领域与目标原语**：哈希原像、中间相遇与组合器分析（Preimage / MITM / Sponge / Combiner）｜关联算法：`sha256`。
- **严格边界**：核验 HAIFA 异或组合器 2n/3 比特原像安全界层次并在 12-bit 缩放双 SHA-256 异或组合器上实时求得原像；参数缩放至 12-bit。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `哈希原像、中间相遇与组合器分析（Preimage / MITM / Sponge / Combiner）`，针对 `sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：In their seminal work in Eurocrypt 2015, Leurent and Wang showed that XORing two Merkle-Damgård (MD) hash functions weakens their preimage resistance. They showed an attack with complexity $\widetilde{O}(2^{5n/6})$ compression function queries. Since then, many improvements have been proposed, with the best known attack achieving complexity $\widetilde{O}(2^{3n/5})$. On the other hand, the best known proof for this construction comes from Hoch and Shamir in 2008 with a birthday bound. Interestingly, out of the proposed attacks, only the original Leurent and Wang attack applies to the HAIFA construction. HAIFA is a strengthened version of MD, where each compression function call also takes the size of the message processed up to that call. This makes the best known attack of complexity $\widetilde{O}(2^{5n/6})$, while the best known bound is the birthday indifferentiability bound. The gap between these two remained open. In this work, we study the problem in the ideal compression function and ideal cipher models. We prove that no attack on the preimage resistance of the XOR of two HAIFA hash functions exists with complexity lower than $O(2^{2n/3})$. This narrows the gap to the best known attack, and separates HAIFA from MD from the perspective of the XOR combiner.
- **知识库审校注记**：arXiv 自动采集（published 2026-12-22，keyword=hash+preimage/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_373_khairallah2026_xor_combiner_haifa`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper arxiv-2612-38046`）。
- **实测核心指标**：
  - `n_bits`: `128`
  - `haifa_xor_combiner_bound_bits`: `85.33`
  - `live_12bit_xor_preimage_m`: `4341`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **缩放截断比特与内存复杂度**：缩减比特（10–12 bit）MITM 或 XOR 组合器原像复现验证的是算法结构与复杂度曲线，放大到 256-bit 时内存表开销往往成为实际瓶颈。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2612-38046
symagent repro-paper arxiv-2612-38046 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
