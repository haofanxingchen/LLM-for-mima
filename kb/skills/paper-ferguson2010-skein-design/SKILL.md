---
name: paper-ferguson2010-skein-design
description: "Paper reproduction playbook for Niels Ferguson, Stefan Lucks, Bruce Schneier, Doug Whiting, Mihir Bellare, Tadayoshi Kohno, Jon Callas, Jesse Walker (2010, m47-ferguson2010-skein) - The Skein Hash Function Family (Ver..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SKEIN, 1.3-design-hash, m47-ferguson2010-skein]
---

# 论文复现指南：The Skein Hash Function Family (Version 1.3)（2010）

## 1. 论文信息与边界声明
- **论文**：Niels Ferguson, Stefan Lucks, Bruce Schneier, Doug Whiting, Mihir Bellare, Tadayoshi Kohno, Jon Callas, Jesse Walker, *"The Skein Hash Function Family (Version 1.3)"*（NIST SHA-3 Finalist Specification，2010；分类 `1.3-design-hash`；库内 slug `m47-ferguson2010-skein`）。
- **原始链接**：https://www.schneier.com/academic/skein/
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`skein`。
- **严格边界**：精确核验 NIST SHA-3 决赛算法 Skein-512-256 与 Skein-512-512 官方标准测试向量。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `skein` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：SHA-3 Round 3 specification of Skein v1.3 built on the Threefish tweakable ARX block cipher and UBI chaining mode.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_439_m47_skein`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper m47-ferguson2010-skein`）。
- **实测核心指标**：
  - `skein512_256_kat_ok`: `True`
  - `skein512_512_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Skein Threefish 可调分组与 UBI 链模式**：Skein 基于 Threefish-256/512/1024 与 UBI（Unique Block Iteration）配置块，验证向量须严格核对 Tweak 标志位（First/Final/Type）。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-ferguson2010-skein
symagent repro-paper m47-ferguson2010-skein --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
