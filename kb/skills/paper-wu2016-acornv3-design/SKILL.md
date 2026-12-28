---
name: paper-wu2016-acornv3-design
description: "Paper reproduction playbook for Hongjun Wu (2016, m47-wu2016-acornv3) - ACORN: A Lightweight Authenticated Cipher (v3)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ACORN, 1.3-design-aead, m47-wu2016-acornv3]
---

# 论文复现指南：ACORN: A Lightweight Authenticated Cipher (v3)（2016）

## 1. 论文信息与边界声明
- **论文**：Hongjun Wu, *"ACORN: A Lightweight Authenticated Cipher (v3)"*（CAESAR Competition Final Portfolio (v3)，2016；分类 `1.3-design-aead`；库内 slug `m47-wu2016-acornv3`）。
- **原始链接**：https://competitions.cr.yp.to/round3/acornv3.pdf
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`acorn`。
- **严格边界**：核验 CAESAR 轻量级优胜算法 ACORN-128 v3 的 128-bit 认证标签生成与完整加解密往返。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `acorn` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Final CAESAR lightweight portfolio specification of ACORN-128 v3 using six concatenated LFSRs (293-bit state) and quadratic filtering.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_435_m47_acornv3`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.008s`（命令：`symagent repro-paper m47-wu2016-acornv3`）。
- **实测核心指标**：
  - `acorn128v3_tag_bytes`: `16`
  - `roundtrip_and_auth_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **ACORN-128 v3 293-bit 串联 LFSR 状态**：初始化 1792 步、关联数据/明文逐比特更新，任何缩减步立方或 SMT 状态恢复须显式注明初始化步数与是否假设已知内部状态。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-wu2016-acornv3
symagent repro-paper m47-wu2016-acornv3 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
