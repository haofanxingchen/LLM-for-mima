---
name: paper-nikova2006-threshold-impl
description: "Paper reproduction playbook for Svetla Nikova, Christian Rechberger, Vincent Rijmen (2006, icisc2006-nikova-threshold-impl) - Threshold Implementations Against Side-Channel Attacks and Glitches"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.3-K, icisc2006-nikova-threshold-impl]
---

# 论文复现指南：Threshold Implementations Against Side-Channel Attacks and Glitches（2006）

## 1. 论文信息与边界声明
- **论文**：Svetla Nikova, Christian Rechberger, Vincent Rijmen, *"Threshold Implementations Against Side-Channel Attacks and Glitches"*（ICISC 2006 (LNCS 4296)，2006；分类 `1.3-K`；库内 slug `icisc2006-nikova-threshold-impl`）。
- **原始链接**：https://doi.org/10.1007/11927587_39
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`present`。
- **严格边界**：在 3 份额二次 AND 门全部 64 组输入分享上穷举验证阈值实现（TI）正确性与非完备性公理；非物理功耗示波器采集。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：提出抗毛刺（glitch）侧信道防护的阈值实现（Threshold Implementations, TI）三大公理（正确性、非完备性、均匀性）， 奠定轻量级对称密码硬件侧信道防护设计理论。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_403_nikova2006_threshold_impl`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper icisc2006-nikova-threshold-impl`）。
- **实测核心指标**：
  - `ti_3share_correctness_64_of_64`: `True`
  - `non_completeness_satisfied`: `True`
  - `distinct_output_sharings`: `8`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper icisc2006-nikova-threshold-impl
symagent repro-paper icisc2006-nikova-threshold-impl --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
