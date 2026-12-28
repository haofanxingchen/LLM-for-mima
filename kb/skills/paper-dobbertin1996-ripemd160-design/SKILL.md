---
name: paper-dobbertin1996-ripemd160-design
description: "Paper reproduction playbook for Hans Dobbertin, Antoon Bosselaers, Bart Preneel (1996, m47-dobbertin1996-ripemd160) - RIPEMD-160: A Strengthened Version of RIPEMD"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, RIPEMD160, 1.3-design-hash, m47-dobbertin1996-ripemd160]
---

# 论文复现指南：RIPEMD-160: A Strengthened Version of RIPEMD（1996）

## 1. 论文信息与边界声明
- **论文**：Hans Dobbertin, Antoon Bosselaers, Bart Preneel, *"RIPEMD-160: A Strengthened Version of RIPEMD"*（FSE 1996 / ISO-IEC 10118-3，1996；分类 `1.3-design-hash`；库内 slug `m47-dobbertin1996-ripemd160`）。
- **原始链接**：https://homes.esat.kuleuven.be/~bosselae/ripemd160.html
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`ripemd160`。
- **严格边界**：精确核验 ISO/IEC 10118-3 RIPEMD-160 空消息与 'abc' 官方标准测试向量。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `ripemd160` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Design specification of RIPEMD-160, a 160-bit 80-step dual-line cryptographic hash function standardized in ISO/IEC 10118-3.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_437_m47_ripemd160`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper m47-dobbertin1996-ripemd160`）。
- **实测核心指标**：
  - `ripemd160_empty_ok`: `True`
  - `ripemd160_abc_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **RIPEMD-160 双并行支路差分同步**：RIPEMD-160 左右两条 80 步压缩支路独立运行并在末尾合并，碰撞攻击需同时控制左右支路差分抵消（单支路局部碰撞不足以形成整函数碰撞）。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-dobbertin1996-ripemd160
symagent repro-paper m47-dobbertin1996-ripemd160 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
