---
name: paper-barreto2003-whirlpool-design
description: "Paper reproduction playbook for Paulo S. L. M. Barreto, Vincent Rijmen (2003, m47-barreto2003-whirlpool) - The WHIRLPOOL Hashing Function (ISO/IEC 10118-3 Final Revision)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, WHIRLPOOL, 1.3-design-hash, m47-barreto2003-whirlpool]
---

# 论文复现指南：The WHIRLPOOL Hashing Function (ISO/IEC 10118-3 Final Revision)（2003）

## 1. 论文信息与边界声明
- **论文**：Paulo S. L. M. Barreto, Vincent Rijmen, *"The WHIRLPOOL Hashing Function (ISO/IEC 10118-3 Final Revision)"*（ISO-IEC 10118-3 / NESSIE Portfolio，2003；分类 `1.3-design-hash`；库内 slug `m47-barreto2003-whirlpool`）。
- **原始链接**：https://web.archive.org/web/20171129084214/http://www.larc.usp.br/~pbarreto/WhirlpoolPage.html
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`whirlpool`。
- **严格边界**：精确核验 ISO/IEC 10118-3 Whirlpool 512-bit 哈希官方标准测试向量。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `whirlpool` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Final ISO/IEC 10118-3 specification of the 512-bit Whirlpool hash function over the 10-round block cipher W.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_438_m47_whirlpool`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper m47-barreto2003-whirlpool`）。
- **实测核心指标**：
  - `whirlpool_iso10118_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Whirlpool 8×8 MDS 扩散与 Rebound 自由度**：Whirlpool 使用 512-bit 8×8 字节状态与 MDS 扩散，半自由起始（SFS）压缩碰撞与带标准 IV 的完整哈希碰撞复杂度相差甚远。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-barreto2003-whirlpool
symagent repro-paper m47-barreto2003-whirlpool --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
