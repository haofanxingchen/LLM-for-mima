---
name: paper-kim2014-lsh-design
description: "Paper reproduction playbook for Dong-Chan Kim, Deukjo Hong, Jung-Keun Lee, Woo-Hwan Kim, Daesung Kwon (2014, m47-kim2014-lsh) - LSH: A New Fast Secure Hash Function Family (Korean Standard KS X 3262)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, LSH, 1.3-standard-hash, m47-kim2014-lsh]
---

# 论文复现指南：LSH: A New Fast Secure Hash Function Family (Korean Standard KS X 3262)（2014）

## 1. 论文信息与边界声明
- **论文**：Dong-Chan Kim, Deukjo Hong, Jung-Keun Lee, Woo-Hwan Kim, Daesung Kwon, *"LSH: A New Fast Secure Hash Function Family (Korean Standard KS X 3262)"*（ICISC 2014 / KS X 3262，2014；分类 `1.3-standard-hash`；库内 slug `m47-kim2014-lsh`）。
- **原始链接**：https://eprint.iacr.org/2014/802
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`lsh`。
- **严格边界**：精确核验韩国国家标准 KS X 3262 LSH-256-256 与 LSH-256-224 官方测试向量。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `lsh` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Design specification of the South Korean national hash function standard LSH-256 and LSH-512.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_446_m47_lsh`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper m47-kim2014-lsh`）。
- **实测核心指标**：
  - `lsh256_256_ksx3262_ok`: `True`
  - `lsh256_224_ksx3262_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **LSH ARX 步函数与模加进位**：LSH-256/512 为韩国标准 ARX 哈希，复现测试向量时须核对小端字解析与 26/28 步循环移位常量表。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-kim2014-lsh
symagent repro-paper m47-kim2014-lsh --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
