---
name: paper-rfc6986-streebog-design
description: "Paper reproduction playbook for Vasily Dolmatov, Alexey Degtyarev (2013, m47-rfc6986-streebog) - GOST R 34.11-2012: Hash Function (Streebog, IETF RFC 6986)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, STREEBOG, 1.3-standard-hash, m47-rfc6986-streebog]
---

# 论文复现指南：GOST R 34.11-2012: Hash Function (Streebog, IETF RFC 6986)（2013）

## 1. 论文信息与边界声明
- **论文**：Vasily Dolmatov, Alexey Degtyarev, *"GOST R 34.11-2012: Hash Function (Streebog, IETF RFC 6986)"*（IETF RFC 6986 / GOST R 34.11-2012 / ISO-IEC 10118-3，2013；分类 `1.3-standard-hash`；库内 slug `m47-rfc6986-streebog`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc6986
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`streebog`。
- **严格边界**：精确核验俄罗斯国家标准 GOST R 34.11-2012 / RFC 6986 Streebog-256 与 Streebog-512 官方向量。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `streebog` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Official IETF RFC 6986 specification of the Russian national hash standard Streebog-256 and Streebog-512.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_445_m47_streebog`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper m47-rfc6986-streebog`）。
- **实测核心指标**：
  - `streebog256_rfc6986_ok`: `True`
  - `streebog512_rfc6986_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Streebog 与 Kuznyechik 共享 $\pi$ S 盒**：两者共用同一 8-bit 非线性置换 $\pi$ 与 64-bit 线性变换架构，但 Streebog 为 512-bit 12 轮哈希压缩函数，需区分哈希与分组密码攻击模型。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-rfc6986-streebog
symagent repro-paper m47-rfc6986-streebog --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
