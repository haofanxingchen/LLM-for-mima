---
name: paper-paar2010-understanding-crypto
description: "Paper reproduction playbook for Christof Paar, Jan Pelzl (2010, paar2010understanding-cryptography) - Understanding Cryptography: A Textbook for Students and Practitioners"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, DES, SHA256, 1.3-K, paar2010understanding-cryptography]
---

# 论文复现指南：Understanding Cryptography: A Textbook for Students and Practitioners（2010）

## 1. 论文信息与边界声明
- **论文**：Christof Paar, Jan Pelzl, *"Understanding Cryptography: A Textbook for Students and Practitioners"*（Springer，2010；分类 `1.3-K`；库内 slug `paar2010understanding-cryptography`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-04101-3
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes, des, sha256`。
- **严格边界**：跨 AES-128、DES、SHA-256 核验经典教材标准测试向量；属教材基准验证。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes, des, sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：面向工程读者的密码学教材，覆盖 AES/DES/RSA/ECC/Hash 等，适合作为平台算法档案与教学材料的背景参考。
- **知识库审校注记**：老师模块一教材类补充；DOI 指向 Springer 教材。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_405_paar2010_textbook`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper paar2010understanding-cryptography`）。
- **实测核心指标**：
  - `aes_ok`: `True`
  - `des_ok`: `True`
  - `sha256_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **DES 6→4 S 盒位序陷阱**：必须按外侧 2 比特定行 `((x>>4)&2)|(x&1)`、中间 4 比特定列 `(x>>1)&0xF` 查表，直接按 0..63 线性下标会导致 DDT/LAT 完全错误。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper paar2010understanding-cryptography
symagent repro-paper paar2010understanding-cryptography --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
