---
name: paper-katz2020-modern-cryptography
description: "Paper reproduction playbook for Jonathan Katz, Yehuda Lindell (2020, katz2020introduction-modern-cryptography) - Introduction to Modern Cryptography (3rd Edition)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-GCM, 1.3-K, katz2020introduction-modern-cryptography]
---

# 论文复现指南：Introduction to Modern Cryptography (3rd Edition)（2020）

## 1. 论文信息与边界声明
- **论文**：Jonathan Katz, Yehuda Lindell, *"Introduction to Modern Cryptography (3rd Edition)"*（CRC Press，2020；分类 `1.3-K`；库内 slug `katz2020introduction-modern-cryptography`）。
- **原始链接**：https://www.routledge.com/Introduction-to-Modern-Cryptography/Katz-Lindell/p/book/9780815354369
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes, aes-gcm`。
- **严格边界**：对照实证确定性 ECB 破坏 IND-CPA（重复块密文相同）与唯一 Nonce AES-GCM 满足密文不可区分性。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes, aes-gcm` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：现代密码学标准教材，提供可证明安全、伪随机性、CPA/CCA 等安全模型，可作为平台“攻击模型/安全目标”术语的统一参照。
- **知识库审校注记**：老师模块一教材类补充；ISBN 978-0815354369。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_415_katz2020_modern_crypto`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper katz2020introduction-modern-cryptography`）。
- **实测核心指标**：
  - `ecb_deterministic_leaks_equality`: `True`
  - `gcm_unique_nonce_indistinguishable`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **AEAD Nonce 唯一性与 GHASH 域序**：AES-GCM 的 GHASH 采用比特反射的 $\mathrm{GF}(2^{128})$ 乘法，单次 Nonce 重用即导致认证密钥 $H$ 被二次方程求解并实现任意伪造（Forbidden Attack）。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper katz2020introduction-modern-cryptography
symagent repro-paper katz2020introduction-modern-cryptography --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
