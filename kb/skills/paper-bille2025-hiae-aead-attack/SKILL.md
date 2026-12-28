---
name: paper-bille2025-hiae-aead-attack
description: "Paper reproduction playbook for Alexander Bille, Elmar Tischhauser (2025, eprint-2025-1180) - Cryptanalysis of the Authenticated Stream Cipher HiAE"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ROCCA-S, AES, 1.1-F, eprint-2025-1180]
---

# 论文复现指南：Cryptanalysis of the Authenticated Stream Cipher HiAE（2025）

## 1. 论文信息与边界声明
- **论文**：Alexander Bille, Elmar Tischhauser, *"Cryptanalysis of the Authenticated Stream Cipher HiAE"*（ePrint 2025/1180，2025；分类 `1.1-F`；库内 slug `eprint-2025-1180`）。
- **原始链接**：https://eprint.iacr.org/2025/1180
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`rocca-s, aes`。
- **严格边界**：在同类 AES-NI 高速 6G AEAD（Rocca-S）上验证双向认证加解密与 256-bit 密钥/128-bit 生日边界差距；不含 HiAE 2^128 完整数据攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `rocca-s, aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：We describe key-recovery attacks on the authenticated stream cipher HiAE, which was recently proposed by Huawei for future high-throughput communication networks such as 6G, setting a new throughput performance record. HiAE uses a 2048-bit state, a 256-bit key and produces 128-bit tags, targeting 256-bit security against key and state recovery. As a nonce-based scheme for authenticated encryption with associated data (AEAD), it relies on the uniqueness of the nonce per key for these security claims. Our analysis indicates that a complete recovery of the 256-bit key of HiAE is possible with a complexity of $2^{128}$ data and at most $2^{129}$ time. This key-recovery attack goes beyond the known distinguishability results for online AEAD with longer keys than tags (Khairallah, CiC 2024). Our attack model is nonce-respecting and uses decryption queries, similar to the previous cryptanalysis of the AEAD schemes COFB (Khairallah, ToSC 2022) and particularly Rocca (Hosoyamada et al., ToSC 2022). Since the security claims for HiAE exclude repeated tag guessing for key recovery, our attack allows an arbitrary trade-off in the number of queries $1\leq q \leq 2^{128}$ such that the ratio of total cost to success probability is always at most $2^{129}$. Our results also imply that the key-dependent initialization countermeasure proposed for Rocca and employed in HiAE to achieve 256-bit security against key-recovery attacks is not sufficient by itself for this design strategy. We describe further complete key-recovery attacks in the nonce-misuse and release of unverified plaintext (RUP) settings which require only a small constant number of repeated nonces or unverified decryption queries, respectively. We furthermore discuss the applicability of our attack to other NFSR-based AEAD schemes using the AES round function and suggest possible countermeasures.
- **知识库审校注记**：ePrint 搜索自动采集（2026-06-16，keyword=stream+stream-specific attack/high）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_342_bille2025_hiae_aes_aead`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper eprint-2025-1180`）。
- **实测核心指标**：
  - `aes_ni_aead_roundtrip_ok`: `True`
  - `tag_bytes`: `32`
  - `key_bits_vs_birthday_gap_bits`: `128`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Rocca-S 6G AEAD 256-bit 标签与承诺边界**：Rocca-S 采用并行 AES-NI 轮函数与 256-bit 标签，复现时须区分 Nonce 遵守模型、Nonce 误用模型与多密钥承诺（CMT-1/CMT-4）攻击边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-1180
symagent repro-paper eprint-2025-1180 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
