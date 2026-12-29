---
name: paper-leurent2024-beyond-primitives
description: "Paper reproduction playbook for Gaëtan Leurent (2024, openalex-symmetric-cryptanalysis-beyond-primitives) - Symmetric Cryptanalysis Beyond Primitives"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, POLY1305, 1.3-K, openalex-symmetric-cryptanalysis-beyond-primitives]
---

# 论文复现指南：Symmetric Cryptanalysis Beyond Primitives（2024）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Leurent, *"Symmetric Cryptanalysis Beyond Primitives"*（Sorbonne Université / Inria HDR Thesis (HAL tel-04406617)，2024；分类 `1.3-K`；库内 slug `openalex-symmetric-cryptanalysis-beyond-primitives`）。
- **原始链接**：https://openalex.org/W4392497802
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes-gcm, poly1305`。
- **严格边界**：实证超越底层原语安全性的模式级攻击：AES-GCM Nonce 重用禁止攻击与 Poly1305 Nonce 重用密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes-gcm, poly1305` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Habilitation thesis by Gaëtan Leurent investigating symmetric cryptanalysis beyond isolated primitives, spanning chosen-prefix hash collisions, TLS/AEAD mode attacks (GCM/CBC/OCB), quantum symmetric security, and leakage-resilient constructions.
- **知识库审校注记**：已核验元数据与技术摘要（Sorbonne Université / Inria HDR Thesis (HAL tel-04406617), 2024），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_428_leurent2024_beyond_primitives`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper openalex-symmetric-cryptanalysis-beyond-primitives`）。
- **实测核心指标**：
  - `aes_gcm_forbidden_ok`: `True`
  - `poly1305_nonce_reuse_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AEAD Nonce 唯一性与 GHASH 域序**：AES-GCM 的 GHASH 采用比特反射的 $\mathrm{GF}(2^{128})$ 乘法，单次 Nonce 重用即导致认证密钥 $H$ 被二次方程求解并实现任意伪造（Forbidden Attack）。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-symmetric-cryptanalysis-beyond-primitives
symagent repro-paper openalex-symmetric-cryptanalysis-beyond-primitives --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
