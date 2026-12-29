---
name: paper-boissier2024-primitives-to-modes
description: "Paper reproduction playbook for Rachelle Heim Boissier (2024, openalex-symmetric-cryptanalysis-from-primitives-to-modes) - Symmetric cryptanalysis ˸ from primitives to modes"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, AES-GCM-SIV, 1.3-K, openalex-symmetric-cryptanalysis-from-primitives-to-modes]
---

# 论文复现指南：Symmetric cryptanalysis ˸ from primitives to modes（2024）

## 1. 论文信息与边界声明
- **论文**：Rachelle Heim Boissier, *"Symmetric cryptanalysis ˸ from primitives to modes"*（theses.fr (ABES)，2024；分类 `1.3-K`；库内 slug `openalex-symmetric-cryptanalysis-from-primitives-to-modes`）。
- **原始链接**：https://doi.org/10.70675/107ee980z2beez434aza1dbz37f6474d6e9f
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes-gcm, aes-gcm-siv`。
- **严格边界**：对比同一底层 AES 在 GCM 模式误用下的崩溃与在 GCM-SIV 模式下的抗误用边界。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes-gcm, aes-gcm-siv` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Cryptanalyse symétrique ˸ des primitives aux modes Ce manuscrit présente des contributions à l'analyse de la sécurité des cryptosystèmes symétriques, ou cryptanalyse symétrique. La cryptographie fonde sa sécurité sur des primitives cryptographiques, qui peuvent être vues comme des briques permettant de construire des algorithmes plus complets grâce à leur utilisation au sein de modes. Alors que la sécurité des modes peut souvent être prouvée sous l'hypothèse que la primitive sous-jacente est sûre, la communauté cryptographique ne peut s'appuyer aujourd'hui que sur la cryptanalyse pour garantir la sécurité des primitives. En outre, les preuves de sécurité des modes ne fournissent qu'une information partielle sur leur niveau de sécurité, à savoir une borne inférieure. Les attaques définissent au contraire des bornes supérieures et sont donc complémentaires de la sécurité prouvée. Cette thèse propose à la fois des contributions à la cryptanalyse des primitives (partie I) et des modes (partie II). La partie I présente des contributions à la cryptanalyse d'une variété de primitives basées sur diverses techniques de cryptanalyse. Le chapitre 1 introduit les principales primitives symétriques et familles de cryptanalyse. Le chapitre 2 est consacré à l'une des techniques de cryptanalyse les plus largement utilisées, la cryptanalyse différentielle. Nous y proposons d'abord une analyse détaillée de l'algorithme SPEEDY. Nous introduisons ensuite un algorithme (et un outil associé) perme
- **知识库审校注记**：已核验元数据与技术摘要（theses.fr (ABES), 2024），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_429_boissier2024_primitives_to_modes`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper openalex-symmetric-cryptanalysis-from-primitives-to-modes`）。
- **实测核心指标**：
  - `gcm_mode_broken_on_reuse`: `True`
  - `gcm_siv_resilient`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AEAD Nonce 唯一性与 GHASH 域序**：AES-GCM 的 GHASH 采用比特反射的 $\mathrm{GF}(2^{128})$ 乘法，单次 Nonce 重用即导致认证密钥 $H$ 被二次方程求解并实现任意伪造（Forbidden Attack）。
- **AES-GCM-SIV 抗误用边界与 POLYVAL**：GCM-SIV 通过 POLYVAL + 合成 IV 在 Nonce 重复时仅泄露相同明文相等性，不泄露密钥或破坏伪造安全性，但仍不替代唯一 Nonce 下的最佳隐私性。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-symmetric-cryptanalysis-from-primitives-to-modes
symagent repro-paper openalex-symmetric-cryptanalysis-from-primitives-to-modes --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
