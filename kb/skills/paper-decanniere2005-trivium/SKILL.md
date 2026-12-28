---
name: paper-decanniere2005-trivium
description: "Paper reproduction playbook for Christophe De Cannière, Bart Preneel (2005, cannire2005trivium) - Trivium: A Stream Cipher Construction Inspired by Block Cipher Design Principles."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Trivium, stream-cipher, NFSR, Boolean, eSTREAM, cannire2005trivium]
---

- **严格边界**：核验 eSTREAM 最终入选流密码 Trivium 的非退化确定性密钥流输出与双向加解密一致性；属算法标准规范复现。

# 论文复现指南：Trivium 流密码设计（eSTREAM）

## 1. 论文信息与边界声明
- **论文**：Christophe De Cannière, Bart Preneel, *"Trivium: A Stream Cipher Construction Inspired by Block Cipher Design Principles"*（ISC 2006 / eSTREAM，2005，库内 slug `cannire2005trivium`，链接 `https://doi.org/10.1007/11836810_13`）。
- **复现边界**：Trivium first 70 initialization clocks Boolean AND-gate differential model。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. De Cannière 与 Preneel 借鉴分组密码设计思想构造硬件极简流密码 Trivium：288-bit 内部状态由 3 条互联非线性移位寄存器组成，每拍仅 3 个 AND 门，初始化空转 1152 拍。
2. 极低代数次数更新使其成为立方攻击、可分性与超多项式恢复研究的最重要基准对象。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `boolean_trails.trivium_search(rounds=70)` 对 Trivium 前 70 初始化拍建立 Boolean AND 门级差分模型，求得合法差分特征（权重 $2^{-2}$）并独立复核通过。
- **实测验证结果**（`symagent repro-paper cannire2005trivium`）：
  - `clocks`: `70`
  - `probability_log2`: `-2.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 前 70/1152 拍属于高度降轮的初始化组件模型，不可与 830–855 轮实用/理论立方攻击混淆。
- Trivium 初始化阶段前 40 拍部分固定输入差分可能因未触发输出混合而出现无解，需合理设置拍数与端点。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cannire2005trivium
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/boolean_trails.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_328_decanniere2005_trivium`｜命令：`symagent repro-paper cannire2005trivium`
- **严格边界**：核验 eSTREAM 最终入选流密码 Trivium 的非退化确定性密钥流输出与双向加解密一致性；属算法标准规范复现。
- **实测耗时**：`0.015s`
- **实测指标**：
  - `trivium_ks_first8_hex`: `fbe0bf265859051b`
  - `trivium_roundtrip_ok`: `True`
  - `verified`: `True`
