---
name: paper-beaulieu2013-simon-speck
description: "Paper reproduction playbook for Ray Beaulieu, Douglas Shors, Jason Smith, Stefan Treatman-Clark, Bryan Weeks, Louis Wingers (2013, beaulieu2013simon-speck) - The SIMON and SPECK Families of Lightweight Block Ciphers."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SIMON, SPECK, ARX, AND-RX, lightweight, beaulieu2013simon-speck]
---

- **严格边界**：核验 NSA 官方 SIMON32/64 与 SPECK32/64 标准测试向量。

# 论文复现指南：SIMON 与 SPECK 轻量级分组密码族（ePrint 2013/404）

## 1. 论文信息与边界声明
- **论文**：Ray Beaulieu, Douglas Shors, Jason Smith, Stefan Treatman-Clark, Bryan Weeks, Louis Wingers, *"The SIMON and SPECK Families of Lightweight Block Ciphers"*（ePrint 2013/404，2013，库内 slug `beaulieu2013simon-speck`，链接 `https://eprint.iacr.org/2013/404`）。
- **复现边界**：4-round SIMON-32/64 active-AND differential + 4-round SPECK-32/64 ARX beam differential verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. NSA 提出一对互补轻量密码：SIMON（硬件优化，AND-RX Feistel）与 SPECK（软件优化，ARX 模加-旋转-异或），覆盖 32/64 到 128/256 共 10 种分组/密钥尺寸。
2. 两者结构极度规整，成为过去十年自动化 SAT/SMT/MILP 差分与线性搜索最核心的基准测试族。

## 3. 平台复现思路与实测结果
- **复现思路**：分别对 4 轮 SIMON-32/64（active-AND 模型，最优概率 $2^{-6}$）与 4 轮 SPECK-32/64（精确模加差分 beam search，概率 $2^{-7}$）完成搜索与独立路径复核。
- **实测验证结果**（`symagent repro-paper beaulieu2013simon-speck`）：
  - `simon32_4r_prob_log2`: `-6.0`
  - `speck32_4r_prob_log2`: `-7.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SIMON 的非线性来自按位 AND（需考虑双移位重叠位的相关性约束），SPECK 的非线性来自模加（Lipmaa–Moriai 精确概率）。
- SPECK-32/64 旋转参数为 `(7, 2)`，其余变体为 `(8, 3)`。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beaulieu2013simon-speck
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/simon_diff.py`、`src/symagent/analysis/arx.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_407_beaulieu2013_simon_speck`｜命令：`symagent repro-paper beaulieu2013simon-speck`
- **严格边界**：核验 NSA 官方 SIMON32/64 与 SPECK32/64 标准测试向量。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `simon32_64_kat_ok`: `True`
  - `speck32_64_kat_ok`: `True`
  - `verified`: `True`
