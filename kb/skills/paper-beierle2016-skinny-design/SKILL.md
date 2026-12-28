---
name: paper-beierle2016-skinny-design
description: "Paper reproduction playbook for Christof Beierle, Jérémy Jean, Stefan Kölbl, Gregor Leander, Amir Moradi, Thomas Peyrin, Yu Sasaki, Pascal Sasdrich, Siang Meng Sim (2016, beierle2016skinny) - The SKINNY Family of Block Ciphers and Its Low-Latency Variant MANTIS."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SKINNY, tweakable, SPN, design, CRYPTO-2016, beierle2016skinny]
---

- **严格边界**：核验 SKINNY-64/128 与 SKINNY-64/192 官方测试向量及 4-bit S 盒 DU=4。

# 论文复现指南：SKINNY 可调分组密码族设计（CRYPTO 2016）

## 1. 论文信息与边界声明
- **论文**：Christof Beierle, Jérémy Jean, Stefan Kölbl, Gregor Leander, Amir Moradi, Thomas Peyrin, Yu Sasaki, Pascal Sasdrich, Siang Meng Sim, *"The SKINNY Family of Block Ciphers and Its Low-Latency Variant MANTIS"*（CRYPTO 2016，2016，库内 slug `beierle2016skinny`，链接 `https://doi.org/10.1007/978-3-662-53008-5_5`）。
- **复现边界**：SKINNY-64 2-round differential trail + 4-round impossible differential certification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. SKINNY 是面向轻量级硬件的可调分组密码（TBC），采用极简非 MDS 稀疏 MixColumns 矩阵与高迭代轻量 S 盒，通过增加轮数换取更低单轮面积与高安全性。
2. 其 TWEAKEY 调度把密钥与 tweak 统一为线性置换 + LFSR，便于自动化安全评估。

## 3. 平台复现思路与实测结果
- **复现思路**：在 SKINNY-64 上同时运行通用 SPN 2 轮最优差分搜索与 4 轮不可能差分自动认证（`impossible.auto_search('skinny', 4)`），两项均独立复核通过。
- **实测验证结果**（`symagent repro-paper beierle2016skinny`）：
  - `diff_2r_prob_log2`: `-4.0`
  - `impossible_4r_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SKINNY 的 MixColumns 不是 MDS 矩阵（分支数小于 5），不能套用 AES 的分支数 5 宽轨迹公式。
- 单密钥与相关 tweakey 模型下的安全边界差异极大，报告必须注明攻击模型。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beierle2016skinny
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/spn_ciphers.py`、`src/symagent/analysis/impossible.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_410_beierle2016_skinny`｜命令：`symagent repro-paper beierle2016skinny`
- **严格边界**：核验 SKINNY-64/128 与 SKINNY-64/192 官方测试向量及 4-bit S 盒 DU=4。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `skinny64_128_ok`: `True`
  - `skinny64_192_ok`: `True`
  - `sbox4_du`: `4`
  - `verified`: `True`
