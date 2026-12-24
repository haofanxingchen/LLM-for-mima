---
name: paper-arx2023-sat-boomerang
description: "Paper reproduction playbook for Dachao Wang, Baocang Wang, Siwei Sun (2023, doi-10-46586-tosc-v2023-i1-152-191) - SAT-aided Automatic Search of Boomerang Distinguishers for ARX Ciphers."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ARX, LEA, SPARX, boomerang, differential, ToSC-2023]
---

# 论文复现指南：ARX 分组密码（LEA 与 SPARX）自动化差分搜索（ToSC 2023）

## 1. 论文信息与边界声明
- **论文**：Dachao Wang, Baocang Wang, Siwei Sun, *"SAT-aided Automatic Search of Boomerang Distinguishers for ARX Ciphers"*（DOI 10.46586/tosc.v2023.i1.152-191，2023，库内 slug `doi-10-46586-tosc-v2023-i1-152-191`，链接 `https://doi.org/10.46586/tosc.v2023.i1.152-191`）。
- **复现边界**：3-round LEA-128 & 3-round SPARX ARX exact modular-addition differential verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 针对 LEA、SPARX 等现代 ARX 分组密码，利用 SAT/精确模加差分概率自动化搜索上下差分路径并拼接回旋镖区分器。
2. LEA 采用 4×32-bit 字的 3 次并行模加，SPARX 采用 16-bit ARX-box（SPECKEY）+ 线性层 $L_2/L_4$。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `arx_ciphers.search_lea(3)` 与 `arx_ciphers.search_sparx(3)` 分别完成 3 轮 LEA-128 与 3 轮 SPARX 的精确模加差分搜索与独立逐轮概率复核。
- **实测验证结果**（`symagent paper-repro --paper doi-10-46586-tosc-v2023-i1-152-191`）：
  - `lea_3r_diff_log2`: `-7.0`
  - `sparx_3r_diff_log2`: `-11.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SPARX 在每 3/4 轮插入一次线性层 $L$（step 结构），轮边界与线性层触发周期须严格对齐。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-46586-tosc-v2023-i1-152-191
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/arx_ciphers.py`
