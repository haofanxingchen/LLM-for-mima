---
name: paper-pal2025-sbox-negative-milp
description: "Paper reproduction playbook for Debranjan Pal, Anubhab Baksi, Surajit Mandal, Santanu Sarkar (2025, eprint-2025-1925) - Improved Modeling for Substitution Boxes with Negative Samples and Beyond (Extended Version)."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, MILP, S-box, negative-samples, DDT, BCT, eprint-2025-1925]
---

# 论文复现指南：负样本改进 S 盒 MILP 建模（ePrint 2025/1925）

## 1. 论文信息与边界声明
- **论文**：Debranjan Pal, Anubhab Baksi, Surajit Mandal, Santanu Sarkar, *"Improved Modeling for Substitution Boxes with Negative Samples and Beyond (Extended Version)"*（ePrint 2025/1925，2025，库内 slug `eprint-2025-1925`，链接 `https://eprint.iacr.org/2025/1925`）。
- **复现边界**：Exact feasible vs negative-sample transition partition for DDT & BCT on PRESENT/GIFT/SKINNY-4。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 传统 S 盒 MILP 建模对可行点求凸包不等式，随着表维度增大（DDT/LAT/BCT）不等式数量急剧膨胀。
2. 利用不可行点（negative samples，即表项为 0 的转移）作为切割目标，可显著压缩 MILP 约束规模并加速求解。

## 3. 平台复现思路与实测结果
- **复现思路**：对 PRESENT、GIFT、SKINNY-4 精确划分 DDT 与 BCT 的可行转移集与负样本集（零项集合），并全部通过 BCT 四大数学不变量校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-1925`）：
  - `verified`: `True`
  - `present`: DDT 可行 `97` / 负样本 `159`，BCT 可行 `149` / 负样本 `107`
  - `gift`: DDT 可行 `99` / 负样本 `157`，BCT 可行 `154` / 负样本 `102`
  - `skinny4`: DDT 可行 `97` / 负样本 `159`，BCT 可行 `153` / 负样本 `103`

## 4. 复现关键要点与易错陷阱
- 任何简化后的不等式集合必须保证不误删可行点且完整切掉全部负样本，否则会导致求解器漏解或输出幽灵路径。
- DDT 与 BCT 的负样本分布显著不同，不可直接混用约束。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-1925
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/bct_boomerang.py`
