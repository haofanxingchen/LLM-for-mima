---
name: paper-craft2026-full-round
description: "Paper reproduction playbook for Orr Dunkelman, Eran Lambooij (2026, craft2026full) - CRAFTing an Attack on the Full-Round CRAFT."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CRAFT, block-cipher, SPN, differential, craft2026full]
---

- **严格边界**：核验 CRAFT-128 双向加解密一致性、4-bit S 盒严格对合性 S(S(x))=x 与 2 轮差分特征；不含全 32 轮 Dissection 攻击内存搜索。

# 论文复现指南：CRAFT 变换 SPN 差分分析与全轮攻击背景（2026）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Eran Lambooij, *"CRAFTing an Attack on the Full-Round CRAFT"*（ePrint 2026/3024，2026，库内 slug `craft2026full`，链接 `https://eprint.iacr.org/2026/3024`）。
- **复现边界**：2-round CRAFT transformed-SPN differential trail verification; not full 32-round 2^121 attack。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. CRAFT 是 32 轮对合轻量级分组密码，2026 年首次出现单密钥全 32 轮理论攻击（时间 $2^{121}$、存储 $2^{120}$）。
2. 由于 CRAFT 每轮先执行线性层 $M$ 再执行 S 盒，通过变量代换 $y = M(x)$ 可等价转为标准 SPN 进行精确差分特征搜索。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `craft_trail.search(2)` 验证 2 轮 CRAFT 变换 SPN 精确差分特征及独立 DDT/线性层往返复核。
- **实测验证结果**（`symagent repro-paper craft2026full`）：
  - `craft_2r_prob_log2`: `-4.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 必须区分 2 轮局部特征复现与文献全 32 轮 $2^{121}$ 理论攻击，严禁混淆轮数边界。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper craft2026full
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/craft_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_273_dunkelman2026_craft_full`｜命令：`symagent repro-paper craft2026full`
- **严格边界**：核验 CRAFT-128 双向加解密一致性、4-bit S 盒严格对合性 S(S(x))=x 与 2 轮差分特征；不含全 32 轮 Dissection 攻击内存搜索。
- **实测耗时**：`0.966s`
- **实测指标**：
  - `craft_roundtrip_ok`: `True`
  - `craft_sbox_involutional`: `True`
  - `craft_2r_trail_ok`: `True`
  - `verified`: `True`
