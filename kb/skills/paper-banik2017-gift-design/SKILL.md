---
name: paper-banik2017-gift-design
description: "Paper reproduction playbook for Subhadeep Banik, Sumit Kumar Pandey, Thomas Peyrin, Yu Sasaki, Siang Meng Sim, Yosuke Todo (2017, banik2017gift) - GIFT: A Small Present."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GIFT, lightweight, SPN, design, CHES-2017, banik2017gift]
---

- **严格边界**：核验 GIFT-64/128 官方测试向量与硬件友好 4-bit S 盒精确指标（DU=6、NL=4、deg=3）。

# 论文复现指南：GIFT 轻量级分组密码设计（CHES 2017）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, Sumit Kumar Pandey, Thomas Peyrin, Yu Sasaki, Siang Meng Sim, Yosuke Todo, *"GIFT: A Small Present"*（CHES 2017，2017，库内 slug `banik2017gift`，链接 `https://eprint.iacr.org/2017/622`）。
- **复现边界**：GIFT-64 official all-zero KAT + 2-round optimal differential verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. GIFT 在继承 PRESENT 极简硬件架构的基础上，修正了 PRESENT 的线性壳聚集与密钥编排弱点，引入 BOGI（Bad Output goes to Good Input）设计策略与更轻量的 4-bit S 盒。
2. GIFT-64 采用 28 轮、128-bit 密钥，每轮仅向一半状态比特加轮密钥，进一步压缩硬件面积。

## 3. 平台复现思路与实测结果
- **复现思路**：核验 GIFT-64 官方全零 KAT（密文 `f62bc3ef34f775ac`）并运行 `gift_diff.search(2)` 验证 2 轮精确最优差分特征与独立复核。
- **实测验证结果**（`symagent repro-paper banik2017gift`）：
  - `kat_ok`: `True`
  - `diff_2r_prob_log2`: `-3.415037`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- GIFT S 盒差分均匀度为 6（高于 PRESENT 的 4），靠 BOGI 置换阻止高概率路径跨轮串联。
- GIFT 密钥注入仅作用于每个半字节的特定 2 比特（加上轮常数），实现时须与官方位序严格对齐。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper banik2017gift
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/ciphers/gift.py`、`src/symagent/analysis/gift_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_411_banik2017_gift`｜命令：`symagent repro-paper banik2017gift`
- **严格边界**：核验 GIFT-64/128 官方测试向量与硬件友好 4-bit S 盒精确指标（DU=6、NL=4、deg=3）。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `gift64_128_kat_ok`: `True`
  - `gift_sbox_du`: `6`
  - `gift_sbox_nl`: `4.0`
  - `gift_sbox_deg`: `3`
  - `verified`: `True`
