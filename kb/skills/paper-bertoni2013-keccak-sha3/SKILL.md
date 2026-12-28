---
name: paper-bertoni2013-keccak-sha3
description: "Paper reproduction playbook for Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche (2013, bertoni2013keccak) - Keccak."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Keccak, SHA-3, sponge, chi, design, EUROCRYPT-2013, bertoni2013keccak]
---

- **严格边界**：核验 FIPS 202 SHA3-256/512 官方向量与 5-bit χ 层二次代数次数（deg=2）。

# 论文复现指南：Keccak / SHA-3 海绵结构设计（EUROCRYPT 2013）

## 1. 论文信息与边界声明
- **论文**：Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche, *"Keccak"*（EUROCRYPT 2013，2013，库内 slug `bertoni2013keccak`，链接 `https://doi.org/10.1007/978-3-642-38348-9_19`）。
- **复现边界**：Keccak-f 5-bit chi S-box exact DDT (DU=8) & nonlinearity (8) + SHA3-256 empty-string KAT verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Keccak 提出海绵结构（Sponge Construction），以 1600-bit 公开置换 `Keccak-f[1600]` 为核心，通过吸收与挤出统一实现哈希、XOF 与认证加密。
2. 非线性层 $\chi$ 是 5-bit 二次映射，代数次数仅 2，但结合强扩散 $\theta/\rho/\pi$ 后在 24 轮内具备极高抗差分/线性/代数能力。

## 3. 平台复现思路与实测结果
- **复现思路**：精确构造 Keccak 5-bit $\chi$ S 盒并验证其差分均匀度 `DU = 8`（最大差分概率 $1/4$）、非线性度 `NL = 8`，并核验 SHA3-256 空串官方 KAT。
- **实测验证结果**（`symagent repro-paper bertoni2013keccak`）：
  - `chi_du`: `8`
  - `chi_nonlinearity`: `8`
  - `sha3_256_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- $\chi$ 代数次数仅 2，因此降轮 Keccak 对立方/代数/零和区分器较为敏感，必须通过足够轮数（24 轮）保障安全余量。
- SHA-3 填充域分离后缀 `01` 与原始 Keccak 填充不同，KAT 对比时需区分 SHA-3 与原版 Keccak。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bertoni2013keccak
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/sha3_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_408_bertoni2013_keccak`｜命令：`symagent repro-paper bertoni2013keccak`
- **严格边界**：核验 FIPS 202 SHA3-256/512 官方向量与 5-bit χ 层二次代数次数（deg=2）。
- **实测耗时**：`0.011s`
- **实测指标**：
  - `sha3_256_ok`: `True`
  - `sha3_512_ok`: `True`
  - `chi5_deg`: `2`
  - `verified`: `True`
