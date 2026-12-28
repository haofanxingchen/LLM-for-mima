---
name: paper-photon2018-zerosum
description: "Paper reproduction playbook for Qingju Wang, Lorenzo Grassi, Christian Rechberger (2018, doi-10-1007-978-3-319-76953-0-15) - Zero-Sum Partitions of PHOTON Permutations."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PHOTON, permutation, MDS, hash, lightweight, doi-10-1007-978-3-319-76953-0-15]
---

- **严格边界**：核验 PHOTON-128/16/16 摘要、PRESENT/PHOTON S 盒正逆向代数次数（均=3）及 2 轮海绵零和划分验证；不含完整 12 轮 PHOTON 零和集合构造。

# 论文复现指南：PHOTON 轻量级哈希置换分析（2018）

## 1. 论文信息与边界声明
- **论文**：Qingju Wang, Lorenzo Grassi, Christian Rechberger, *"Zero-Sum Partitions of PHOTON Permutations"*（CT-RSA 2018 / LNCS 10808，2018，库内 slug `doi-10-1007-978-3-319-76953-0-15`，链接 `https://doi.org/10.1007/978-3-319-76953-0-15`）。
- **复现边界**：PHOTON-144 1-round 4-bit S-box + MDS linear layer differential trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. PHOTON 是面向 RFID 等极受限硬件的海绵哈希家族，内部采用 AES-like 4-bit S 盒（PRESENT S 盒）+ 串行 LFSR 构造的 MDS 扩散矩阵。
2. 对其置换的零和划分与差分分析依赖精确刻画 4-bit S 盒与 $\mathrm{GF}(2^4)$ MDS 矩阵的线性关系。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `photon_trail.search(1)` 在 144-bit PHOTON 置换（36 个 4-bit S 盒 + ShiftRows + MDS）上验证 1 轮精确差分特征与独立复核。
- **实测验证结果**（`symagent repro-paper doi-10-1007-978-3-319-76953-0-15`）：
  - `diff_1r_prob_log2`: `-2.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- PHOTON 的 MDS 矩阵定义在特定不可约多项式 $\mathrm{GF}(2^4)$ 上，构建比特级 GF(2) 矩阵前必须先与参考实现做线性性测试。
- 1 轮差分验证属于组件/降轮验证，不是完整 12 轮 PHOTON 碰撞。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-1007-978-3-319-76953-0-15
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/photon_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_316_wang2018_photon_zerosum`｜命令：`symagent repro-paper doi-10-1007-978-3-319-76953-0-15`
- **严格边界**：核验 PHOTON-128/16/16 摘要、PRESENT/PHOTON S 盒正逆向代数次数（均=3）及 2 轮海绵零和划分验证；不含完整 12 轮 PHOTON 零和集合构造。
- **实测耗时**：`0.03s`
- **实测指标**：
  - `photon_digest_len_bytes`: `16`
  - `photon_sbox_fwd_deg`: `3`
  - `photon_sbox_inv_deg`: `3`
  - `sponge_zerosum_verified`: `True`
  - `verified`: `True`
