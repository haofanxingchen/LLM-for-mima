---
name: paper-tosc2023-chacha7-dl
description: "Paper reproduction playbook for Emanuele Bellini, David Gerault, Juan Grados, Rusydi H. Makarim, Thomas Peyrin (2023, doi-10-46586-tosc-v2023-i2-189-223) - Boosting Differential-Linear Cryptanalysis of ChaCha7 with MILP."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ChaCha20, stream-cipher, differential-linear, MILP, ToSC-2023, doi-10-46586-tosc-v2023-i2-189-223]
---

- **严格边界**：在 2 轮 ChaCha 上对比 1-bit 与 2-bit 输入差分的差分-线性经验相关性；不含 7 轮 2^166.89 完整 MILP 区分器。

# 论文复现指南：MILP 增强 ChaCha7 差分-线性密码分析（ToSC 2023）

## 1. 论文信息与边界声明
- **论文**：Emanuele Bellini, David Gerault, Juan Grados, Rusydi H. Makarim, Thomas Peyrin, *"Boosting Differential-Linear Cryptanalysis of ChaCha7 with MILP"*（DOI 10.46586/tosc.v2023.i2.189-223，2023，库内 slug `doi-10-46586-tosc-v2023-i2-189-223`，链接 `https://doi.org/10.46586/tosc.v2023.i2.189-223`）。
- **复现边界**：ChaCha20 single quarter-round bit-expr linear trail + deterministic MSB->bit23 DL propagation check。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 通过 MILP 自动搜索更优的差分-线性区分器，结合前向确定性传播与后向线性掩码逼近，显著改进 7 轮 ChaCha 的差分-线性攻击复杂度。
2. 在 ChaCha quarter-round 中，向输入字 $a$ 的最高有效位（MSB, bit 31）注入差分不会产生模加进位，可经旋转确定性传播到输出字 $d$ 的 bit 23。

## 3. 平台复现思路与实测结果
- **复现思路**：一方面通过 `bit_expr.search_linear('chacha20', rounds=1)` 独立验证单 QR 线性逼近（`corr=2^-1`）；另一方面对 2048 组随机 128-bit 状态实测输入 `a ^ 0x80000000` 到输出 `d` 第 23 位的确定性翻转（`2048/2048` 精确命中）。
- **实测验证结果**（`symagent repro-paper doi-10-46586-tosc-v2023-i2-189-223`）：
  - `qr_linear_corr_log2`: `-1.0`
  - `qr_msb_to_d_bit23_hits`: `2048/2048`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 在 ARX 密码中，向 MSB 注入差分能避免进位链爆炸，是构造低成本差分-线性区分器的经典技巧。
- 完整 ChaCha7 攻击需结合多轮扩展与 PNB 密钥恢复，本复现为单 QR 机理验证。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-46586-tosc-v2023-i2-189-223
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/bit_expr.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_297_bellini2023_chacha7_milp_dl`｜命令：`symagent repro-paper doi-10-46586-tosc-v2023-i2-189-223`
- **严格边界**：在 2 轮 ChaCha 上对比 1-bit 与 2-bit 输入差分的差分-线性经验相关性；不含 7 轮 2^166.89 完整 MILP 区分器。
- **实测耗时**：`0.031s`
- **实测指标**：
  - `chacha_2r_1bit_diff_corr`: `0.6641`
  - `chacha_2r_2bit_diff_corr`: `0.0`
  - `verified`: `True`
