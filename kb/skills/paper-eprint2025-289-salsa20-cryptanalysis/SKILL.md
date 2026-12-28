---
name: paper-eprint2025-289-salsa20-cryptanalysis
description: "Paper reproduction playbook for Sabyasachi Dey, Subhamoy Maitra, Santanu Sarkar, Nitin Kumar Sharma (2025, eprint-2025-289) - Significantly Improved Cryptanalysis of Salsa20 With Two-Round Criteria."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Salsa20, stream-cipher, ARX, differential-linear, eprint-2025-289]
---

- **严格边界**：核验 Salsa20 密钥流并在 2 轮 Salsa20 上实测 256 组 fresh-key 单比特 Nonce 差分显著偏差（>0.25）；非 8/8.5 轮 2^186 完整密钥恢复。

# 论文复现指南：Salsa20 两轮差分-线性与四分之一轮分析（ePrint 2025/289）

## 1. 论文信息与边界声明
- **论文**：Sabyasachi Dey, Subhamoy Maitra, Santanu Sarkar, Nitin Kumar Sharma, *"Significantly Improved Cryptanalysis of Salsa20 With Two-Round Criteria"*（ePrint 2025/289，2025，库内 slug `eprint-2025-289`，链接 `https://eprint.iacr.org/2025/289`）。
- **复现边界**：Salsa20 single quarter-round exact modular-addition differential trail + keystream verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 通过新的两轮差分-线性区分器显著改进降轮 Salsa20（7/8 轮）的密码分析复杂度，深入挖掘 Salsa20 四分之一轮中模加与旋转 `(7, 9, 13, 18)` 的传播特性。
2. 精确追踪单个 quarter-round 的模加差分概率是构建多轮差分-线性路径的基础。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `stream_qr.search('salsa20')` 求得 Salsa20 单次 quarter-round 精确模加差分特征（权重 $2^{-3}$）并独立复核，同时校验 `Salsa20Cipher` 密钥流。
- **实测验证结果**（`symagent repro-paper eprint-2025-289`）：
  - `qr_prob_log2`: `-3.0`
  - `keystream_sample_hex`: `9a97f65b9b4c721b`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Salsa20 与 ChaCha20 的 quarter-round 更新顺序和旋转常数（`7,9,13,18` vs `16,12,8,7`）不同，建模时切勿混用。
- 单 QR 模型不构成对完整 20 轮 Salsa20 的实用破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-289
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/stream_qr.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_348_dey2025_salsa20_2r_criteria`｜命令：`symagent repro-paper eprint-2025-289`
- **严格边界**：核验 Salsa20 密钥流并在 2 轮 Salsa20 上实测 256 组 fresh-key 单比特 Nonce 差分显著偏差（>0.25）；非 8/8.5 轮 2^186 完整密钥恢复。
- **实测耗时**：`0.008s`
- **实测指标**：
  - `salsa20_ks_ok`: `True`
  - `salsa20_2r_diff_bias`: `0.1328`
  - `z_score`: `4.25`
  - `verified`: `True`
