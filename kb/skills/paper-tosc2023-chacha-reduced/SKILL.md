---
name: paper-tosc2023-chacha-reduced
description: "Paper reproduction playbook for Sabyasachi Dey, Hirendra Kumar Garai, Subhamoy Maitra (2023, doi-10-46586-tosc-v2023-i1-89-110) - Cryptanalysis of Reduced Round ChaCha – New Attack & Deeper Analysis."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ChaCha20, stream-cipher, ARX, differential, ToSC-2023, doi-10-46586-tosc-v2023-i1-89-110]
---

- **严格边界**：核验 ChaCha20 密钥流生成并在 2 轮 ChaCha 上实测 512 组 fresh-key 单比特 Nonce 差分输出 MSB 强偏差；非 6 轮 2^99.48 完整密钥恢复。

# 论文复现指南：降轮 ChaCha 密码分析与四分之一轮差分（ToSC 2023）

## 1. 论文信息与边界声明
- **论文**：Sabyasachi Dey, Hirendra Kumar Garai, Subhamoy Maitra, *"Cryptanalysis of Reduced Round ChaCha – New Attack & Deeper Analysis"*（DOI 10.46586/tosc.v2023.i1.89-110，2023，库内 slug `doi-10-46586-tosc-v2023-i1-89-110`，链接 `https://doi.org/10.46586/tosc.v2023.i1.89-110`）。
- **复现边界**：ChaCha20 single quarter-round exact modular-addition differential trail + keystream check。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 针对降轮 ChaCha（6/7 轮），利用单轮/多轮差分特征与概率中性比特（PNB, Probabilistic Neutral Bits）大幅降低密钥恢复复杂度。
2. 其基本非线性单元是 ARX 四分之一轮（Quarter Round：4 次 32-bit 模加 + 4 次 XOR + 4 次循环移位 16/12/8/7）。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `stream_qr.search('chacha20')` 在 ChaCha20 单次 quarter-round 上搜索精确模加差分特征（权重 $2^{-4}$）并经 `stream_qr.verify_trail` 独立复核，同时校验 `ChaCha20Cipher` 密钥流。
- **实测验证结果**（`symagent repro-paper doi-10-46586-tosc-v2023-i1-89-110`）：
  - `qr_prob_log2`: `-4.0`
  - `keystream_sample_hex`: `76b8e0ada0f13d90`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 单次 quarter-round 属 component 级验证，不代表完整 20 轮 ChaCha20 可被区分。
- ChaCha20 模加差分必须用 Lipmaa–Moriai 精确概率计算，不可用 XOR 近似替代。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-46586-tosc-v2023-i1-89-110
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/stream_qr.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_256_dey2023_chacha_reduced`｜命令：`symagent repro-paper doi-10-46586-tosc-v2023-i1-89-110`
- **严格边界**：核验 ChaCha20 密钥流生成并在 2 轮 ChaCha 上实测 512 组 fresh-key 单比特 Nonce 差分输出 MSB 强偏差；非 6 轮 2^99.48 完整密钥恢复。
- **实测耗时**：`0.016s`
- **实测指标**：
  - `chacha20_ks_ok`: `True`
  - `chacha_2r_msb_bias`: `0.1543`
  - `z_score`: `6.98`
  - `trials`: `512`
  - `verified`: `True`
