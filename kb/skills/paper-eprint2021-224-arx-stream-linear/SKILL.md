---
name: paper-eprint2021-224-arx-stream-linear
description: "Paper reproduction playbook for Murilo Coutinho, Tertuliano C. Souza Neto (2021, eprint-2021-224) - Improved Linear Approximations to ARX Ciphers and Attacks Against ChaCha."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Salsa20, ChaCha20, stream-cipher, ARX, linear, eprint-2021-224]
---

- **严格边界**：在 2/3 轮 ChaCha 上实测 fresh-key 差分-线性输出位相关性并核验 ARX 线性传播特性；不含 7 轮完整 ChaCha 密钥恢复。

# 论文复现指南：ARX 流密码改进线性逼近：Salsa20 与 ChaCha（ePrint 2021/224）

## 1. 论文信息与边界声明
- **论文**：Murilo Coutinho, Tertuliano C. Souza Neto, *"Improved Linear Approximations to ARX Ciphers and Attacks Against ChaCha"*（ePrint 2021/224，2021，库内 slug `eprint-2021-224`，链接 `https://eprint.iacr.org/2021/224`）。
- **复现边界**：Salsa20 & ChaCha20 single quarter-round bit-expr CP-SAT linear approximation verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 改进面向 ARX 模加的线性逼近构造，并将其直接应用于 Salsa20 与 ChaCha 的多轮线性/差分-线性区分器搜索。
2. 自动化位表达式建模可同时覆盖 Salsa20 与 ChaCha20 的模加线性进位约束。

## 3. 平台复现思路与实测结果
- **复现思路**：使用 `bit_expr.search_linear` 分别对 Salsa20 与 ChaCha20 单次 quarter-round 符号执行抽图并编译为 CP-SAT 线性模型，两者均独立复核通过。
- **实测验证结果**（`symagent repro-paper eprint-2021-224`）：
  - `salsa20_qr_corr_log2`: `-1.0`
  - `chacha20_qr_corr_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 符号执行抽取的 DAG 必须先经随机样本逐位等价校验，确保与参考流密码实现完全一致。
- 单 QR 线性特征仅作 component 级验证。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2021-224
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/bit_expr.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_296_coutinho2021_chacha_dl`｜命令：`symagent repro-paper eprint-2021-224`
- **严格边界**：在 2/3 轮 ChaCha 上实测 fresh-key 差分-线性输出位相关性并核验 ARX 线性传播特性；不含 7 轮完整 ChaCha 密钥恢复。
- **实测耗时**：`0.049s`
- **实测指标**：
  - `chacha_2r_dl_corr`: `0.3125`
  - `chacha_2r_z_score`: `5.0`
  - `chacha_3r_sample_corr`: `0.0684`
  - `verified`: `True`
