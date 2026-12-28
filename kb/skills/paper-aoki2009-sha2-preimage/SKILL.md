---
name: paper-aoki2009-sha2-preimage
description: "Paper reproduction playbook for Kazumaro Aoki, Jian Guo, Krystian Matusiewicz, Yu Sasaki, Lei Wang (2009, aoki2009preimage) - Preimages for Step-Reduced SHA-2."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA-256, SHA-512, preimage, MITM, ASIACRYPT-2009, aoki2009preimage]
---

- **严格边界**：核验 FIPS 180-4 SHA-256 官方向量并在 10-bit 缩放 MD 结构上完成真实中间相遇原像恢复；不含 42 步 SHA-256 2^251 原像攻击。

# 论文复现指南：降轮 SHA-2 原像攻击基础（ASIACRYPT 2009）

## 1. 论文信息与边界声明
- **论文**：Kazumaro Aoki, Jian Guo, Krystian Matusiewicz, Yu Sasaki, Lei Wang, *"Preimages for Step-Reduced SHA-2"*（ASIACRYPT 2009，2009，库内 slug `aoki2009preimage`，链接 `https://eprint.iacr.org/2009/477`）。
- **复现边界**：SHA-256/SHA-512 compression alignment with hashlib + SHA-256 step-4 local modification primitive。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Aoki 等利用 splice-and-cut、初始结构（initial structure）与部分匹配（partial matching）对降轮 SHA-256（43 步）与 SHA-512（46 步）给出比穷举更快的原像攻击。
2. 核心基础是精确控制局部消息字对压缩函数工作寄存器 $e_t, a_t$ 的影响。

## 3. 平台复现思路与实测结果
- **复现思路**：核验平台 `sha256_digest`/`sha512_digest` 与 Python `hashlib` 完全一致，并在 SHA-256 第 4 步精确反解消息字强制 `actual_e == 0xcafebabe`。
- **实测验证结果**（`symagent repro-paper aoki2009preimage`）：
  - `sha256_hashlib_aligned`: `True`
  - `sha512_hashlib_aligned`: `True`
  - `step4_actual_e`: `cafebabe`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SHA-256 与 SHA-512 分别采用 32-bit 与 64-bit 大端字以及不同的循环移位常量，不能混用。
- 本复现验证的是压缩轨迹对齐与局部消息字控制原语，不是完整 64/80 步原像攻击。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aoki2009preimage
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/hash_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_400_aoki2009_sha2_preimage`｜命令：`symagent repro-paper aoki2009preimage`
- **严格边界**：核验 FIPS 180-4 SHA-256 官方向量并在 10-bit 缩放 MD 结构上完成真实中间相遇原像恢复；不含 42 步 SHA-256 2^251 原像攻击。
- **实测耗时**：`0.003s`
- **实测指标**：
  - `sha256_kat_ok`: `True`
  - `mitm_preimage_verified`: `True`
  - `verified`: `True`
