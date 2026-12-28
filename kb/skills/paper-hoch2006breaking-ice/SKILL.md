---
name: paper-hoch2006breaking-ice
description: "Paper reproduction playbook for Jonathan J. Hoch, Adi Shamir (2006, hoch2006breaking-ice) - Breaking the ICE - Finding Multicollisions in Iterated Concatenated and Expanded (ICE) Hash Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, MD5, 1.3-J, hoch2006breaking-ice]
---

# 论文复现指南：Breaking the ICE - Finding Multicollisions in Iterated Concatenated and Expanded (ICE) Hash Functions（2006）

## 1. 论文信息与边界声明
- **论文**：Jonathan J. Hoch, Adi Shamir, *"Breaking the ICE - Finding Multicollisions in Iterated Concatenated and Expanded (ICE) Hash Functions"*（FSE 2006 / LNCS 4047，2006；库内 slug `hoch2006breaking-ice`）。
- **原始链接**：https://doi.org/10.1007/11799313_12
- **关联算法**：`sha256`, `md5`｜分类：`1.3-J`。
- **严格边界**：Live Kelsey-Schneier/Hoch-Shamir length-preserving expandable-message second-preimage attack on 16-bit truncated Merkle-Damgard SHA-256.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes Joux multicollisions and Kelsey-Schneier expandable-message constructions to break Iterated, Concatenated, and Expanded (ICE) hash functions in sub-generic complexity.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_hoch2006breaking_ice`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper hoch2006breaking-ice`）。
- **实测核心指标**：
  - `method`: `kelsey-schneier-expandable-second-preimage`
  - `state_bits`: `16`
  - `expandable_k`: `5`
  - `message_blocks`: `41`
  - `link_position_j`: `24`
  - `compression_calls_used`: `4637`
  - `bruteforce_expected_calls`: `65536`
  - `empirical_speedup_factor`: `14.13`
  - `original_digest_hex`: `578a`
  - `second_preimage_digest_hex`: `578a`
  - `length_preserved`: `True`
  - `messages_distinct`: `True`
  - `full_hash_256bit_theoretical_time_log2`: `k*2^128 + 2^(256-k) (for 2^k-block messages)`
  - `verified`: `True`
  - `scope_boundary`: `Live concrete expandable-message second preimage on 16-bit truncated Merkle-Damgard SHA-256 (with length strengthening); proves generic MD structural weakness at scale.`
  - `elapsed_seconds`: `0.0068`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hoch2006breaking-ice
symagent repro-paper hoch2006breaking-ice --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
