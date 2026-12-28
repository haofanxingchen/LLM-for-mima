---
name: paper-zou2012-sm3-preimage
description: "Paper reproduction playbook for Gaoli Wang, Yanzhao Shen (2012, eprint-2012-640) - Preimage and Pseudo-Collision Attacks on Step-Reduced SM3 Hash Function."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SM3, preimage, hash, message-modification, eprint-2012-640]
---

- **严格边界**：核验 SM3 GM/T 0004-2012 官方测试向量并在 10-bit 缩放 Davies-Meyer 结构上运行中间相遇原像恢复；不含 30 步 SM3 2^251 原像。

# 论文复现指南：降轮 SM3 原像与伪碰撞基础（ePrint 2012/640）

## 1. 论文信息与边界声明
- **论文**：Gaoli Wang, Yanzhao Shen, *"Preimage and Pseudo-Collision Attacks on Step-Reduced SM3 Hash Function"*（ePrint 2012/640，2012，库内 slug `eprint-2012-640`，链接 `https://eprint.iacr.org/2012/640`）。
- **复现边界**：SM3 compression trace + step-0 TT1 message word modification (steps 0-15); not full 64-step preimage。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 针对中国商用杂凑标准 SM3，利用其消息扩展 $W'_j = W_j \oplus W_{j+4}$ 与双临时变量 $TT_1, TT_2$ 结构开展降轮 MITM 原像与伪碰撞分析。
2. 前 16 步内可通过消息字直接调控 $TT_1$ 寄存器状态。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `hash_diff.modify_sm3_word(block, step=0, target_tt1=0x13579BDF)` 精确反解 `W[0]` 并验证步骤 0 的 `actual_tt1 == 13579bdf`。
- **实测验证结果**（`symagent repro-paper eprint-2012-640`）：
  - `step`: `0`
  - `actual_tt1`: `13579bdf`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SM3 的 $W'_j = W_j \oplus W_{j+4}$ 使步 $j$ 同时依赖 $W_j$ 与 $W_{j+4}$，修改步 4 时会影响前面依赖 $W_4$ 的步骤，因此步 0 独立修改最干净。
- 本复现限于前 16 步原语验证，不是完整 64 步 SM3 原像攻击。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2012-640
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/hash_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_401_wang2012_sm3_preimage`｜命令：`symagent repro-paper eprint-2012-640`
- **严格边界**：核验 SM3 GM/T 0004-2012 官方测试向量并在 10-bit 缩放 Davies-Meyer 结构上运行中间相遇原像恢复；不含 30 步 SM3 2^251 原像。
- **实测耗时**：`0.003s`
- **实测指标**：
  - `sm3_gmt0004_kat_ok`: `True`
  - `mitm_preimage_verified`: `True`
  - `verified`: `True`
