---
name: paper-eprint2024-1908-skinny-impossible
description: "Paper reproduction playbook for Ling Song, Qinggan Fu, Qianqian Yang, Yin Lv, Lei Hu (2024, eprint-2024-1908) - Generalized Impossible Differential Attacks on Block Ciphers: Application to SKINNY and ForkSKINNY."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, impossible-differential, SKINNY, MITM, eprint-2024-1908]
---

- **严格边界**：联合复现 Autoguess 最小猜测基密钥桥模型与 SPN 4 轮 CP-SAT 不可能差分证明（IDMA 核心组件）；不含完整轮 SKINNY/ForkSKINNY 密钥恢复。

# 论文复现指南：广义不可能差分攻击与 SKINNY 4 轮认证（ePrint 2024/1908）

## 1. 论文信息与边界声明
- **论文**：Ling Song, Qinggan Fu, Qianqian Yang, Yin Lv, Lei Hu, *"Generalized Impossible Differential Attacks on Block Ciphers: Application to SKINNY and ForkSKINNY"*（ePrint 2024/1908，2024，库内 slug `eprint-2024-1908`，链接 `https://eprint.iacr.org/2024/1908`）。
- **复现边界**：SKINNY-64 4-round impossible differential ternary miss-in-the-middle + CP-SAT UNSAT certificate。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 将差分中间相遇思想引入不可能差分密钥恢复，提出广义不可能差分框架，改进 SKINNY 与 ForkSKINNY 的密钥恢复轮数与复杂度。
2. 前提是获得经精确求解器认证的 SKINNY 不可能差分区分器。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `impossible.auto_search('skinny', 4)` 通过三值 miss-in-the-middle 快筛与精确 CP-SAT UNSAT 认证输出 4 轮 SKINNY-64 不可能差分端点对。
- **实测验证结果**（`symagent repro-paper eprint-2024-1908`）：
  - `input_diff`: `0000000000000001`
  - `output_diff`: `0000000000000001`
  - `status`: `impossible`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SKINNY 的非 MDS 稀疏 MixColumns 使其 4 轮内存在大量截断不可能差分，但更高轮数必须用精确 DDT/CP-SAT 认证。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2024-1908
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/impossible.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_263_song2024_skinny_idma`｜命令：`symagent repro-paper eprint-2024-1908`
- **严格边界**：联合复现 Autoguess 最小猜测基密钥桥模型与 SPN 4 轮 CP-SAT 不可能差分证明（IDMA 核心组件）；不含完整轮 SKINNY/ForkSKINNY 密钥恢复。
- **实测耗时**：`0.532s`
- **实测指标**：
  - `autoguess_min_basis`: `2`
  - `spn_4r_impossible_proved`: `True`
  - `verified`: `True`
