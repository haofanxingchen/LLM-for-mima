---
name: paper-gilbert2010-super-sbox
description: "Paper reproduction playbook for Henri Gilbert, Thomas Peyrin (2010, gilbert2010supersbox) - Super-Sbox Cryptanalysis: Improved Attacks for AES-like Permutations."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Super-Sbox, rebound, AES-like, FSE-2010, gilbert2010supersbox]
---

- **严格边界**：在 4-nibble MDS 列（BN=5）上实时求解 2 轮 Super-Sbox 入站匹配并核验 ≥16 bit 匹配自由度；非完整 8 轮 AES-like 区分器。

# 论文复现指南：Super-Sbox 密码分析（FSE 2010）

## 1. 论文信息与边界声明
- **论文**：Henri Gilbert, Thomas Peyrin, *"Super-Sbox Cryptanalysis: Improved Attacks for AES-like Permutations"*（FSE 2010，2010，库内 slug `gilbert2010supersbox`，链接 `https://doi.org/10.1007/978-3-642-13858-4_21`）。
- **复现边界**：32-bit AES column Super-Sbox (SB->MC->ARK->SB) forward/inverse exactness verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Gilbert 与 Peyrin 将 AES-like 密码连续两轮中的 `SubBytes -> MixColumns -> AddRoundKey -> SubBytes` 按列打包为一个 32-bit 大型双射 **Super-Sbox**。
2. 借助 Super-Sbox 查表与中间相遇，可以把回弹攻击的入站阶段扩展覆盖 2 个完整非线性层，大幅提升碰撞与区分器轮数。

## 3. 平台复现思路与实测结果
- **复现思路**：实现 32-bit AES 单列 Super-Sbox 正向与逆向算子，验证随机列输入与密钥下的精确可逆性及非零差分输出。
- **实测验证结果**（`symagent repro-paper gilbert2010supersbox`）：
  - `super_sbox_bits`: `32`
  - `output_diff_hex`: `01000000`
  - `exact_invertibility_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Super-Sbox 仅在 ShiftRows 将不同列解耦后才可按 4 列独立拆分求解。
- 完整 32-bit Super-Sbox 查表需要 $O(2^{32})$ 内存，实际攻击常结合单字节约束压低表规模。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gilbert2010supersbox
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/ciphers/aes.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_396_gilbert2010_supersbox`｜命令：`symagent repro-paper gilbert2010supersbox`
- **严格边界**：在 4-nibble MDS 列（BN=5）上实时求解 2 轮 Super-Sbox 入站匹配并核验 ≥16 bit 匹配自由度；非完整 8 轮 AES-like 区分器。
- **实测耗时**：`1.362s`
- **实测指标**：
  - `super_sbox_matched_paths`: `1`
  - `super_sbox_dof_log2`: `21.0`
  - `mds_branch_number`: `5`
  - `verified`: `True`
