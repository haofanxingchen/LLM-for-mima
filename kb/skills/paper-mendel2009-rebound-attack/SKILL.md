---
name: paper-mendel2009-rebound-attack
description: "Paper reproduction playbook for Florian Mendel, Christian Rechberger, Martin Schläffer, Søren S. Thomsen (2009, mendel2009rebound) - The Rebound Attack: Cryptanalysis of Reduced Whirlpool and Grøstl."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, rebound, hash, AES-like, inbound-phase, FSE-2009, mendel2009rebound]
---

- **严格边界**：在 4-nibble MDS 列（LED）上运行真实 2 轮 Rebound 入站匹配求解并核验 Whirlpool/Grøstl 官方向量；非完整 6–7 轮碰撞搜索。

# 论文复现指南：回弹攻击（The Rebound Attack，FSE 2009）

## 1. 论文信息与边界声明
- **论文**：Florian Mendel, Christian Rechberger, Martin Schläffer, Søren S. Thomsen, *"The Rebound Attack: Cryptanalysis of Reduced Whirlpool and Grøstl"*（FSE 2009，2009，库内 slug `mendel2009rebound`，链接 `https://doi.org/10.1007/978-3-642-03317-9_16`）。
- **复现边界**：Deterministic AES-like inbound phase DDT match-in-the-middle construction; component-level rebound verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Mendel 等针对 AES-like 置换/哈希函数（Whirlpool、Grøstl 等）提出回弹攻击，将置换划分为入站阶段（Inbound）与出站阶段（Outbound）。
2. 入站阶段利用状态自由度通过 DDT 查表以极低（甚至确定性）代价直接解出高活跃度的中间差分状态，再向前后概率性传播到低活跃度的出站阶段。

## 3. 平台复现思路与实测结果
- **复现思路**：在 AES S 盒 + MixColumns 1 列上确定性构造入站 DDT 匹配（`din=0x01 -> dout=0x1f`，精确 4 个解），并验证经 `SubBytes -> MixColumns` 后的实际列差分与目标完全一致。
- **实测验证结果**（`symagent repro-paper mendel2009rebound`）：
  - `inbound_din`: `0x01`
  - `inbound_dout`: `0x1f`
  - `inbound_solutions_count`: `4`
  - `column_diff_matched`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- AES-like 轮函数 `sub_bytes`/`mix_columns` 组合时需严格区分纯函数返回与原地修改。
- 入站阶段求解的是无密钥置换或可控密钥哈希模式，不能直接用于标准黑盒分组密码密钥恢复。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mendel2009rebound
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/ciphers/aes.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_395_mendel2009_rebound`｜命令：`symagent repro-paper mendel2009rebound`
- **严格边界**：在 4-nibble MDS 列（LED）上运行真实 2 轮 Rebound 入站匹配求解并核验 Whirlpool/Grøstl 官方向量；非完整 6–7 轮碰撞搜索。
- **实测耗时**：`1.101s`
- **实测指标**：
  - `rebound_inbound_matched_paths`: `1`
  - `rebound_dof_log2`: `21.0`
  - `whirlpool_ok`: `True`
  - `groestl_ok`: `True`
  - `verified`: `True`
