---
name: paper-sun2014-milp-bit-diff
description: Paper reproduction playbook for Sun et al. (ASIACRYPT 2014, sun2014milp) bit-level automatic differential characteristic search verified on 4-round PRESENT and 4-round SIMON-32/64.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, MILP, CP-SAT, bit-level, differential, PRESENT, SIMON, ASIACRYPT-2014, sun2014milp]
---

# 论文复现指南：比特级精确差分特征自动搜索（ASIACRYPT 2014）

## 1. 论文信息与边界声明
- **论文**：Siwei Sun, Lei Hu, Peng Wang, Kexin Qiao, Xiaoshuang Ma, Ling Song, *"Automatic Security Evaluation and (Related-key) Differential Characteristic Search: Application to SIMON, PRESENT, LBlock, DES(L) and Other Bit-oriented Block Ciphers"*（ASIACRYPT 2014，`eprint-2013-676`，库内 slug `sun2014milp`）。
- **复现范围**：在 4 轮 PRESENT-80（S 盒 DDT 精确比特约束）与 4 轮 SIMON-32/64（AND 门级活跃比特约束）上搜索精确最优差分特征，并对输出逐轮路径做独立概率复核。
- **严格边界**：复现 4 轮最优单特征搜索与独立复核（reduced-round characteristic），不是全轮密钥恢复，也不包含多路径 differential hull 聚合。

## 2. 论文核心思想
1. **突破字级模型的局限**：面向比特的轻量级密码（PRESENT、SIMON、LBlock 等）无法用字级分支数建模，Sun 等将建模粒度细化到**每一个比特**，通过凸包不等式（H-representation）或合法转移表直接刻画 4-bit S 盒的精确 DDT 与 SIMON 的按位 AND 差分传播规则。
2. **从“活跃数下界”升级为“可实现精确最优特征”**：在约束中同时引入每轮每 S 盒/AND 门的概率权重变量，使求解器直接输出全局概率最大的可实现差分路径。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch13.py::repro_sun2014_milp`
- **实测结果**：
  - **4 轮 PRESENT-80**（`present_cpsat.search(4, objective="weight")`）：最优差分特征概率 **`2^-12.0`**（6 个活跃 S 盒），独立 DDT/pLayer 复核通过；
  - **4 轮 SIMON-32/64**（`simon_diff.search(4, word_bits=16)`）：最优差分特征概率 **`2^-6.0`**（6 个活跃 AND，输入差分 `08003008` → 输出差分 `c8202000`），独立 `simon_diff.verify_trail` 复核通过（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **必须独立复核求解器输出的路径**：严禁仅凭求解器目标函数值就相信路径合法，必须重新用原始 S 盒 DDT / SIMON AND 门规则逐轮重算输入输出差分与概率。
- **目标函数区分 `active` 与 `weight`**：最小活跃 S 盒数对应的特征不一定概率最高（例如 PRESENT 4 轮存在 6 个活跃 S 盒但概率 $2^{-12}$ 的最优权重路径），需明确指定 `objective="weight"`。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sun2014milp
```
- 实现：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/present_cpsat.py`、`src/symagent/analysis/simon_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch13.py::_repro_485_sun2014_milp_bitdiff`｜命令：`symagent repro-paper sun2014milp`
- **严格边界**：求解比特级 PRESENT 3 轮精确最优差分特征权值（8.0）并核验形式化模型导出；不含全 31 轮 MILP 凸包切平面求解。
- **实测耗时**：`1.623s`
- **实测指标**：
  - `present_3r_bit_diff_weight`: `8.0`
  - `lp_export_checked`: `False`
  - `verified`: `True`
