---
name: paper-mouha2011-milp-active-sbox
description: Paper reproduction playbook for Mouha et al. (Inscrypt 2011, mouha2011milp) MILP-based minimum active S-box lower bounds verified on AES (4r=25) and PRESENT (1-3r=1,2,4).
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, MILP, CP-SAT, active-sbox, AES, PRESENT, Inscrypt-2011, mouha2011milp]
---

# 论文复现指南：基于 MILP/CP 的最小活跃 S 盒自动求界（Inscrypt 2011）

## 1. 论文信息与边界声明
- **论文**：Nicky Mouha, Qingju Wang, Dawu Gu, Bart Preneel, *"Differential and Linear Cryptanalysis Using Mixed-Integer Linear Programming"*（Inscrypt 2011，库内 slug `mouha2011milp`）。
- **复现范围**：复现字级（AES 4 轮最小活跃 S 盒 = 25）与比特级（PRESENT 1–3 轮最小活跃 S 盒 = 1, 2, 4）的自动化整数约束建模与最优下界求解。
- **严格边界**：给出的是活跃 S 盒数最小化下界（`objective="active"`），用于快速评估密码抗差分/线性能力，不直接输出具体概率权重最优特征。

## 2. 论文核心思想
1. **自动化证明取代手工分类讨论**：在 Mouha 等之前，证明多轮分组密码的最小活跃 S 盒下界依赖繁琐的手工分情况推演（如 AES 的 4 轮 25 活跃 S 盒证明）。论文首次将分组密码的差分/线性传播转化为 **Mixed-Integer Linear Programming（MILP）** 约束优化问题。
2. **核心线性不等式编码**：
   - 为每个字/S 盒引入 0-1 活跃变量 $x_i \in \{0, 1\}$；
   - 对分支数为 $B$ 的线性变换（如 MDS MixColumns，$B=5$），用哑变量 $d \in \{0, 1\}$ 施加约束 $\sum x_{\text{in}} + \sum x_{\text{out}} \ge B \cdot d$ 且 $d \ge x_i$；
   - 施加非平凡约束 $\sum x_{\text{init}} \ge 1$，目标函数为最小化 $\sum x_{\text{sbox}}$。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch13.py::repro_mouha2011_milp`
- **实测结果**：
  - `aes_active.search(4)`：`aes_4r_active_sboxes = 25`；
  - `present_cpsat.search(r, objective="active")`（`r = 1, 2, 3`）：`present_active_sboxes = {"1r": 1, "2r": 2, "3r": 4}`（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **活跃 S 盒最小化可能出现不可实现的截断路径**：字级模型忽略具体差分值抵消与 S 盒 DDT 零项，因此求得的是“下界”；要获得可实现的具体特征，必须升级到 Sun et al. (ASIACRYPT 2014) 的比特级 DDT 约束模型。
- **CP-SAT 与 MILP 求解器等价性**：纯 0-1 整数线性约束在 OR-Tools CP-SAT 上同样可求全局最优且无需商业 Gurobi 许可，便于离线可复现。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mouha2011milp
```
- 实现：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/aes_active.py`、`src/symagent/analysis/present_cpsat.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch13.py::_repro_484_mouha2011_milp`｜命令：`symagent repro-paper mouha2011milp`
- **严格边界**：精确求解面向字的 AES 2 轮（5 个）与 4 轮（25 个）最小活跃 S 盒下界；属字级 MILP 建模基石。
- **实测耗时**：`0.04s`
- **实测指标**：
  - `aes_2r_min_active_sboxes`: `5`
  - `aes_4r_min_active_sboxes`: `25`
  - `verified`: `True`
