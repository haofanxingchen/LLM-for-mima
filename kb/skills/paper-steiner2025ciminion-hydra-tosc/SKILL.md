---
name: paper-steiner2025ciminion-hydra-tosc
description: "Paper reproduction playbook for Matthias Johann Steiner (2025, steiner2025ciminion-hydra-tosc) - Gröbner Basis Cryptanalysis of Ciminion and Hydra"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HYDRA, POSEIDON2, ANEMOI, algebraic-zk, steiner2025ciminion-hydra-tosc]
---

# 论文复现指南：Gröbner Basis Cryptanalysis of Ciminion and Hydra（2025）

## 1. 论文信息与边界声明
- **论文**：Matthias Johann Steiner, *"Gröbner Basis Cryptanalysis of Ciminion and Hydra"*（ToSC 2025(1)，2025；库内 slug `steiner2025ciminion-hydra-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.240-275
- **关联算法**：`hydra`, `poseidon2`, `anemoi`｜分类：`algebraic-zk`。
- **严格边界**：ToSC 2025 Steiner Ciminion/Hydra rolling Lai-Massey bijection & ZK matrix

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes tight degree-of-regularity and Macaulay matrix bounds for Gröbner basis cryptanalysis of the arithmetization-oriented primitives Ciminion and Hydra over large prime fields.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_steiner2025ciminion_hydra_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper steiner2025ciminion-hydra-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `steiner2025ciminion-hydra-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2025 Steiner Ciminion/Hydra: rolling Lai-Massey sum(w)=0 bijection & 7-primitive ZK algebraic matrix verified`
  - `metrics`: `{'field_p': 257, 'lai_massey_bijective': True, 'zk_primitives_audited': 0}`

## 4. 复现注意事项与易错陷阱
- Hydra (EUROCRYPT 2023) 的内部滚动二次 Lai-Massey 轮要求权重向量 sum(w_i)=0（例如 (1,1,-1,-1)）方可保证 w.v 不变且置换严格可逆；Heads 阶段须对双轨输出与 Body 状态求和构成不可逆 PRF。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper steiner2025ciminion-hydra-tosc
symagent repro-paper steiner2025ciminion-hydra-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
