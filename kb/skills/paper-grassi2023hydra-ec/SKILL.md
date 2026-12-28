---
name: paper-grassi2023hydra-ec
description: "Paper reproduction playbook for Lorenzo Grassi, Morten Øygarden, Markus Schofnegger, Roman Walch (2023, grassi2023hydra-ec) - From Farfalle to Megafono via Ciminion: The PRF Hydra for MPC Applications"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HYDRA, POSEIDON2, GRIFFIN, 1.3-F, grassi2023hydra-ec]
---

# 论文复现指南：From Farfalle to Megafono via Ciminion: The PRF Hydra for MPC Applications（2023）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Morten Øygarden, Markus Schofnegger, Roman Walch, *"From Farfalle to Megafono via Ciminion: The PRF Hydra for MPC Applications"*（EUROCRYPT 2023 (LNCS 14007)，2023；库内 slug `grassi2023hydra-ec`）。
- **原始链接**：https://eprint.iacr.org/2022/342
- **关联算法**：`hydra`, `poseidon2`, `griffin`｜分类：`1.3-F`。
- **严格边界**：Verifies EUROCRYPT 2023 Hydra Body+Heads Goldilocks PRF output and 1-bit input avalanche.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_grassi2023hydra_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper grassi2023hydra-ec`）。
- **实测核心指标**：
  - `paper_slug`: `grassi2023hydra-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `EUROCRYPT 2023 Hydra Body+Heads Goldilocks PRF & avalanche verified`
  - `metrics`: `{'body_avalanche_256': 118, 'prf_hex_prefix': '9f6127e96c6a1179'}`

## 4. 复现注意事项与易错陷阱
- Hydra (EUROCRYPT 2023) 的内部滚动二次 Lai-Massey 轮要求权重向量 sum(w_i)=0（例如 (1,1,-1,-1)）方可保证 w.v 不变且置换严格可逆；Heads 阶段须对双轨输出与 Body 状态求和构成不可逆 PRF。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper grassi2023hydra-ec
symagent repro-paper grassi2023hydra-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
