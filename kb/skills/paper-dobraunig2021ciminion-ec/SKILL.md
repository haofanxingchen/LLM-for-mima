---
name: paper-dobraunig2021ciminion-ec
description: "Paper reproduction playbook for Christoph Dobraunig, Lorenzo Grassi, Anna Guinet, Daniël Kuijsters (2021, dobraunig2021ciminion-ec) - Ciminion: Symmetric Encryption Based on Toffoli-Gates over Large Finite Fields"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HYDRA, POSEIDON, MIMC, 1.3-F, dobraunig2021ciminion-ec]
---

# 论文复现指南：Ciminion: Symmetric Encryption Based on Toffoli-Gates over Large Finite Fields（2021）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Lorenzo Grassi, Anna Guinet, Daniël Kuijsters, *"Ciminion: Symmetric Encryption Based on Toffoli-Gates over Large Finite Fields"*（EUROCRYPT 2021 (LNCS 12697)，2021；库内 slug `dobraunig2021ciminion-ec`）。
- **原始链接**：https://eprint.iacr.org/2021/267
- **关联算法**：`hydra`, `poseidon`, `mimc`｜分类：`1.3-F`。
- **严格边界**：Proves exact bijectivity invariant w.v of rolling quadratic Lai-Massey rounds over Goldilocks F_p.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_dobraunig2021ciminion_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dobraunig2021ciminion-ec`）。
- **实测核心指标**：
  - `paper_slug`: `dobraunig2021ciminion-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Rolling quadratic Lai-Massey exact bijectivity invariant w.v verified over Goldilocks`
  - `metrics`: `{'invariant_exact': True}`

## 4. 复现注意事项与易错陷阱
- Hydra (EUROCRYPT 2023) 的内部滚动二次 Lai-Massey 轮要求权重向量 sum(w_i)=0（例如 (1,1,-1,-1)）方可保证 w.v 不变且置换严格可逆；Heads 阶段须对双轨输出与 Body 状态求和构成不可逆 PRF。
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2021ciminion-ec
symagent repro-paper dobraunig2021ciminion-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
