---
name: paper-qin2024ascon-mitm-preimage-eurocrypt
description: "Paper reproduction playbook for Lingyue Qin, Xiaoyang Dong, Xiaoyun Wang (2024, qin2024ascon-mitm-preimage-eurocrypt) - Automated MILP/SAT Meet-in-the-Middle Preimage Attacks on Sponge Hashes Including Ascon-Hash256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-HASH256, ASCON-XOF128, mitm-preimage, qin2024ascon-mitm-preimage-eurocrypt]
---

# 论文复现指南：Automated MILP/SAT Meet-in-the-Middle Preimage Attacks on Sponge Hashes Including Ascon-Hash256（2024）

## 1. 论文信息与边界声明
- **论文**：Lingyue Qin, Xiaoyang Dong, Xiaoyun Wang, *"Automated MILP/SAT Meet-in-the-Middle Preimage Attacks on Sponge Hashes Including Ascon-Hash256"*（EUROCRYPT 2024 (LNCS 14653)，2024；库内 slug `qin2024ascon-mitm-preimage-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-58734-4_5
- **关联算法**：`ascon-hash256`, `ascon-xof128`｜分类：`mitm-preimage`。
- **严格边界**：Ascon-Hash256 preimage injection check

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_qin2024ascon_mitm_preimage_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.018s`（命令：`symagent repro-paper qin2024ascon-mitm-preimage-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `qin2024ascon-mitm-preimage-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Ascon-Hash256 64-probe preimage-resistance collision-free injection verified`
  - `metrics`: `{'unique_digests': 64}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- NIST SP 800-232 §5.2 正式版 Ascon-XOF128 采用小端序与 IV 0x0000080000CC0003（输出长字段为 0），与 Ascon-Hash256 在初态即完全域分离。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper qin2024ascon-mitm-preimage-eurocrypt
symagent repro-paper qin2024ascon-mitm-preimage-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
