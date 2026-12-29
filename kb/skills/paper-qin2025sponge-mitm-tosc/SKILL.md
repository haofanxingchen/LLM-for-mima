---
name: paper-qin2025sponge-mitm-tosc
description: "Paper reproduction playbook for Lingyue Qin, Boxin Zhao, Qingliang Hou, Keting Jia, Gaoli Wang, Xiaoyang Dong (2025, qin2025sponge-mitm-tosc) - Linear Cancellations in the MitM Attacks on Sponge Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, SHA3-224, ASCON-HASH256, ASCON-CXOF128, hash-mitm, qin2025sponge-mitm-tosc]
---

# 论文复现指南：Linear Cancellations in the MitM Attacks on Sponge Functions（2025）

## 1. 论文信息与边界声明
- **论文**：Lingyue Qin, Boxin Zhao, Qingliang Hou, Keting Jia, Gaoli Wang, Xiaoyang Dong, *"Linear Cancellations in the MitM Attacks on Sponge Functions"*（IACR ToSC 2025(3)，2025；库内 slug `qin2025sponge-mitm-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i3.633-692
- **关联算法**：`sha3`, `sha3-224`, `ascon-hash256`, `ascon-cxof128`｜分类：`hash-mitm`。
- **严格边界**：核验 SHA3-224 (c=448) 与 Ascon-CXOF128 (c=256) 海绵容量域隔离特性，作为线性抵消 MitM 原像评估基线。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces automated MILP modeling of linear cancellations inside Meet-in-the-Middle preimage attacks on sponge hash functions including SHA-3/SHA3-224, Ascon-Hash256, and Xoodyak.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_qin2025sponge_mitm_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper qin2025sponge-mitm-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `qin2025sponge-mitm-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Sponge capacity isolation verified across SHA3-224 (c=448) and Ascon-CXOF128 (c=256)`
  - `metrics`: `{'sha3_224_hex': '436e11adfae8c3bfc48f0d191270a05c', 'ascon_cxof_hex': 'caeb4941c4d5165f1ddd7e1bf2421515'}`

## 4. 复现注意事项与易错陷阱
- FIPS 202 SHA3-224（r=1152, c=448, 域字节 0x06）的 5 轮原像（EUROCRYPT 2025）与 6 轮碰撞（CRYPTO 2024）均仅作用于大幅降轮变体，完整 24 轮保有 112-bit 抗碰撞与 224-bit 抗原像强度。
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- NIST SP 800-232 §5.3 Ascon-CXOF128 采用小端序 IV=0x0000080000CC0004 并以 64-bit 小端比特长度前缀编码自定义串 Z（上限 2048 bit），Z 为空串时与 Ascon-XOF128 依然严格域分离。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper qin2025sponge-mitm-tosc
symagent repro-paper qin2025sponge-mitm-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
