---
name: paper-dobraunig2024ascon-prf-ctrsa
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer (2024, dobraunig2024ascon-prf-ctrsa) - Ascon MAC, PRF, and Short-Input PRF: Lightweight, Fast, and Efficient Pseudorandom Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-MAC, ASCON, ASCON-AEAD128, mac-sponge, dobraunig2024ascon-prf-ctrsa]
---

# 论文复现指南：Ascon MAC, PRF, and Short-Input PRF: Lightweight, Fast, and Efficient Pseudorandom Functions（2024）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer, *"Ascon MAC, PRF, and Short-Input PRF: Lightweight, Fast, and Efficient Pseudorandom Functions"*（CT-RSA 2024 (LNCS 14563)，2024；库内 slug `dobraunig2024ascon-prf-ctrsa`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-58868-6_15
- **关联算法**：`ascon-mac`, `ascon`, `ascon-aead128`｜分类：`mac-sponge`。
- **严格边界**：CT-RSA 2024 Ascon-Mac/PRF domain separation vs SP 800-232 Ascon-AEAD128

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes Ascon-Mac, variable-output Ascon-Prf, and single-permutation Ascon-PrfShort with 128-bit security proofs and tight sponge-PRF multi-user bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_dobraunig2024ascon_prf_ctrsa`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dobraunig2024ascon-prf-ctrsa`）。
- **实测核心指标**：
  - `paper_slug`: `dobraunig2024ascon-prf-ctrsa`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Ascon-Mac / PRF domain separation vs NIST SP 800-232 Ascon-AEAD128 verified live`
  - `metrics`: `{'ascon_mac_tag': '5447408228e86870532c4bce392aff57', 'aead_domain_distinct': True}`

## 4. 复现注意事项与易错陷阱
- Ascon-Mac (CT-RSA 2024) 吸收速率为 256-bit (32B) 且 IV=0x80808c0000000080（与 Ascon-AEAD 的 64/128-bit 速率及 Ascon-Prf 的 IV 不同），末块吸收后须翻转域分离位 st[4]^=1 再挤出标签。
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2024ascon-prf-ctrsa
symagent repro-paper dobraunig2024ascon-prf-ctrsa --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
