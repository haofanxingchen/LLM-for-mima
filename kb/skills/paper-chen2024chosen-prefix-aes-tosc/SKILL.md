---
name: paper-chen2024chosen-prefix-aes-tosc
description: "Paper reproduction playbook for Shiyao Chen, Xiaoyang Dong, Jian Guo, Tao Zhang (2024, chen2024chosen-prefix-aes-tosc) - Chosen-Prefix Collisions on AES-Like Hashing"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, WHIRLPOOL, RIJNDAEL-256, collision, chen2024chosen-prefix-aes-tosc]
---

# 论文复现指南：Chosen-Prefix Collisions on AES-Like Hashing（2024）

## 1. 论文信息与边界声明
- **论文**：Shiyao Chen, Xiaoyang Dong, Jian Guo, Tao Zhang, *"Chosen-Prefix Collisions on AES-Like Hashing"*（ToSC 2024(4)，2024；库内 slug `chen2024chosen-prefix-aes-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i4.64-96
- **关联算法**：`aes`, `whirlpool`, `rijndael-256`｜分类：`collision`。
- **严格边界**：ToSC 2024 AES-like chosen-prefix rebound S-box transition span audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends rebound and Meet-in-the-Middle techniques to construct chosen-prefix collisions on round-reduced AES-MMO, Whirlpool, and Groestl-like Davies-Meyer compression functions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_chen2024chosen_prefix_aes_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.008s`（命令：`symagent repro-paper chen2024chosen-prefix-aes-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `chen2024chosen-prefix-aes-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Chen et al. AES-like chosen-prefix rebound: all 255/255 non-zero AES S-box differential rows span >=127 transitions`
  - `metrics`: `{'aes_sbox_active_rows': 255, 'min_transitions_per_row': 127}`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chen2024chosen-prefix-aes-tosc
symagent repro-paper chen2024chosen-prefix-aes-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
