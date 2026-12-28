---
name: paper-merkle1981tdea
description: "Paper reproduction playbook for Ralph C. Merkle, Martin E. Hellman (1981, merkle1981tdea) - On the Security of Multiple Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, 3DES, DES, mitm-multiple-encryption, merkle1981tdea]
---

# 论文复现指南：On the Security of Multiple Encryption（1981）

## 1. 论文信息与边界声明
- **论文**：Ralph C. Merkle, Martin E. Hellman, *"On the Security of Multiple Encryption"*（Communications of the ACM 24(7), pp. 465-467，1981；库内 slug `merkle1981tdea`）。
- **原始链接**：https://doi.org/10.1145/358699.358718
- **关联算法**：`3des`, `des`｜分类：`mitm/multiple-encryption`。
- **严格边界**：3DES EDE3/EDE2 KATs + live scaled-down Merkle-Hellman Double-DES Meet-in-the-Middle recovery (12-bit keyspace: 2^13 vs 2^24).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Foundational paper demonstrating why Double-DES succumbs to a 2^56 meet-in-the-middle attack and analyzing two-key and three-key Triple-DES (TDEA), establishing the ~112-bit MitM security ceiling of 3DES.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_merkle1981tdea`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.062s`（命令：`symagent repro-paper merkle1981tdea`）。
- **实测核心指标**：
  - `ede3_kat_ok`: `True`
  - `ede2_kat_ok`: `True`
  - `double_des_12bit_mitm_recovered`: `[1443, 3185]`
  - `mitm_ops_vs_bruteforce`: `2^13 vs 2^24`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 3DES (TDEA) 的有效抗中间相遇强度受 2-key (112-bit key -> ~80-112 bit) 与 3-key (168-bit key -> ~112 bit) 及 64 位分组 Sweet32 生日界（2^32 块）共同制约。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper merkle1981tdea
symagent repro-paper merkle1981tdea --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
