---
name: paper-dworkin2005sp80038b-cmac-tdes
description: "Paper reproduction playbook for Morris Dworkin (2005, dworkin2005sp80038b-cmac-tdes) - NIST SP 800-38B: Recommendation for Block Cipher Modes of Operation — The CMAC Mode (TDEA-CMAC)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CMAC-TDES, 3DES, mac-mode, dworkin2005sp80038b-cmac-tdes]
---

# 论文复现指南：NIST SP 800-38B: Recommendation for Block Cipher Modes of Operation — The CMAC Mode (TDEA-CMAC)（2005）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"NIST SP 800-38B: Recommendation for Block Cipher Modes of Operation — The CMAC Mode (TDEA-CMAC)"*（NIST Special Publication 800-38B §D.2，2005；库内 slug `dworkin2005sp80038b-cmac-tdes`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-38B#D2
- **关联算法**：`cmac-tdes`, `3des`｜分类：`mac-mode`。
- **严格边界**：NIST SP 800-38B §D.2 Examples 13/14 TDEA-CMAC

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_dworkin2005sp80038b_cmac_tdes`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper dworkin2005sp80038b-cmac-tdes`）。
- **实测核心指标**：
  - `paper_slug`: `dworkin2005sp80038b-cmac-tdes`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-38B §D.2 Examples 13 & 14 TDEA-CMAC verified bit-exact`
  - `metrics`: `{'ex13': 'b7a688e122ffaf95', 'ex14': '8e8f293136283797'}`

## 4. 复现注意事项与易错陷阱
- TDEA-CMAC / 3DES-CMAC (SP 800-38B §D.2) 分组宽仅 64-bit，GF(2^64) 子密钥倍乘常量为 0x1B（非 128-bit 的 0x87），且在 2^32 分组处面临生日碰撞伪造界。
- 3DES (TDEA) 的有效抗中间相遇强度受 2-key (112-bit key -> ~80-112 bit) 与 3-key (168-bit key -> ~112 bit) 及 64 位分组 Sweet32 生日界（2^32 块）共同制约。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2005sp80038b-cmac-tdes
symagent repro-paper dworkin2005sp80038b-cmac-tdes --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
