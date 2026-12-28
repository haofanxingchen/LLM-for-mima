---
name: paper-tosc2021-photon-beetle
description: "Paper reproduction playbook for Zhenzhen Bao, Avik Chakraborti, Nilanjan Datta, Jian Guo, Mridul Nandi, Thomas Peyrin, Kan Yasuda (2021, tosc2021-photon-beetle) - PHOTON-Beetle Authenticated Encryption and Hash Family"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PHOTON-BEETLE, PHOTON, aead-nist-lwc, tosc2021-photon-beetle]
---

# 论文复现指南：PHOTON-Beetle Authenticated Encryption and Hash Family（2021）

## 1. 论文信息与边界声明
- **论文**：Zhenzhen Bao, Avik Chakraborti, Nilanjan Datta, Jian Guo, Mridul Nandi, Thomas Peyrin, Kan Yasuda, *"PHOTON-Beetle Authenticated Encryption and Hash Family"*（NIST LWC Finalist Specification / IACR ToSC，2021；库内 slug `tosc2021-photon-beetle`）。
- **原始链接**：https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/photon-beetle-spec-final.pdf
- **关联算法**：`photon-beetle`, `photon`｜分类：`aead/nist-lwc`。
- **严格边界**：PHOTON-Beetle-AEAD[128] roundtrip (including empty AD/PT domain constant) and PHOTON_256 8x8 GF(16) MDS branch number 9 verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the NIST LWC finalist PHOTON-Beetle-AEAD[128] and Hash combining the high-rate Beetle feedback sponge mode with the 12-round 256-bit PHOTON_256 AES-like GF(16) MDS permutation.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_tosc2021_photon_beetle`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.067s`（命令：`symagent repro-paper tosc2021-photon-beetle`）。
- **实测核心指标**：
  - `photon256_mds_1active_branch_number`: `9`
  - `roundtrip_ok`: `True`
  - `empty_ad_pt_ok`: `True`
  - `tag_hex`: `eb5481a98e3b5c25d20185f107c6fc52`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- PHOTON-Beetle-AEAD[128] 底层 PHOTON_256 为 8×8 半字节矩阵乘 GF(16) MDS（模 x^4+x+1），且空 AD/空明文时域分隔常量 c0=1、反馈函数 rho 与普通海绵吸收不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tosc2021-photon-beetle
symagent repro-paper tosc2021-photon-beetle --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
