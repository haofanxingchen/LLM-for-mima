---
name: paper-banik2017-gift-cofb
description: "Paper reproduction playbook for Subhadeep Banik, Avik Chakraborti, Tetsu Iwata, Kazuhiko Minematsu, Mridul Nandi, Thomas Peyrin, Yu Sasaki, Siang Meng Sim, Yosuke Todo (2019, banik2017gift-cofb) - GIFT-COFB: NIST Lightweight Cryptography Finalist Specification"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GIFT-COFB, GIFT, 1.3-design, banik2017gift-cofb]
---

# 论文复现指南：GIFT-COFB: NIST Lightweight Cryptography Finalist Specification（2019）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, Avik Chakraborti, Tetsu Iwata, Kazuhiko Minematsu, Mridul Nandi, Thomas Peyrin, Yu Sasaki, Siang Meng Sim, Yosuke Todo, *"GIFT-COFB: NIST Lightweight Cryptography Finalist Specification"*（NIST LWC Finalist Specification v1.1 (2019/2021)，2019；库内 slug `banik2017gift-cofb`）。
- **原始链接**：https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/gift-cofb-spec-final.pdf
- **关联算法**：`gift-cofb`, `gift`｜分类：`1.3/design`。
- **严格边界**：严格边界：验证底层 GIFTb-128 全零官方向量与 NIST LWC GIFT-COFB Count=1 官方 KAT。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the NIST LWC Finalist AEAD scheme GIFT-COFB combining the 40-round bitsliced GIFTb-128 block cipher with the compact Combined Feedback (COFB) mode.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_511_banik2017_gift_cofb`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper banik2017gift-cofb`）。
- **实测核心指标**：
  - `giftb128_zero_kat_ok`: `True`
  - `gift_cofb_nist_lwc_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- GIFT-COFB 底层使用比特切片版 GIFTb-128（与字节序版 GIFT-128 输入位映射不同），且空 AD/空明文场景偏移量 L 需乘以 3^4（GF(2^64) 模 0x1B）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper banik2017gift-cofb
symagent repro-paper banik2017gift-cofb --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
