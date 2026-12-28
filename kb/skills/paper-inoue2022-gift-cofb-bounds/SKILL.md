---
name: paper-inoue2022-gift-cofb-bounds
description: "Paper reproduction playbook for Akiko Inoue, Tetsu Iwata, Kazuhiko Minematsu (2022, inoue2022gift-cofb-bounds) - Tight Security Bounds for GIFT-COFB and COFB-Based AEAD Schemes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GIFT-COFB, 2.4-aead, inoue2022gift-cofb-bounds]
---

# 论文复现指南：Tight Security Bounds for GIFT-COFB and COFB-Based AEAD Schemes（2022）

## 1. 论文信息与边界声明
- **论文**：Akiko Inoue, Tetsu Iwata, Kazuhiko Minematsu, *"Tight Security Bounds for GIFT-COFB and COFB-Based AEAD Schemes"*（IACR ToSC 2022 / ACNS 2020，2022；库内 slug `inoue2022gift-cofb-bounds`）。
- **原始链接**：https://eprint.iacr.org/2020/738
- **关联算法**：`gift-cofb`｜分类：`2.4/aead`。
- **严格边界**：严格边界：验证 GIFT-COFB 多块关联数据认证往返与 1 比特标签篡改拒绝机制，不外推 2^64 查询生日界伪造。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes tight birthday-bound nonce-respecting privacy and authenticity bounds for GIFT-COFB (~2^64 queries) and analyzes forgery/committing properties of COFB modes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_512_inoue2022_gift_cofb_bounds`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.019s`（命令：`symagent repro-paper inoue2022gift-cofb-bounds`）。
- **实测核心指标**：
  - `gift_cofb_multiblock_ad_ok`: `True`
  - `tampered_tag_rejected`: `True`
  - `cofb_offset_bits`: `64`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- GIFT-COFB 底层使用比特切片版 GIFTb-128（与字节序版 GIFT-128 输入位映射不同），且空 AD/空明文场景偏移量 L 需乘以 3^4（GF(2^64) 模 0x1B）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper inoue2022gift-cofb-bounds
symagent repro-paper inoue2022gift-cofb-bounds --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
