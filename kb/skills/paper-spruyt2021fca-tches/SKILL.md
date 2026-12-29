---
name: paper-spruyt2021fca-tches
description: "Paper reproduction playbook for Albert Spruyt, Alyssa Milburn, Łukasz Chmielewski (2021, spruyt2021fca-tches) - Fault Injection as an Oscilloscope: Fault Correlation Analysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, KUZNYECHIK-OFB, KUZNYECHIK-CFB, MAGMA-CBC, MAGMA-OFB, MAGMA-CFB, fault-correlation, spruyt2021fca-tches]
---

# 论文复现指南：Fault Injection as an Oscilloscope: Fault Correlation Analysis（2021）

## 1. 论文信息与边界声明
- **论文**：Albert Spruyt, Alyssa Milburn, Łukasz Chmielewski, *"Fault Injection as an Oscilloscope: Fault Correlation Analysis"*（IACR TCHES 2021(1)，2021；库内 slug `spruyt2021fca-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i1.192-216
- **关联算法**：`aes`, `kuznyechik-ofb`, `kuznyechik-cfb`, `magma-cbc`, `magma-ofb`, `magma-cfb`｜分类：`fault-correlation`。
- **严格边界**：全量验证 GOST R 34.13-2015 Kuznyechik-OFB/CFB 与 Magma-CBC/OFB/CFB 五种反馈模式加解密往返。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Fault Correlation Analysis (FCA), correlating data-dependent voltage-glitch susceptibility with key-dependent intermediate Hamming weights to recover keys without power probes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_spruyt2021fca`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.056s`（命令：`symagent repro-paper spruyt2021fca-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `gost_5_feedback_modes_roundtrip_ok`: `True`

## 4. 复现注意事项与易错陷阱
- GOST R 34.13-2015 Kuznyechik-OFB 为同步密钥流模式，IV 重用即泄露明文异或且无完整性保护，须外配 Kuznyechik-CMAC 或切换至 MGM。
- GOST R 34.13-2015 Kuznyechik-CFB128 为自同步反馈模式，受 2^64 块生日界约束且无防篡改能力。
- GOST R 34.13-2015 Magma-CBC 仅具 64-bit 分组，受 Sweet32 2^32 块（~32GB）碰撞界与填充预言机双重约束，新协议应选用 Kuznyechik。
- GOST R 34.13-2015 Magma-OFB 受 64-bit 分组 2^32 块生日区分界限制且无认证标签。
- GOST R 34.13-2015 Magma-CFB64 同样受 64-bit 2^32 块碰撞界制约，严禁在大数据量无密钥轮换通道中单独部署。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper spruyt2021fca-tches
symagent repro-paper spruyt2021fca-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
