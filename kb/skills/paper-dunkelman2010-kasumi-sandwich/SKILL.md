---
name: paper-dunkelman2010-kasumi-sandwich
description: "Paper reproduction playbook for Orr Dunkelman, Nathan Keller, Adi Shamir (2010, dunkelman2010kasumi-sandwich) - A Practical-Time Related-Key Attack on the KASUMI Cryptosystem Used in GSM and 3G Telephony"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KASUMI, 1.1-F, dunkelman2010kasumi-sandwich]
---

# 论文复现指南：A Practical-Time Related-Key Attack on the KASUMI Cryptosystem Used in GSM and 3G Telephony（2010）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Nathan Keller, Adi Shamir, *"A Practical-Time Related-Key Attack on the KASUMI Cryptosystem Used in GSM and 3G Telephony"*（CRYPTO 2010 (LNCS 6223, pp. 393-410)，2010；库内 slug `dunkelman2010kasumi-sandwich`）。
- **原始链接**：https://eprint.iacr.org/2010/013
- **关联算法**：`kasumi`｜分类：`1.1/F`。
- **严格边界**：严格边界：核验 3GPP TS 35.203 KASUMI 官方向量、S7 APN（DU=2）及 2 轮相关密钥差分传播，不含端到端 2^32 四相关密钥三明治完整密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the sandwich attack (an extension of boomerang cryptanalysis) and breaks the full 8-round KASUMI block cipher (3GPP A5/3, UEA1/UIA1) in practical time (2^32 time, 2^26 data, 2^30 memory) using 4 related keys.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_499_dunkelman2010_kasumi`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper dunkelman2010kasumi-sandwich`）。
- **实测核心指标**：
  - `kasumi_3gpp_kat_ok`: `True`
  - `kasumi_s7_du`: `2`
  - `kasumi_s7_is_apn`: `True`
  - `rk_2r_output_diff_nonzero`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KASUMI 的 S7/S9 与 MISTY1 不同，FI 内 KI1(7bit)/KI2(9bit) 异或位置与奇偶轮 FL/FO 顺序极易写反；全 8 轮实用攻破仅成立在 4 相关密钥三明治模型下，不可混同为单密钥攻破。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dunkelman2010kasumi-sandwich
symagent repro-paper dunkelman2010kasumi-sandwich --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
