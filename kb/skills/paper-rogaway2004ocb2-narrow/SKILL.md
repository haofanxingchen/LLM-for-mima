---
name: paper-rogaway2004ocb2-narrow
description: "Paper reproduction playbook for Phillip Rogaway (2011, rogaway2004ocb2-narrow) - Evaluation of Some Blockcipher Modes of Operation (XTS, KW, OCB2)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-XTS, AES-KW, 1.3-K, rogaway2004ocb2-narrow]
---

# 论文复现指南：Evaluation of Some Blockcipher Modes of Operation (XTS, KW, OCB2)（2011）

## 1. 论文信息与边界声明
- **论文**：Phillip Rogaway, *"Evaluation of Some Blockcipher Modes of Operation (XTS, KW, OCB2)"*（CRYPTREC Technical Report，2011；库内 slug `rogaway2004ocb2-narrow`）。
- **原始链接**：https://web.cs.ucdavis.edu/~rogaway/papers/modes.pdf
- **关联算法**：`aes-xts`, `aes-kw`｜分类：`1.3-K`。
- **严格边界**：Demonstrates XTS-AES 16-byte narrow-block malleability (unauthenticated storage mode) and 23-byte CTS roundtrip.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Comprehensive formal evaluation of standardized block-cipher modes including XTS-AES narrow-block malleability, AES Key Wrap, CBC, CTR, GCM, and CCM.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_rogaway2004ocb2_narrow`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper rogaway2004ocb2-narrow`）。
- **实测核心指标**：
  - `block0_randomized`: `True`
  - `block1_untouched_malleability`: `True`
  - `cts_23b_roundtrip`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- AES-KW (RFC 3394) 默认 64 位完整性初值 A=0xA6A6A6A6A6A6A6A6 并执行 6n 次 AES 分组迭代；解包验证必须恒定时间比对 A，否则易受填充/解包预言机侧信道攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rogaway2004ocb2-narrow
symagent repro-paper rogaway2004ocb2-narrow --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
