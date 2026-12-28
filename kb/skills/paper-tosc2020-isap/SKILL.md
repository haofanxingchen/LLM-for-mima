---
name: paper-tosc2020-isap
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Stefan Mangard, Florian Mendel, Bart Mennink, Robert Primas, Thomas Unterluggauer (2020, tosc2020-isap) - ISAP v2.0"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ISAP, ASCON, aead-nist-lwc, tosc2020-isap]
---

# 论文复现指南：ISAP v2.0（2020）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Stefan Mangard, Florian Mendel, Bart Mennink, Robert Primas, Thomas Unterluggauer, *"ISAP v2.0"*（IACR ToSC 2020(S1), pp. 390-416 / NIST LWC Finalist，2020；库内 slug `tosc2020-isap`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8625
- **关联算法**：`isap`, `ascon`｜分类：`aead/nist-lwc`。
- **严格边界**：ISAP-A-128a v2.0 roundtrip, bit-level sponge re-keying avalanche on 1-bit nonce change, and tag tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the NIST LWC finalist ISAP v2.0 (ISAP-A-128a / ISAP-K-128a), a leakage-resilient Encrypt-then-MAC sponge AEAD with bit-by-bit sponge re-keying resisting DPA and fault attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_tosc2020_isap`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper tosc2020-isap`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `rekey_1bit_nonce_hamming`: `72`
  - `tampered_tag_rejected`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- ISAP-A-128a 使用逐比特海绵重密钥化（ISAP-RK，每比特 1 轮 Ascon-p）限制单次会话密钥数据量以抗 DPA/故障攻击；不能直接把标准多数据块 Ascon 攻击搬运到 ISAP。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tosc2020-isap
symagent repro-paper tosc2020-isap --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
