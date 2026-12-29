---
name: paper-dhar2024llraead-tosc
description: "Paper reproduction playbook for Chandranan Dhar, Jordan Ethan, Ravindra Jejurikar, Mustafa Khairallah, Eik List, Sougata Mandal (2024, dhar2024llraead-tosc) - Context-Committing Security of Leveled Leakage-Resilient AEAD"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ISAP, ASCON-AEAD128, ROMULUS, committing-aead, dhar2024llraead-tosc]
---

# 论文复现指南：Context-Committing Security of Leveled Leakage-Resilient AEAD（2024）

## 1. 论文信息与边界声明
- **论文**：Chandranan Dhar, Jordan Ethan, Ravindra Jejurikar, Mustafa Khairallah, Eik List, Sougata Mandal, *"Context-Committing Security of Leveled Leakage-Resilient AEAD"*（IACR ToSC 2024(2)，2024；库内 slug `dhar2024llraead-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.348-370
- **关联算法**：`isap`, `ascon-aead128`, `romulus`｜分类：`committing-aead`。
- **严格边界**：在 Camellia-OCB3 与 ARIA-OCB3 上实测 (Key, Nonce, AAD) 四元组上下文承诺标签两两完全分离。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves CMT-4 context-committing security bounds for leveled leakage-resilient AEAD constructions including ISAP, TEDT, and Romulus-T under bounded side-channel leakage.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_dhar2024llraead`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper dhar2024llraead-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `all_4_context_tags_distinct`: `True`
  - `aria_ocb3_roundtrip_ok`: `True`

## 4. 复现注意事项与易错陷阱
- ISAP-A-128a 使用逐比特海绵重密钥化（ISAP-RK，每比特 1 轮 Ascon-p）限制单次会话密钥数据量以抗 DPA/故障攻击；不能直接把标准多数据块 Ascon 攻击搬运到 ISAP。
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- Romulus-N 底层为 40 轮 Skinny-128-384+（非 56 轮原版 Skinny-128-384），且使用 56 位 LFSR 块计数器与 rho 双射反馈；TK3 抵消性质仅在相关调柄密钥模型成立。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dhar2024llraead-tosc
symagent repro-paper dhar2024llraead-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
