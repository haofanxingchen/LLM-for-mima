---
name: paper-kelsey2024xdrbg-tosc
description: "Paper reproduction playbook for John Kelsey, Stefan Lucks, Stephan Mueller (2024, kelsey2024xdrbg-tosc) - XDRBG: A Proposed Deterministic Random Bit Generator Based on Any XOF"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHAKE256, ASCON-XOF128, KMAC-XOF256, xof-drbg-mode, kelsey2024xdrbg-tosc]
---

# 论文复现指南：XDRBG: A Proposed Deterministic Random Bit Generator Based on Any XOF（2024）

## 1. 论文信息与边界声明
- **论文**：John Kelsey, Stefan Lucks, Stephan Mueller, *"XDRBG: A Proposed Deterministic Random Bit Generator Based on Any XOF"*（IACR ToSC 2024(1)，2024；库内 slug `kelsey2024xdrbg-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.5-34
- **关联算法**：`shake256`, `ascon-xof128`, `kmac-xof256`｜分类：`xof-drbg-mode`。
- **严格边界**：基于 SHAKE256 与 SP 800-232 Ascon-XOF128 实测 XDRBG 状态棘轮前向不可逆与输出域分离。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes XDRBG, a clean, formally analyzed deterministic random bit generator built directly over any NIST-approved XOF (SHAKE256, Ascon-XOF128, or KMACXOF256) with backtracking resistance.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_kelsey2024xdrbg`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper kelsey2024xdrbg-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `xdrbg_state_ratchet_distinct`: `True`
  - `ascon_xof128_xdrbg_len`: `64`

## 4. 复现注意事项与易错陷阱
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- NIST SP 800-232 §5.2 正式版 Ascon-XOF128 采用小端序与 IV 0x0000080000CC0003（输出长字段为 0），与 Ascon-Hash256 在初态即完全域分离。
- NIST SP 800-185 §4.3.2 KMACXOF256 具备 c=512 海绵容量与后量子安全余量，天然免疫长度扩展与 HMAC 超长密钥等价类。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelsey2024xdrbg-tosc
symagent repro-paper kelsey2024xdrbg-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
