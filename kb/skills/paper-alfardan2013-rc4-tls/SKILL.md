---
name: paper-alfardan2013-rc4-tls
description: "Paper reproduction playbook for Nadhem J. AlFardan, Daniel J. Bernstein, Kenneth G. Paterson, Bertram Poettering, Jacob C. N. Schuldt (2013, alfardan2013rc4-tls) - On the Security of RC4 in TLS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RC4, 1.1-H, alfardan2013rc4-tls]
---

# 论文复现指南：On the Security of RC4 in TLS（2013）

## 1. 论文信息与边界声明
- **论文**：Nadhem J. AlFardan, Daniel J. Bernstein, Kenneth G. Paterson, Bertram Poettering, Jacob C. N. Schuldt, *"On the Security of RC4 in TLS"*（USENIX Security 2013 (pp. 305-320)，2013；库内 slug `alfardan2013rc4-tls`）。
- **原始链接**：https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/alfardan
- **关联算法**：`rc4`｜分类：`1.1/H`。
- **严格边界**：严格边界：验证 RFC 6229 RC4 官方向量并在 16,384 个随机 128 位密钥上实证复现著名的第 2 字节全零偏差 P(Z_2=0)≈2/256。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Measures single-byte and double-byte statistical biases across the full RC4 keystream and demonstrates practical plaintext recovery of TLS session cookies with ~2^24–2^30 sessions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_514_alfardan2013_rc4_tls`（确定性实时计算与自动断言核验）。
- **实测耗时**：`1.237s`（命令：`symagent repro-paper alfardan2013rc4-tls`）。
- **实测核心指标**：
  - `rc4_rfc6229_kat_ok`: `True`
  - `samples`: `16384`
  - `z2_zero_count`: `134`
  - `uniform_expected`: `64.0`
  - `bias_ratio`: `2.094`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- RC4 第 2 字节全零偏差（P(Z_2=0)≈2/256）需要数千至数万随机密钥统计才显著显现，单密钥长流实验需区分单字节首部偏差与双字节 Fluhrer-McGrew/ABSAB 偏差。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper alfardan2013rc4-tls
symagent repro-paper alfardan2013rc4-tls --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
