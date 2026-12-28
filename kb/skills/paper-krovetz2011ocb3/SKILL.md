---
name: paper-krovetz2011ocb3
description: "Paper reproduction playbook for Ted Krovetz, Phillip Rogaway (2011, krovetz2011ocb3) - The Software Performance of Authenticated-Encryption Modes (OCB3 / RFC 7253)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, OCB3, AES, aead-caesar, krovetz2011ocb3]
---

# 论文复现指南：The Software Performance of Authenticated-Encryption Modes (OCB3 / RFC 7253)（2011）

## 1. 论文信息与边界声明
- **论文**：Ted Krovetz, Phillip Rogaway, *"The Software Performance of Authenticated-Encryption Modes (OCB3 / RFC 7253)"*（FSE 2011 (LNCS 6733, pp. 306-327) / IETF RFC 7253，2011；库内 slug `krovetz2011ocb3`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc7253
- **关联算法**：`ocb3`, `aes`｜分类：`aead/caesar`。
- **严格边界**：AES-128-OCB3 exact verification against IETF RFC 7253 Appendix A official KAT vectors #1 and #4.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces OCB3 (standardized as IETF RFC 7253 and selected in the CAESAR Final Portfolio for High-Performance Applications), a single-pass parallelizable authenticated encryption mode with provable birthday-bound security.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_krovetz2011ocb3`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper krovetz2011ocb3`）。
- **实测核心指标**：
  - `rfc7253_vec1_match`: `True`
  - `rfc7253_vec2_match`: `True`
  - `rfc7253_vec4_match`: `True`
  - `roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- OCB3 通过独立 Offset/L_* 与最终块分离彻底规避了 CRYPTO 2019 揭示的 OCB2 1 次查询最小块伪造漏洞；复现对照实验时须严格区分 OCB2 (ISO 19772) 与 OCB3 (RFC 7253)。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper krovetz2011ocb3
symagent repro-paper krovetz2011ocb3 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
