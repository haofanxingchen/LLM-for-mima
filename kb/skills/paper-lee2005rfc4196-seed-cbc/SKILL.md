---
name: paper-lee2005rfc4196-seed-cbc
description: "Paper reproduction playbook for Hyangjin Lee, Jaehoon Yoon, Sangrae Lee, Jongin Lim (2005, lee2005rfc4196-seed-cbc) - The SEED Cipher Algorithm and Its Use with IPsec (IETF RFC 4196)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SEED-CBC, SEED, mode-standard, lee2005rfc4196-seed-cbc]
---

# 论文复现指南：The SEED Cipher Algorithm and Its Use with IPsec (IETF RFC 4196)（2005）

## 1. 论文信息与边界声明
- **论文**：Hyangjin Lee, Jaehoon Yoon, Sangrae Lee, Jongin Lim, *"The SEED Cipher Algorithm and Its Use with IPsec (IETF RFC 4196)"*（IETF RFC 4196，2005；库内 slug `lee2005rfc4196-seed-cbc`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc4196
- **关联算法**：`seed-cbc`, `seed`｜分类：`mode-standard`。
- **严格边界**：逐比特核验 IETF RFC 4196 Appendix B SEED-128-CBC 官方测试向量（5ebac6e0...）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies SEED-128 in CBC mode for IPsec ESP and IKE, including Appendix B official reference encryption test vectors.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_lee2005rfc4196_seed_cbc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper lee2005rfc4196-seed-cbc`）。
- **实测核心指标**：
  - `paper_slug`: `lee2005rfc4196-seed-cbc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 4196 Appendix B SEED-128-CBC official IPsec test vector verified bit-exact`
  - `metrics`: `{'ct_hex': '5ebac6e0054e166819aff1cc6d346cdb', 'roundtrip_exact': True}`

## 4. 复现注意事项与易错陷阱
- RFC 4196 SEED-128-CBC（韩国国家标准 16 轮 Feistel，含双 8-bit S 盒与 G 函数）须采用随机 IV 并搭配 HMAC/CMAC 防填充预言机与篡改。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lee2005rfc4196-seed-cbc
symagent repro-paper lee2005rfc4196-seed-cbc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
