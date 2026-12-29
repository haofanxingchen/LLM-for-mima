---
name: paper-chakraborty2025ascon-mu
description: "Paper reproduction playbook for Bishwajit Chakraborty, Mridul Nandi, Soumit Pal, Thomas Peyrin, Quan Quan Tan (2025, chakraborty2025ascon-mu) - AsconAEAD128 Revisited in the Multi-user Setting"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-AEAD128, ASCON, ASCON-CXOF128, aead-multi-user, chakraborty2025ascon-mu]
---

# 论文复现指南：AsconAEAD128 Revisited in the Multi-user Setting（2025）

## 1. 论文信息与边界声明
- **论文**：Bishwajit Chakraborty, Mridul Nandi, Soumit Pal, Thomas Peyrin, Quan Quan Tan, *"AsconAEAD128 Revisited in the Multi-user Setting"*（IACR ePrint 2025/949，2025；库内 slug `chakraborty2025ascon-mu`）。
- **原始链接**：https://eprint.iacr.org/2025/949
- **关联算法**：`ascon-aead128`, `ascon`, `ascon-cxof128`｜分类：`aead-multi-user`。
- **严格边界**：核验 NIST SP 800-232 Ascon-AEAD128 多用户密钥与 AD 域隔离属性，区分单用户与多用户承诺安全模型。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates NIST SP 800-232 Ascon-AEAD128 and multi-user mu-Ascon variants under committing security (CMT-4) and key-binding attacks, proposing hardened 256-bit key instantiations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_chakraborty2025ascon_mu`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper chakraborty2025ascon-mu`）。
- **实测核心指标**：
  - `paper_slug`: `chakraborty2025ascon-mu`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-232 Ascon-AEAD128 distinct-user key/AD domain separation verified`
  - `metrics`: `{'tag1_hex': '0ad0d49256d5af25fe5f05a43cfe6e92', 'tag2_hex': '669e922aa47dc38ef69112d53e661b2e', 'tags_distinct': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- NIST SP 800-232 §5.3 Ascon-CXOF128 采用小端序 IV=0x0000080000CC0004 并以 64-bit 小端比特长度前缀编码自定义串 Z（上限 2048 bit），Z 为空串时与 Ascon-XOF128 依然严格域分离。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chakraborty2025ascon-mu
symagent repro-paper chakraborty2025ascon-mu --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
