---
name: paper-dobraunig2019suffix-sponge-tosc
description: "Paper reproduction playbook for Christoph Dobraunig, Bart Mennink (2019, dobraunig2019suffix-sponge-tosc) - Security of the Suffix Keyed Sponge"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, SHA3, KMAC-XOF128, KMAC-XOF256, sponge-mac-bounds, dobraunig2019suffix-sponge-tosc]
---

# 论文复现指南：Security of the Suffix Keyed Sponge（2019）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Bart Mennink, *"Security of the Suffix Keyed Sponge"*（IACR ToSC 2019(4)，2019；库内 slug `dobraunig2019suffix-sponge-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2019.i4.223-248
- **关联算法**：`ascon`, `sha3`, `kmac-xof128`, `kmac-xof256`｜分类：`sponge-mac-bounds`。
- **严格边界**：实证后缀密钥海绵与 NIST SP 800-185 KMACXOF128/256 及固定长 KMAC128 四路完全域隔离。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves tight PRF and MAC security bounds for the suffix-keyed sponge construction and compares resistance against inner-state collisions with prefix-keyed KMAC.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_dobraunig2019suffix_sponge`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper dobraunig2019suffix-sponge-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `kmacxof128_vs_fixed_kmac_distinct`: `True`
  - `kmacxof256_len`: `64`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-185 §4.3.1 KMACXOF128 尾附 right_encode(0) 实现任意长度输出，切勿与固定长 KMAC128 混用；短截断输出抗碰撞强度降为 min(d/2, 128)。
- NIST SP 800-185 §4.3.2 KMACXOF256 具备 c=512 海绵容量与后量子安全余量，天然免疫长度扩展与 HMAC 超长密钥等价类。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2019suffix-sponge-tosc
symagent repro-paper dobraunig2019suffix-sponge-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
