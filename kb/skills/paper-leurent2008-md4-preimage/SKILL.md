---
name: paper-leurent2008-md4-preimage
description: "Paper reproduction playbook for Gaëtan Leurent (2008, leurent2008md4-preimage) - MD4 is Not One-Way"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MD4, 1.1-J, leurent2008md4-preimage]
---

# 论文复现指南：MD4 is Not One-Way（2008）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Leurent, *"MD4 is Not One-Way"*（FSE 2008 (LNCS 5086, pp. 412-428)，2008；库内 slug `leurent2008md4-preimage`）。
- **原始链接**：https://eprint.iacr.org/2008/033
- **关联算法**：`md4`｜分类：`1.1/J`。
- **严格边界**：严格边界：验证 RFC 1320 MD4 全部 3 组官方哈希向量与第 3 轮单步消息字精确求逆机理，不含完整 48 步 2^102 原像搜索。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents the first preimage attack on the full 48-step MD4 hash function with time complexity 2^102 (and 2^96 for pseudo-preimages), disproving MD4 one-wayness.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_516_leurent2008_md4_preimage`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper leurent2008md4-preimage`）。
- **实测核心指标**：
  - `md4_rfc1320_kats_ok`: `True`
  - `round3_word_inverted_exactly`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MD4 使用小端 32 位字与 3 轮不同布尔函数（F/G/H）及常量（0/0x5A827999/0x6ED9EBA1）；单步逆推仅演示第 3 轮可逆性，完整原像仍需多步中间相遇与吸收控制。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper leurent2008md4-preimage
symagent repro-paper leurent2008md4-preimage --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
