---
name: paper-lu2009-xtea-36r
description: "Paper reproduction playbook for Jiqiang Lu (2009, lu2009xtea-36r) - Related-Key Rectangle Attack on 36 Rounds of the XTEA Block Cipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XTEA, 1.1-C, lu2009xtea-36r]
---

# 论文复现指南：Related-Key Rectangle Attack on 36 Rounds of the XTEA Block Cipher（2009）

## 1. 论文信息与边界声明
- **论文**：Jiqiang Lu, *"Related-Key Rectangle Attack on 36 Rounds of the XTEA Block Cipher"*（FSE 2009 / International Journal of Information Security 8(1), pp. 1-11，2009；库内 slug `lu2009xtea-36r`）。
- **原始链接**：https://doi.org/10.1007/s10207-008-0059-9
- **关联算法**：`xtea`｜分类：`1.1/C`。
- **严格边界**：严格边界：验证 XTEA 64 轮参考实现双向加解密一致性，不含 36 轮 2^104 相关密钥矩形攻击。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Mounts a related-key rectangle key-recovery attack on 36 out of 64 rounds of XTEA using 2^63.83 chosen plaintexts and 2^104.33 time, establishing the primary RK benchmark for XTEA.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_526_lu2009_xtea_36r`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper lu2009xtea-36r`）。
- **实测核心指标**：
  - `xtea_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lu2009xtea-36r
symagent repro-paper lu2009xtea-36r --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
