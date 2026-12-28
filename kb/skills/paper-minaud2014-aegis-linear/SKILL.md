---
name: paper-minaud2014-aegis-linear
description: "Paper reproduction playbook for Brice Minaud (2014, minaud2014aegis-linear) - Linear Biases in AEGIS Keystream"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AEGIS, 1.1-B, minaud2014aegis-linear]
---

# 论文复现指南：Linear Biases in AEGIS Keystream（2014）

## 1. 论文信息与边界声明
- **论文**：Brice Minaud, *"Linear Biases in AEGIS Keystream"*（SAC 2014 (LNCS 8781, pp. 290-305)，2014；库内 slug `minaud2014aegis-linear`）。
- **原始链接**：https://eprint.iacr.org/2014/761
- **关联算法**：`aegis`｜分类：`1.1/B`。
- **严格边界**：严格边界：验证 AEGIS-128L IETF 官方测试向量及二次 AND 掩码相关性 1/2 机理，不含 2^140 全密文线性区分实验。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Identifies linear approximations across the quadratic AND mask in AEGIS keystream generation, yielding a full-cipher linear bias of 2^-89 (distinguishing complexity 2^178, plaintext recovery 2^188 < 2^256) for AEGIS-256 and >=2^140 data complexity for AEGIS-128/128L.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_509_minaud2014_aegis_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper minaud2014aegis-linear`）。
- **实测核心指标**：
  - `aegis128l_official_kat_ok`: `True`
  - `and_gate_zero_linear_corr`: `0.5`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AEGIS-128L 每步执行 8 路并行单轮 AES（含 MixColumns，无末轮省略）且消息长度为小端 64 位比特数；密钥承诺（CMT）攻击不等于标准 Nonce 尊重模型下的机密性破译。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper minaud2014aegis-linear
symagent repro-paper minaud2014aegis-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
