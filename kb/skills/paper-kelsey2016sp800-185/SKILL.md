---
name: paper-kelsey2016sp800-185
description: "Paper reproduction playbook for John Kelsey, Shu-jen Chang, Ray Perlner (2016, kelsey2016sp800-185) - SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash (NIST SP 800-185)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CSHAKE, KMAC, SHA3, 1.3-K, kelsey2016sp800-185]
---

# 论文复现指南：SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash (NIST SP 800-185)（2016）

## 1. 论文信息与边界声明
- **论文**：John Kelsey, Shu-jen Chang, Ray Perlner, *"SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash (NIST SP 800-185)"*（NIST Special Publication 800-185，2016；库内 slug `kelsey2016sp800-185`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-185
- **关联算法**：`cshake`, `kmac`, `sha3`｜分类：`1.3-K`。
- **严格边界**：Verifies NIST SP 800-185 cSHAKE128 and KMAC128 official samples and bytepad domain separation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes customizable SHAKE (cSHAKE128/256) and single-pass keyed sponge MAC (KMAC128/256) with unambiguous left_encode/bytepad domain separation.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_kelsey2016sp800_185`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper kelsey2016sp800-185`）。
- **实测核心指标**：
  - `cshake128_ok`: `True`
  - `kmac128_ok`: `True`
  - `domain_separated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- cSHAKE128/256 (SP 800-185) 在 N 与 S 均为空串时退化回标准 SHAKE（域分隔符 0x1F），非空时须执行 bytepad(encode_string(N)||encode_string(S), rate) 并切换域分隔符为 0x04。
- KMAC128/256 基于 cSHAKE 以 N='KMAC' 构造，且在消息尾部必须附加 right_encode(L) 防止不同输出长度间的前缀碰撞（XOF 模式则附加 right_encode(0)）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelsey2016sp800-185
symagent repro-paper kelsey2016sp800-185 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
