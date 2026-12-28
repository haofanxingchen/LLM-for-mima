---
name: paper-kelsey2016tuplehash-parallelhash
description: "Paper reproduction playbook for John Kelsey, Shu-jen Chang, Ray Perlner (2016, kelsey2016tuplehash-parallelhash) - Domain Separation and Multi-Input Indifferentiability of TupleHash and ParallelHash in SP 800-185"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TUPLEHASH, PARALLELHASH, 1.3-K, kelsey2016tuplehash-parallelhash]
---

# 论文复现指南：Domain Separation and Multi-Input Indifferentiability of TupleHash and ParallelHash in SP 800-185（2016）

## 1. 论文信息与边界声明
- **论文**：John Kelsey, Shu-jen Chang, Ray Perlner, *"Domain Separation and Multi-Input Indifferentiability of TupleHash and ParallelHash in SP 800-185"*（NIST SP 800-185 Sections 5 & 6，2016；库内 slug `kelsey2016tuplehash-parallelhash`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-185-TP
- **关联算法**：`tuplehash`, `parallelhash`｜分类：`1.3-K`。
- **严格边界**：Verifies TupleHash128/256 eliminates ('ab','c') vs ('a','bc') concatenation ambiguity and matches PyCryptodome bit-for-bit.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies TupleHash128/256 and ParallelHash128/256 with unambiguous encode_string, left_encode, and right_encode framing over cSHAKE.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_kelsey2016tuplehash_parallelhash`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper kelsey2016tuplehash-parallelhash`）。
- **实测核心指标**：
  - `concat_ambiguity_eliminated`: `True`
  - `pycryptodome_exact`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- TupleHash128/256 (SP 800-185 §5) 通过对每个分量前置 encode_string(X_i) 彻底阻断 ('ab','c') 与 ('a','bc') 拼接碰撞，且末尾必须附 right_encode(L)（XOF 模式附 right_encode(0)）。
- ParallelHash128/256 (SP 800-185 §6) 块大小 B 经 left_encode(B) 显式编入根海绵，不同 B 值输出完全域分离；叶节点必须调用空前缀 cSHAKE（等价于 SHAKE）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelsey2016tuplehash-parallelhash
symagent repro-paper kelsey2016tuplehash-parallelhash --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
