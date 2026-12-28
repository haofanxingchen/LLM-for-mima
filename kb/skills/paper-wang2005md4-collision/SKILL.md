---
name: paper-wang2005md4-collision
description: "Paper reproduction playbook for Xiaoyun Wang, Xuejia Lai, Dengguo Feng, Hui Chen, Xiuyuan Yu (2005, wang2005md4-collision) - Cryptanalysis of the Hash Functions MD4 and RIPEMD"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MD4, 1.3-H, wang2005md4-collision]
---

# 论文复现指南：Cryptanalysis of the Hash Functions MD4 and RIPEMD（2005）

## 1. 论文信息与边界声明
- **论文**：Xiaoyun Wang, Xuejia Lai, Dengguo Feng, Hui Chen, Xiuyuan Yu, *"Cryptanalysis of the Hash Functions MD4 and RIPEMD"*（EUROCRYPT 2005，2005；库内 slug `wang2005md4-collision`）。
- **原始链接**：https://doi.org/10.1007/11426639_1
- **关联算法**：`md4`｜分类：`1.3-H`。
- **严格边界**：Live MD4 signed-bit NAF modular differential and 100% single-/multi-step Round-2 message modification preserving steps 1..15.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Breaks full MD4 in ~2^8 operations and original RIPEMD via signed-bit modular differential paths and single-/multi-step message modification.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_wang2005md4_collision`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.017s`（命令：`symagent repro-paper wang2005md4-collision`）。
- **实测核心指标**：
  - `cipher`: `md4`
  - `method`: `modular-differential-and-multistep-modification`
  - `samples`: `128`
  - `wang_md4_naf_differences`: `{'m[1]': {'mod32_hex': '0x80000000', 'signed_naf': [(31, 1)]}, 'm[2]': {'mod32_hex': '0x70000000', 'signed_naf': [(28, -1), (31, 1)]}, 'm[12]': {'mod32_hex': '0xffff0000', 'signed_naf': [(16, -1)]}}`
  - `random_r1_16cond_pass`: `0`
  - `random_r1_plus_r2_pass`: `0`
  - `single_step_r1_16cond_pass`: `128/128`
  - `multi_step_r2_step16_pass`: `128/128`
  - `multi_step_r1_steps1_to_15_preserved`: `128/128`
  - `md4_kat_verified`: `True`
  - `verified`: `True`
  - `scope_boundary`: `Demonstrates exact Wang-style signed-bit modular differences, 100% single-step Round-1 modification, and 100% multi-step Round-2 (step 16) compensation preserving steps 1..15.`
  - `elapsed_seconds`: `0.017`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2005md4-collision
symagent repro-paper wang2005md4-collision --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
