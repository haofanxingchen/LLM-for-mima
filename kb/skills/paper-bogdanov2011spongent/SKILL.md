---
name: paper-bogdanov2011spongent
description: "Paper reproduction playbook for Andrey Bogdanov, Miroslav Knežević, Gregor Leander, Deniz Toz, Kerem Varıcı, Ingrid Verbauwhede (2011, bogdanov2011spongent) - SPONGENT: A Lightweight Hash Function"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPONGENT, lightweight-hash-spn, bogdanov2011spongent]
---

# 论文复现指南：SPONGENT: A Lightweight Hash Function（2011）

## 1. 论文信息与边界声明
- **论文**：Andrey Bogdanov, Miroslav Knežević, Gregor Leander, Deniz Toz, Kerem Varıcı, Ingrid Verbauwhede, *"SPONGENT: A Lightweight Hash Function"*（CHES 2011 (LNCS 6917, pp. 312-325)，2011；库内 slug `bogdanov2011spongent`）。
- **原始链接**：https://eprint.iacr.org/2011/291
- **关联算法**：`spongent`｜分类：`lightweight-hash/spn`。
- **严格边界**：SPONGENT-88/80/8 official BenchSpongent pi[88](0^88) vector, S-box DU/NL/BN, and 2-round CP-SAT differential trail bound; full 45-round hash remains secure.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the SPONGENT family of ultra-lightweight sponge hash functions (Spongent-88/128/160/224/256) built on PRESENT-like 4-bit S-box and bit-permutation layers, including 6-round rebound and differential/linear trail bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_bogdanov2011spongent`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.958s`（命令：`symagent repro-paper bogdanov2011spongent`）。
- **实测核心指标**：
  - `pi88_zero_hex`: `82f3cecf167feb3981c07c`
  - `pi88_zero_matches_official`: `True`
  - `sbox_du`: `4`
  - `sbox_nl`: `4.0`
  - `sbox_diff_branch_number`: `3`
  - `spongent88_2r_diff_prob_log2`: `-4.0`
  - `spongent88_2r_active_sboxes`: `2`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SPONGENT-88/160 左侧注入 lCounter、右侧注入按位反转后的 lCounter，且 pLayer 对最高位 b-1 固定映射至 b-1；不可把 PRESENT-64 的 64 位 pLayer 直接套用到 88/160 位状态。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bogdanov2011spongent
symagent repro-paper bogdanov2011spongent --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
