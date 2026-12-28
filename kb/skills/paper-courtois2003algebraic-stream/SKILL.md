---
name: paper-courtois2003algebraic-stream
description: "Paper reproduction playbook for Nicolas T. Courtois, Willi Meier (2003, courtois2003algebraic-stream) - Algebraic Attacks on Stream Ciphers with Linear Feedback"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-V1, TRIVIUM, 1.2-F, courtois2003algebraic-stream]
---

# 论文复现指南：Algebraic Attacks on Stream Ciphers with Linear Feedback（2003）

## 1. 论文信息与边界声明
- **论文**：Nicolas T. Courtois, Willi Meier, *"Algebraic Attacks on Stream Ciphers with Linear Feedback"*（EUROCRYPT 2003，2003；库内 slug `courtois2003algebraic-stream`）。
- **原始链接**：https://doi.org/10.1007/3-540-39200-9_21
- **关联算法**：`grain-v1`, `trivium`｜分类：`1.2-F`。
- **严格边界**：Live GF(2) Boolean Algebraic Immunity annihilator solver and Courtois-Meier linearized 16-bit LFSR exact initial-state recovery.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces low-degree annihilators and Algebraic Immunity AI(f) to reduce high-degree nonlinear LFSR filter/combiner equations into tractable linearized GF(2) systems.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_courtois2003algebraic_stream`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.021s`（命令：`symagent repro-paper courtois2003algebraic-stream`）。
- **实测核心指标**：
  - `method`: `courtois-meier-algebraic-stream-attack`
  - `lfsr_length`: `16`
  - `filter_degree`: `3`
  - `filter_ai_profile`: `{'name': 'degree3-balanced-filter', 'n_vars': 4, 'theoretical_max_ai': 2, 'algebraic_immunity': 1, 'annihilator_relation': 'f*g=0', 'annihilator_terms': ['x0'], 'verified': True, 'elapsed_seconds': 0.0001}`
  - `geffe_combiner_ai_profile`: `{'name': 'geffe-combiner-3var', 'n_vars': 3, 'theoretical_max_ai': 2, 'algebraic_immunity': 2, 'annihilator_relation': 'f*g=0', 'annihilator_terms': ['x0', 'x0*x1'], 'verified': True, 'elapsed_seconds': 0.0001}`
  - `linearized_variables`: `136`
  - `equations_collected`: `525`
  - `keystream_bits_used`: `320`
  - `secret_state_hex`: `0xed9c`
  - `recovered_state_hex`: `0xed9c`
  - `verified`: `True`
  - `scope_boundary`: `Live Courtois-Meier degree-<=2 annihilator linearization on 16-bit primitive LFSR with degree-3 filter; recovers 100% exact secret initial state in milliseconds.`
  - `elapsed_seconds`: `0.0213`

## 4. 复现注意事项与易错陷阱
- Grain v1 (eSTREAM 硬件胜出者) 同步迭代 80 位 LFSR 与 80 位 NFSR 并经 5 变量过滤函数 h(x) 输出，须执行 160 拍预热（输出反馈回 LFSR/NFSR）后才输出正式密钥流。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper courtois2003algebraic-stream
symagent repro-paper courtois2003algebraic-stream --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
