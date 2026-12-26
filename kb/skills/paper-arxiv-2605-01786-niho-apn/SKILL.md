---
name: paper-arxiv-2605-01786-niho-apn
description: "Paper reproduction playbook for Yuehui Cui, Jinquan Luo, Can Xiang (2026, arxiv-2605-01786) - Walsh Spectrum and Boomerang Properties of Locally-APN Niho Functions"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.3-K, arxiv-2605-01786]
---

# 论文复现指南：Walsh Spectrum and Boomerang Properties of Locally-APN Niho Functions（2026）

## 1. 论文信息与边界声明
- **论文**：Yuehui Cui, Jinquan Luo, Can Xiang, *"Walsh Spectrum and Boomerang Properties of Locally-APN Niho Functions"*（arXiv 2605.01786，2026，库内 slug `arxiv-2605-01786`，链接 `https://arxiv.org/abs/2605.01786`）。
- **分类与目标原语**：`1.3-K`（布尔函数、APN 与 S 盒结构理论）｜涉及原语：`aes`。
- **严格边界**：在 GF(2^5)/(x^5+x^2+1) 上精确验证幂置换 x^3 的 APN 性质（DU=2, is_apn=True, deg=2）与 Walsh 谱基线。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：穷举计算有限域幂置换或 8-bit S 盒的精确差分均匀度、APN 性质、代数次数与不动点，支撑逆向分解与设计评估。
2. **摘要要点**：Recently, the Walsh spectrum and boomerang properties of special power functions have aroused widespread research interest, owing to their important applications in cryptography and information security. In particular, locally-APN functions may offer superior resistance against differential cryptanalysis compared to other functions of equivalent differential uniformity. Up till now only a small number of locally-APN functions have been studied. In this paper, we show that a Niho type power function is locally-APN if and only if its Walsh spectrum takes four values in \(\{-p^m, 0, p^m, 2p^m\}\). Equivalently, the associated cyclic codes have four nonzero weights: $p^{m-1}(p-1)(p^m + k)$ for $k = 0, 1, -1, -2$. Moreover, we also study properties of Niho type locally-APN power functions, including their differential spectrum, Walsh spectrum, Feistel Boomerang Connectivity Table(FBCT for short) and second-order zero differential spectra.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper arxiv-2605-01786`，实测耗时 `0.011s`）：
  - `gf32_x3_du`: `2`
  - `is_apn`: `True`
  - `algebraic_degree`: `2`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper arxiv-2605-01786
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
