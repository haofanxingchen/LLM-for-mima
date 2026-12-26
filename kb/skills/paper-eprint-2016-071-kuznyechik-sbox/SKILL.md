---
name: paper-eprint-2016-071-kuznyechik-sbox
description: "Paper reproduction playbook for Alex Biryukov, Léo Perrin, Aleksei Udovenko (2016, eprint-2016-071-reverse-eng-kuznyechik) - Reverse-Engineering the S-Box of Streebog, Kuznyechik and STRIBOBr1"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, KUZNYECHIK, 1.3-K, eprint-2016-071-reverse-eng-kuznyechik]
---

# 论文复现指南：Reverse-Engineering the S-Box of Streebog, Kuznyechik and STRIBOBr1（2016）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Léo Perrin, Aleksei Udovenko, *"Reverse-Engineering the S-Box of Streebog, Kuznyechik and STRIBOBr1"*（EUROCRYPT 2016 / ePrint 2016/071，2016，库内 slug `eprint-2016-071-reverse-eng-kuznyechik`，链接 `https://eprint.iacr.org/2016/071`）。
- **分类与目标原语**：`1.3-K`（布尔函数、APN 与 S 盒结构理论）｜涉及原语：`kuznyechik`。
- **严格边界**：完整计算 Kuznyechik/Streebog 8-bit S 盒 pi 的精确差分均匀度（8）、非线性度（100）、代数次数（7）与不动点数。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：穷举计算有限域幂置换或 8-bit S 盒的精确差分均匀度、APN 性质、代数次数与不动点，支撑逆向分解与设计评估。
2. **摘要要点**：利用仿射/CCZ 等价与代数分解技术对俄罗斯国标 Streebog/Kuznyechik 未公开来源的 8-bit S 盒进行逆向工程， 首次揭示其隐藏的 2 轮有限域 Feistel 结构，成为 S 盒后门检测与 sboxU 工具链的经典范例。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2016-071-reverse-eng-kuznyechik`，实测耗时 `0.01s`）：
  - `sbox_bijective`: `True`
  - `differential_uniformity`: `8`
  - `algebraic_degree`: `7`
  - `min_coordinate_degree`: `7`
  - `fixed_points`: `0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2016-071-reverse-eng-kuznyechik
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
