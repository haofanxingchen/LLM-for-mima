---
name: paper-tosc2019-deoxys-bdt
description: "Paper reproduction playbook for Boxin Zhao, Xiaoyang Dong, Keting Jia (2019, tosc2019-zhao-deoxys-bdt-11r) - New Related-Tweakey Boomerang and Rectangle Attacks on Deoxys-BC Including BDT Effect"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, DEOXYS-BC, 1.1-C, tosc2019-zhao-deoxys-bdt-11r]
---

# 论文复现指南：New Related-Tweakey Boomerang and Rectangle Attacks on Deoxys-BC Including BDT Effect（2019）

## 1. 论文信息与边界声明
- **论文**：Boxin Zhao, Xiaoyang Dong, Keting Jia, *"New Related-Tweakey Boomerang and Rectangle Attacks on Deoxys-BC Including BDT Effect"*（IACR ToSC 2019(3)，2019，库内 slug `tosc2019-zhao-deoxys-bdt-11r`，链接 `https://doi.org/10.13154/tosc.v2019.i3.121-151`）。
- **分类与目标原语**：`1.1-C`（差分-线性与回旋镖分析）｜涉及原语：`deoxys-bc`。
- **严格边界**：在 4 轮 Deoxys-BC-256 上对比单密钥与相关调柄密钥（RTK2）最小活跃 S 盒数；非 11 轮完整 BDT 回旋镖恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：结合 BCT 均匀度、单密钥/相关调柄活跃 S 盒抵消或降轮差分-线性相关性统计检验（Z 分数与偏差），刻画中间切换层的放大效应。
2. **摘要要点**：将回旋镖差分表（BDT）多轮切换效应纳入自动搜索与复杂度评估，改进 Deoxys-BC 的相关调柄密钥矩形攻击， 推进至 11 轮 Deoxys-BC-256 与 14 轮 Deoxys-BC-384。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper tosc2019-zhao-deoxys-bdt-11r`，实测耗时 `1.168s`）：
  - `deoxys_4r_sk_vs_rtk_verified`: `True`
  - `details`: `{"cipher": "deoxys-bc", "method": "differential", "model": "related-tweakey-TK2", "rounds": 4, "status": "optimal", "min_active_sboxes": ...`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper tosc2019-zhao-deoxys-bdt-11r
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
