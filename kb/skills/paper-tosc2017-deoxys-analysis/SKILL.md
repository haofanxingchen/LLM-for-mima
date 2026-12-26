---
name: paper-tosc2017-deoxys-analysis
description: "Paper reproduction playbook for Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song (2017, tosc2017-cid-deoxys-analysis) - A Security Analysis of Deoxys and its Internal Tweakable Block Ciphers"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, DEOXYS-BC, 1.1-A, tosc2017-cid-deoxys-analysis]
---

# 论文复现指南：A Security Analysis of Deoxys and its Internal Tweakable Block Ciphers（2017）

## 1. 论文信息与边界声明
- **论文**：Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song, *"A Security Analysis of Deoxys and its Internal Tweakable Block Ciphers"*（IACR ToSC 2017(3)，2017，库内 slug `tosc2017-cid-deoxys-analysis`，链接 `https://doi.org/10.13154/tosc.v2017.i3.73-107`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`deoxys-bc`。
- **严格边界**：在 4 轮 Deoxys-BC-256 单密钥模型下核验最小活跃 S 盒下界；非完整 14 轮攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：对 CAESAR 候选/胜出算法 Deoxys 及其底层可调分组密码 Deoxys-BC-256/384 展开首个系统第三方分析， 使用 MILP 构建相关调柄密钥回旋镖路径并给出 10 轮 Deoxys-BC-256 密钥恢复攻击。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper tosc2017-cid-deoxys-analysis`，实测耗时 `18.415s`）：
  - `deoxys_sk_4r_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper tosc2017-cid-deoxys-analysis
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
