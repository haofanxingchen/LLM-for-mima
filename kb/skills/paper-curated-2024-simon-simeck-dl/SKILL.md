---
name: paper-curated-2024-simon-simeck-dl
description: "Paper reproduction playbook for see DOI (2024, curated-2024-simon-simeck-dl-iot) - Enhancing the MILP/MIQCP-Based Automatic Search for Differential-Linear Distinguishers of IoT-Friendly Block Ciphers Simon and Simeck"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SIMECK, SIMON, 1.1-C, curated-2024-simon-simeck-dl-iot]
---

# 论文复现指南：Enhancing the MILP/MIQCP-Based Automatic Search for Differential-Linear Distinguishers of IoT-Friendly Block Ciphers Simon and Simeck（2024）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Enhancing the MILP/MIQCP-Based Automatic Search for Differential-Linear Distinguishers of IoT-Friendly Block Ciphers Simon and Simeck"*（IEEE Internet of Things Journal，2024，库内 slug `curated-2024-simon-simeck-dl-iot`，链接 `https://doi.org/10.1109/jiot.2024.3486965`）。
- **分类与目标原语**：`1.1-C`（差分-线性与回旋镖分析）｜涉及原语：`simeck`, `simon`。
- **严格边界**：在 4 轮 Simeck32/64 上实测单比特差分-线性相关性（corr > 0.2）；非完整 32 轮 MILP/MIQCP 攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：结合 BCT 均匀度、单密钥/相关调柄活跃 S 盒抵消或降轮差分-线性相关性统计检验（Z 分数与偏差），刻画中间切换层的放大效应。
2. **摘要要点**：改进 SIMON/Simeck 的 MILP/MIQCP 差分-线性自动搜索，面向 IoT 轻量密码； 可作为 SIMON 系列区分器轮数/复杂度的对照。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper curated-2024-simon-simeck-dl-iot`，实测耗时 `0.002s`）：
  - `simeck32_4r_dl_corr`: `0.6094`
  - `samples`: `256`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper curated-2024-simon-simeck-dl-iot
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
