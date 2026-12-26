---
name: paper-eprint-2020-1242-gift128
description: "Paper reproduction playbook for Rui Zong, Xiaoyang Dong, Huaifeng Chen, Yiyuan Luo, Si Wang, Zheng Li (2021, eprint-2020-1242) - Towards Key-recovery-attack Friendly Distinguishers: Application to GIFT-128"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GIFT, 1.1-B, eprint-2020-1242]
---

# 论文复现指南：Towards Key-recovery-attack Friendly Distinguishers: Application to GIFT-128（2021）

## 1. 论文信息与边界声明
- **论文**：Rui Zong, Xiaoyang Dong, Huaifeng Chen, Yiyuan Luo, Si Wang, Zheng Li, *"Towards Key-recovery-attack Friendly Distinguishers: Application to GIFT-128"*（ePrint 2020/1242，2021，库内 slug `eprint-2020-1242`，链接 `https://eprint.iacr.org/2020/1242`）。
- **分类与目标原语**：`1.1-B`（线性分析与统计饱和）｜涉及原语：`gift`。
- **严格边界**：精确计算 GIFT 4-bit S 盒完整 LAT 极值与非线性度（NL=4）；非完整 40 轮 GIFT-128 密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：计算 S 盒线性逼近表（LAT）/Walsh 谱极值与非线性度，验证最优线性逼近偏差与多轮统计特征。
2. **摘要要点**：When analyzing a block cipher, the first step is to search for some valid distinguishers, for example, the differential trails in the differential cryptanalysis and the linear trails in the linear cryptanalysis. A distinguisher is advantageous if it can be utilized to attack more rounds and the amount of the involved key bits during the key-recovery process is small, as this leads to a long attack with a low complexity. In this article, we propose a two-step strategy to search for such advantageous distinguishers. This strategy is inspired by the intuition that if a differential is advantageous only when some properties are satisfied, then we can predefine some constraints describing these properties and search for the differentials in the small set.As applications, our strategy is used to analyze GIFT-128, which was proposed in CHES 2017. Based on some 20-round differentials, we give the first 27-round differential attack on GIFT-128, which covers one more round than the best previous result. Also, based on two 17-round linear trails, we give the first linear hull attack on GIFT-128, which covers 22 rounds. In addition, we also give some results on two GIFT-128 based AEADs GIFT-COFB and SUNDAE-GIFT.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2020-1242`，实测耗时 `0.0s`）：
  - `gift_sbox_max_abs_walsh`: `8`
  - `gift_sbox_nonlinearity`: `4`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2020-1242
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
