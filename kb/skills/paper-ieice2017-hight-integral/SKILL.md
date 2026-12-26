---
name: paper-ieice2017-hight-integral
description: "Paper reproduction playbook for Yuki Funabiki, Yosuke Todo, Takanori Isobe, Masakatu Morii (2017, doi-10-1587-transfun-e102-a-1259) - Improved Integral Attack on HIGHT"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, HIGHT, 1.1-E, doi-10-1587-transfun-e102-a-1259]
---

# 论文复现指南：Improved Integral Attack on HIGHT（2017）

## 1. 论文信息与边界声明
- **论文**：Yuki Funabiki, Yosuke Todo, Takanori Isobe, Masakatu Morii, *"Improved Integral Attack on HIGHT"*（DOI 10.1587/transfun.E102.A.1259，2017，库内 slug `doi-10-1587-transfun-e102-a-1259`，链接 `https://doi.org/10.1587/transfun.E102.A.1259`）。
- **分类与目标原语**：`1.1-E`（积分、立方与可分性分析）｜涉及原语：`hight`。
- **严格边界**：核验 HIGHT 64-bit ARX GFN 双向加解密一致性；非 26 轮完整积分攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：利用非线性层低代数次数（如二次 chi/Ascon S 盒）构造降轮立方零和区分器，验证全状态位零和性质。
2. **摘要要点**：HIGHT is a 64-bit block lightweight cipher, which adopts the ARX-based generalized Feistel network, and it accepts a 128-bit key. It is a standard encryption algorithm in South Korea and also is internationally standardized by ISO/IEC 18033-3. Therefore, many third-party cryptanalyses have been proposed against HIGHT. Impossible differential and integral attacks are applied to reduced-round HIGHT, and especially, the impossible differential attack causes the 27-round attack, which is the current best attack under the single-key setting. In this paper, we propose some improved integral attacks against HIGHT. We first apply the division property to HIGHT and find new 19-round integral characteristics, which are improved by two rounds compared with the previous best ones. We append 9-round key recovery to these characteristics and it enables us to attack 28-round HIGHT. Its time complexity is 2127.02 where 263 chosen plaintexts and 2117 memory are required. Moreover, we can attack 29-round HIGHT if the full codebook is used, where its time and memory complexities are 2126.07 and 2118, respectively. It improves by two rounds compared with the previous best attack.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1587-transfun-e102-a-1259`，实测耗时 `0.0s`）：
  - `hight_roundtrip_ok`: `True`
  - `hight_ct_hex`: `00f418aed94f03f2`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1587-transfun-e102-a-1259
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
