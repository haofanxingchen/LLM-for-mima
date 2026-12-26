---
name: paper-eprint-2012-422-twine-biclique
description: "Paper reproduction playbook for Mustafa Çoban, Ferhat Karakoç, Özkan Boztaş (2012, eprint-2012-422) - Biclique Cryptanalysis of TWINE"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, TWINE, 1.1-F, eprint-2012-422]
---

# 论文复现指南：Biclique Cryptanalysis of TWINE（2012）

## 1. 论文信息与边界声明
- **论文**：Mustafa Çoban, Ferhat Karakoç, Özkan Boztaş, *"Biclique Cryptanalysis of TWINE"*（ePrint 2012/422，2012，库内 slug `eprint-2012-422`，链接 `https://doi.org/10.1007/978-3-642-35404-5_5`）。
- **分类与目标原语**：`1.1-F`（中间相遇（MITM）与双团分析）｜涉及原语：`twine`。
- **严格边界**：精确核验 TWINE 4-bit S 盒的 DU=4 与代数次数 3；非完整 36 轮双团密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：刻画 MDS/GFN 扩散层在单字节或半字节扰动下的活跃度演化与状态覆盖边界，为 MITM 多重集或双团剪枝提供基础。
2. **摘要要点**：TWINE is a lightweight block cipher proposed at ECRYPT Workshop on Lightweight Cryptography 2011, Belgium. The cipher consists of 36 rounds and has two versions TWINE-80 and TWINE-128 supporting key lengths of 80 and 128 bits, respectively. The block length of the two versions is 64-bit. In this paper, we present the first single-key attacks on the both versions of the cipher. In these attacks, we use the recently developed biclique technique. The complexities of the attacks on TWINE-80 and TWINE-128 are $2^{79.10}$ and $2^{126.82}$ respectively and the data requirement for the two attacks is $2^{60}$.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2012-422`，实测耗时 `0.002s`）：
  - `twine_sbox_du`: `4`
  - `twine_sbox_deg`: `3`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2012-422
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
