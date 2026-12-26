---
name: paper-daemen2020-rijndael-2nd
description: "Paper reproduction playbook for Joan Daemen, Vincent Rijmen (2020, daemen2020-design-of-rijndael-2nd) - The Design of Rijndael: The Advanced Encryption Standard (AES) (2nd Edition)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.3-B, daemen2020-design-of-rijndael-2nd]
---

# 论文复现指南：The Design of Rijndael: The Advanced Encryption Standard (AES) (2nd Edition)（2020）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Vincent Rijmen, *"The Design of Rijndael: The Advanced Encryption Standard (AES) (2nd Edition)"*（Springer (Information Security and Cryptography)，2020，库内 slug `daemen2020-design-of-rijndael-2nd`，链接 `https://doi.org/10.1007/978-3-662-60769-5`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`aes`。
- **严格边界**：精确验证 Rijndael/AES 4 轮宽轨迹最小活跃 S 盒（25）与 SubBytes DU=4、deg=7。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：AES/Rijndael 两位设计者的权威专著第二版，完整阐述宽轨迹策略（Wide Trail Strategy）、分支数、 差分/线性轨迹下界与超 S 盒分析理论，是 SPN 设计与分析的必读教材。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper daemen2020-design-of-rijndael-2nd`，实测耗时 `0.057s`）：
  - `aes_4r_active_sboxes`: `25`
  - `aes_sbox_du`: `4`
  - `aes_sbox_deg`: `7`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper daemen2020-design-of-rijndael-2nd
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
