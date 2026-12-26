---
name: paper-hell2006-grain128
description: "Paper reproduction playbook for Martin Hell, Thomas Johansson, Alexander Maximov (2006, hell2006grain128) - A Stream Cipher Proposal: Grain-128"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GRAIN-128, 1.3-G, hell2006grain128]
---

# 论文复现指南：A Stream Cipher Proposal: Grain-128（2006）

## 1. 论文信息与边界声明
- **论文**：Martin Hell, Thomas Johansson, Alexander Maximov, *"A Stream Cipher Proposal: Grain-128"*（IEEE ISIT 2006，2006，库内 slug `hell2006grain128`，链接 `https://www.ecrypt.eu.org/stream/p3ciphers/grain/Grain128_p3.pdf`）。
- **分类与目标原语**：`1.3-G`（流密码标准设计与规范）｜涉及原语：`grain-128`。
- **严格边界**：核验 Grain-128 流密码全零密钥/IV 初始化后的 16 字节密钥流生成。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验官方流密码规范、初始化流程与密钥流输出一致性。
2. **摘要要点**：Grain-128：128-bit LFSR + 128-bit NLFSR 的轻量流密码，面向更低功耗与更短密钥初始化； 说明初始化轮数、输出函数与硬件面积权衡。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper hell2006grain128`，实测耗时 `0.001s`）：
  - `grain128_ks_hex`: `f09b7bf7d7f6b5c2de2ffc73ac21397f`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper hell2006grain128
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
