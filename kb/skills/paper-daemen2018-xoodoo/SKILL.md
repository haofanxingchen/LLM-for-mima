---
name: paper-daemen2018-xoodoo
description: "Paper reproduction playbook for Joan Daemen, Seth Hoffert, Gilles Van Assche, Ronny Van Keer (2018, daemen2018xoodoo) - Xoodoo Cookbook"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, XOODOO, 1.3-B, daemen2018xoodoo]
---

# 论文复现指南：Xoodoo Cookbook（2018）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Seth Hoffert, Gilles Van Assche, Ronny Van Keer, *"Xoodoo Cookbook"*（ePrint 2018/767，2018，库内 slug `daemen2018xoodoo`，链接 `https://eprint.iacr.org/2018/767`）。
- **分类与目标原语**：`1.3-B`（对称密码标准规范与核心组件）｜涉及原语：`xoodoo`。
- **严格边界**：精确提取并验证 Xoodoo 3-bit chi 非线性层的 APN 性质（DU=2）与二次代数次数（deg=2）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：端到端核验官方标准测试向量（KAT）与加解密双向一致性，并对 S 盒与线性扩散层进行精确密码学指标审计。
2. **摘要要点**：Xoodoo：384-bit 置换（3×4×32），轮函数由 θ/ρ/ι/χ 组成，强调低延迟与软件/硬件友好； 文档给出轮常数、SPN 结构、差分/线性性质与安全余量说明。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper daemen2018xoodoo`，实测耗时 `0.0s`）：
  - `xoodoo_chi3_du`: `2`
  - `xoodoo_chi3_is_apn`: `True`
  - `xoodoo_chi3_deg`: `2`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper daemen2018xoodoo
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
