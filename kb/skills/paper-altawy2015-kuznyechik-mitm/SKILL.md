---
name: paper-altawy2015-kuznyechik-mitm
description: "Paper reproduction playbook for Riham AlTawy, Amr M. Youssef (2015, alTawy2015kuznyechik-mitm) - Meet-in-the-Middle Attacks on Reduced-Round Kuznyechik"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, KUZNYECHIK, 1.1-F, alTawy2015kuznyechik-mitm]
---

# 论文复现指南：Meet-in-the-Middle Attacks on Reduced-Round Kuznyechik（2015）

## 1. 论文信息与边界声明
- **论文**：Riham AlTawy, Amr M. Youssef, *"Meet-in-the-Middle Attacks on Reduced-Round Kuznyechik"*（IEICE Transactions / ePrint 2015/052，2015，库内 slug `alTawy2015kuznyechik-mitm`，链接 `https://eprint.iacr.org/2015/052`）。
- **分类与目标原语**：`1.1-F`（中间相遇（MITM）与双团分析）｜涉及原语：`kuznyechik`。
- **严格边界**：实测 Kuznyechik 1–2 轮 MDS 单字节差分向 16 字节全状态扩散的特性（MITM 多重集分析基础）；非 5 轮完整 MITM 密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：刻画 MDS/GFN 扩散层在单字节或半字节扰动下的活跃度演化与状态覆盖边界，为 MITM 多重集或双团剪枝提供基础。
2. **摘要要点**：Presents meet-in-the-middle key-recovery attacks on 5-round Kuznyechik exploiting byte-level multiset propagation through the MDS linear layer.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper alTawy2015kuznyechik-mitm`，实测耗时 `0.012s`）：
  - `kuznyechik_1r_active_bytes`: `16`
  - `kuznyechik_2r_active_bytes`: `16`
  - `mds_full_diffusion_1r`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper alTawy2015kuznyechik-mitm
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
