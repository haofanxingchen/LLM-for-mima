---
name: paper-fse1996-ripemd128-design
description: "Paper reproduction playbook for Hans Dobbertin, Antoon Bosselaers, Bart Preneel (1996, fse1996-dobbertin-ripemd160-128) - RIPEMD-160: A Strengthened Version of RIPEMD (incl. RIPEMD-128)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RIPEMD128, 1.2-I, fse1996-dobbertin-ripemd160-128]
---

# 论文复现指南：RIPEMD-160: A Strengthened Version of RIPEMD (incl. RIPEMD-128)（1996）

## 1. 论文信息与边界声明
- **论文**：Hans Dobbertin, Antoon Bosselaers, Bart Preneel, *"RIPEMD-160: A Strengthened Version of RIPEMD (incl. RIPEMD-128)"*（FSE 1996 / LNCS 1039，1996，库内 slug `fse1996-dobbertin-ripemd160-128`，链接 `https://homes.esat.kuleuven.be/~bosselae/ripemd160/pdf/AB-9601/AB-9601.pdf`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`ripemd128`。
- **严格边界**：核验 ISO/IEC 10118-3 官方 RIPEMD-128 测试向量及双线 64 步 ARX 压缩架构规范。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：Introduces the strengthened dual-line hash functions RIPEMD-160 and RIPEMD-128 (Section 3.2), specifying the 64-step left/right compression lines, round constants, message index permutations, and reference test vectors.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper fse1996-dobbertin-ripemd160-128`，实测耗时 `0.0s`）：
  - `iso10118_kats_passed`: `3`
  - `digest_bits`: `128`
  - `dual_line_steps`: `64`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper fse1996-dobbertin-ripemd160-128
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
