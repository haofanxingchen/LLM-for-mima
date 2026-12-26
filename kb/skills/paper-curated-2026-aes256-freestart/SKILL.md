---
name: paper-curated-2026-aes256-freestart
description: "Paper reproduction playbook for Liyuan Tang, Yanzhao Shen, Xiaoyang Dong (2026, curated-2026-aes256-freestart-superbox) - Classical Free-Start Collision Attacks on Full-Round AES-256-DM and AES-256-MMO"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.2-I, curated-2026-aes256-freestart-superbox]
---

# 论文复现指南：Classical Free-Start Collision Attacks on Full-Round AES-256-DM and AES-256-MMO（2026）

## 1. 论文信息与边界声明
- **论文**：Liyuan Tang, Yanzhao Shen, Xiaoyang Dong, *"Classical Free-Start Collision Attacks on Full-Round AES-256-DM and AES-256-MMO"*（IACR TOSC 2026 / ePrint 2026/2959，2026，库内 slug `curated-2026-aes256-freestart-superbox`，链接 `https://eprint.iacr.org/2026/2959`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`aes`。
- **严格边界**：验证 AES 4 轮精确最小活跃 S 盒（25）与 6 轮下界，量化 Davies-Meyer Super-Sbox 自由起始碰撞代价；非 14 轮全碰撞搜索。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：扩展 guess-and-determine rebound 方法，用预计算解决猜测变量冲突，构造全轮 AES-256-DM/MMO 的经典 free-start 碰撞，时间 2^60、内存 2^24。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper curated-2026-aes256-freestart-superbox`，实测耗时 `0.075s`）：
  - `aes_4r_min_active_sboxes`: `25`
  - `aes_6r_min_active_sboxes`: `30`
  - `wide_trail_4r_exact_25`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper curated-2026-aes256-freestart-superbox
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
