# 6 小时自主研究工作清单（2026-12-12 夜）

> 用户去睡觉，要求连续工作约 6 小时，不打扰、不询问。  
> 目标：继续向“新攻击/新区分器”推进，同时允许改进平台与数据库。  
> 原则：不伪造结果；失败就记录负结果并换下一条；每轮至少留下一个可复现产物或明确结论。

## 当前起点

- 已复现 Bel-T-256 的 2 轮 IC1（5 个平衡位）和 IC2（37 个平衡位）。
- 已确认：在测试的输入模式下，3 轮 BDP 没有平衡位。
- 文档：`docs/belt-256-integral-notes.md`
- 求解脚本：`scripts/highs_lp_balanced.py`

## 优先级 A：Bel-T 新区分器

1. **实现 Bel-T-256 参考加密**
   - 从 `external/belt256/Bel-T.py` 的轮函数和 `G_r` 定义还原加密；
   - 找到官方测试向量并验证；
   - 若没有测试向量，至少用 MILP 模型的 2 轮传播结果做一致性检查。
2. **经验 3 轮积分搜索**
   - 对 16/20/24 活跃位的输入集合，枚举 2^16–2^24 个明文，随机多密钥求输出 XOR；
   - 记录在多个密钥下都为 0 的位（经验候选）；
   - 用 BDP/BDPT 尝试证明候选；证不了就标“经验候选”，不能写成定理。
3. **BDPT / inside-out**
   - 若找到经验候选，优先为它构造 BDPT 或 inside-out 证明；
   - 若找不到候选，尝试从 IC1/IC2 的 2 轮模式做结构化变形（翻转常数位、移动活跃 nibble）。
4. **4 轮攻击可行性**
   - 若拿到 3 轮区分器，按 SAC 2018 的密钥恢复框架估算 4 轮攻击的数据/时间；
   - 只记录可验证的复杂度，不硬编数字。

## 优先级 B：平台/数据库

1. 把 Bel-T 加入 KB（cipher / standard / literature / attack / experiment），跑 `symagent ingest`、`validate`、`db-audit`；
2. 把 Bel-T 复现记录为实验（如果 cipher_slug 能合法关联）；
3. 补 `balanced_bits` / `access_model` 字段（仅在有出处时）；
4. 更新 `docs/handover.md`、`docs/scorecard.md`、`docs/knowledge-graph-snapshot.md`。

## 每轮循环

- 读本文件 + `docs/auto-research-log.md`；
- 选一个未完成项，执行；
- 把结果追加到 `docs/auto-research-log.md`（时间、命令、结果、结论）；
- 有代码/文档改动就 commit；
- 若 KB 改动，跑 `symagent ingest`、`validate`、`pytest`；
- 不向用户提问，不发“请确认”之类消息。
