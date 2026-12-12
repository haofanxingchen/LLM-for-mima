# 6 小时自主研究工作清单（2026-12-12 夜）

> 用户去睡觉，要求连续工作约 6 小时，不打扰、不询问。  
> 目标：继续向“新攻击/新区分器”推进，同时允许改进平台与数据库。  
> 原则：不伪造结果；失败就记录负结果并换下一条；每轮至少留下一个可复现产物或明确结论。

## 已完成

- Bel-T-256 参考加密实现与官方测试向量验证（`scripts/belt_ref.py`、`src/symagent/ciphers/belt.py`）。
- 2 轮 IC1/IC2 逐位复现（IC1 5 位、IC2 37 位）。
- 3 轮 BDP 负结果：IC1、IC2、64-active、随机 8/9-active、单分支/分支对。
- 3 轮经验搜索：IC2 全 2^32 立方、6 个 key/base，无共同零位；16 位 C/D 子立方无。
- 2 轮结构化搜索：C bit 17/18 + D byte 0 给 5 位；10-active 变体仍 5 位；没有更好 tradeoff。
- 24 位窗口扫描：105 个窗口，4-key 最多 10 个共同零位；95/103 追加到 20 keys 后为 0。
- A+B 2 轮：C 分支 32 位平衡；3 轮 12-key 交集为空，不能升级为 3 轮。
- Bel-T 入 KB：cipher/standard/literature/2 attacks/experiment #110/#111，平台实现，code template。
- `validate` 0/0，`gaps {}`，`pytest` exit 0，FTS 710/710。

## 下一轮优先级

### A. 3 轮/4 轮新结果（高风险）

1. **BDPT 或 inside-out**
   - 这是唯一可能突破 2 轮 BDP 的方向；
   - 先查 `external/bdpt` 是否能表达 Bel-T 的模加/模减；若不能，记录“不可直接复用”；
   - 不要在没有证明的情况下把经验候选写成积分。
2. **24 位窗口经验扫描**
   - 用 C 工具扫描 128 个连续 24 位窗口，4–8 个 key；
   - 只记录“多 key 共同零位”≥10 的候选；否则记录负结果。
3. **2 轮 10/12-active 结构化搜索**
   - 在 IC1 周围扩展 1–3 个活跃位，找比 5 位更多的平衡位；
   - 用 BDP 精确判定，不靠经验。

### B. 平台/数据库（低风险）

1. 把 `scripts/belt_split.sh` 和 C 工具整理成可复现命令；
2. 为 Bel-T 实验补 `reproduction_check` 证据（contract 目前只是 warn）；
3. 更新 `docs/handover.md`、`docs/scorecard.md`、`docs/knowledge-graph-snapshot.md`；
4. 如果新增 KB 数据，跑 `symagent ingest`、`validate`、`gaps`、`pytest`；
5. 不再为了“清零缺口”而伪造字段。

## 每轮循环

- 读本文件 + `docs/auto-research-log.md`；
- 选一个未完成项，执行；
- 把结果追加到 `docs/auto-research-log.md`（时间、命令、结果、结论）；
- 有代码/文档改动就 commit；
- 若 KB 改动，跑 `symagent ingest`、`validate`、`pytest`；
- 不向用户提问，不发“请确认”之类消息。
