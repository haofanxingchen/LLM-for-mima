# 文献自动更新报告（示例）

> 生成时间：2026-12-12T18:07:15；窗口：2025-01-01；源：`crossref`；dry_run=False。
> 这是一次真实运行：1 条 Crossref 结果被启发式分类为 `1.1-E` 并写入 `kb/literature/auto.yaml`。

## 1. 查询计划

| 优先级 | 查询 | 原因 |
| ---: | --- | --- |
| 100 | `integral cryptanalysis` | user-provided |

## 2. 抓取结果

- 各源新增：`crossref=1`
- 错误：0 条

## 3. 自动分类与入库

- 提升到 `kb/literature/auto.yaml`：**1** 条
- 保留在 inbox/github：22 条
- 分类分布：`{'1.1-E': 1}`
- ingest：43 算法 / 45 标准 / 307 文献 / 188 攻击 / 56 模板 / 26 方法卡 / 122 任务

| slug | 标题 | 分类 | 置信度 | 命中词 |
| --- | --- | --- | ---: | --- |
| crossref-10-1186-s42400-024-00302-z | Integral cryptanalysis on reduce-round SAILFISH-I | 1.1-E | 0.65 | integral |

## 4. 边界

- `status: auto` 只表示自动采集 + 启发式分类，**不是 verified**。
- 自动分类基于标题/摘要关键词；最终分类和攻击字段仍需人工或 agent 复核。
- OpenAlex 在这次运行中返回 503；重试后仍失败，错误被记录，未阻塞 Crossref。
