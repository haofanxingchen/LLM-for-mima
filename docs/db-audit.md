# SymAgent 数据库审计

- 数据库：`D:\毕设相关\symagent\data\symagent.sqlite3`
- 大小：8.44 MiB（WAL 0.0 KiB）
- integrity：`ok`
- 外键错误：0
- journal：`wal`

## 记录数

| 表 | 记录数 |
| --- | ---: |
| `ciphers` | 42 |
| `standards` | 38 |
| `papers` | 243 |
| `attacks` | 157 |
| `code_templates` | 30 |
| `experiments` | 57 |
| `runs` | 193 |
| `results` | 382 |
| `events` | 469 |
| `plans` | 16 |
| `evidence` | 113 |
| `llm_usage` | 21 |
| `research_memory` | 73 |
| `game_sessions` | 0 |
| `agent_sessions` | 0 |
| `tasks` | 122 |
| `test_vectors` | 112 |

## 健康检查

- FTS：632 / 632（ok）
- 索引：25 / 25
- 论文别名：5 / 5 已解析
- 论文标题重复组：0
- 论文 URL 重复组：0
- 攻击结果重叠组：7
- 完全重复攻击组：0
- 陈旧 running 实验：0
- 未签名证据：0

## 问题

| 级别 | 代码 | 说明 |
| --- | --- | --- |
| info | `attack_overlap` | 7 attack groups share cipher/type/rounds but are not exact duplicates; review models/sources |
| info | `missing_report` | 3 experiments have no report path |
