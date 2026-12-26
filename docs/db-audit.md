# SymAgent 数据库审计

- 数据库：`D:\毕设相关\symagent\data\symagent.sqlite3`
- 大小：25.48 MiB（WAL 0.0 KiB）
- integrity：`ok`
- 外键错误：0
- journal：`wal`

## 记录数

| 表 | 记录数 |
| --- | ---: |
| `ciphers` | 51 |
| `standards` | 56 |
| `papers` | 421 |
| `attacks` | 196 |
| `code_templates` | 60 |
| `method_cards` | 37 |
| `skills` | 219 |
| `experiments` | 127 |
| `runs` | 249 |
| `results` | 484 |
| `events` | 689 |
| `plans` | 16 |
| `evidence` | 145 |
| `llm_usage` | 34 |
| `research_memory` | 130 |
| `game_sessions` | 0 |
| `agent_sessions` | 3 |
| `tasks` | 122 |
| `test_vectors` | 138 |

## 健康检查

- FTS：1162 / 1162（ok）
- 索引：25 / 25
- 论文别名：11 / 11 已解析
- 论文标题重复组：0
- 论文 URL 重复组：0
- 攻击结果重叠组：6
- 完全重复攻击组：0
- 陈旧 running 实验：0
- 未签名证据：0

## 问题

| 级别 | 代码 | 说明 |
| --- | --- | --- |
| info | `attack_overlap` | 6 attack groups share cipher/type/rounds but are not exact duplicates; review models/sources |
| info | `missing_report` | 3 experiments have no report path |
