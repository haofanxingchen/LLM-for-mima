# SymAgent 数据库审计

- 数据库：`D:\毕设相关\symagent-github\data\symagent.sqlite3`
- 大小：12.80 MiB（WAL 0.0 KiB）
- integrity：`ok`
- 外键错误：0
- journal：`wal`

## 记录数

| 表 | 记录数 |
| --- | ---: |
| `ciphers` | 43 |
| `standards` | 45 |
| `papers` | 342 |
| `attacks` | 216 |
| `code_templates` | 56 |
| `method_cards` | 26 |
| `experiments` | 165 |
| `runs` | 429 |
| `results` | 646 |
| `events` | 1112 |
| `plans` | 10 |
| `evidence` | 185 |
| `llm_usage` | 0 |
| `research_memory` | 165 |
| `game_sessions` | 0 |
| `agent_sessions` | 0 |
| `tasks` | 122 |
| `test_vectors` | 123 |

## 健康检查

- FTS：850 / 850（ok）
- 索引：25 / 25
- 论文别名：11 / 11 已解析
- 论文标题重复组：0
- 论文 URL 重复组：0
- 攻击结果重叠组：9
- 完全重复攻击组：0
- 陈旧 running 实验：0
- 未签名证据：0

## 问题

| 级别 | 代码 | 说明 |
| --- | --- | --- |
| info | `attack_overlap` | 9 attack groups share cipher/type/rounds but are not exact duplicates; review models/sources |
