# SymAgent 数据库审计

- 数据库：`D:\毕设相关\symagent\data\symagent.sqlite3`
- 大小：5.98 MiB（WAL 0.0 KiB）
- integrity：`ok`
- 外键错误：0
- journal：`wal`

## 记录数

| 表 | 记录数 |
| --- | ---: |
| `ciphers` | 42 |
| `standards` | 38 |
| `papers` | 230 |
| `attacks` | 136 |
| `code_templates` | 30 |
| `experiments` | 57 |
| `runs` | 193 |
| `results` | 382 |
| `events` | 469 |
| `plans` | 16 |
| `evidence` | 107 |
| `llm_usage` | 14 |
| `tasks` | 122 |
| `test_vectors` | 48 |

## 健康检查

- FTS：598 / 598（ok）
- 索引：21 / 21
- 论文别名：5 / 5 已解析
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
