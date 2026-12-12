# SymAgent 数据库审计

- 数据库：`D:\毕设相关\symagent\data\symagent.sqlite3`
- 大小：10.65 MiB（WAL 0.0 KiB）
- integrity：`ok`
- 外键错误：0
- journal：`wal`

## 记录数

| 表 | 记录数 |
| --- | ---: |
| `ciphers` | 43 |
| `standards` | 45 |
| `papers` | 307 |
| `attacks` | 188 |
| `code_templates` | 56 |
| `method_cards` | 26 |
| `experiments` | 115 |
| `runs` | 242 |
| `results` | 484 |
| `events` | 612 |
| `plans` | 16 |
| `evidence` | 141 |
| `llm_usage` | 21 |
| `research_memory` | 73 |
| `game_sessions` | 0 |
| `agent_sessions` | 0 |
| `tasks` | 122 |
| `test_vectors` | 121 |

## 健康检查

- FTS：787 / 787（ok）
- 索引：25 / 25
- 论文别名：5 / 5 已解析
- 论文标题重复组：6
- 论文 URL 重复组：4
- 攻击结果重叠组：6
- 完全重复攻击组：0
- 陈旧 running 实验：0
- 未签名证据：0

## 问题

| 级别 | 代码 | 说明 |
| --- | --- | --- |
| warn | `paper_title_duplicates` | 6 duplicate paper titles |
| warn | `paper_url_duplicates` | 4 duplicate paper URLs |
| info | `attack_overlap` | 6 attack groups share cipher/type/rounds but are not exact duplicates; review models/sources |
| info | `missing_report` | 3 experiments have no report path |

## 论文标题重复明细

- Attacks and Remedies for Randomness in AI (and with AI): Cryptanalysis of PHILOX and THREEFRY：`alich2025alphaevolve`, `eprint-2025-2161-philox-threefry`
- CryptanalysisBench: Can LLMs do cryptanalysis?：`cryptanalysisbench2026`, `arxiv-2607-18538-cryptanalysisbench`
- Do LLMs Make Neural Distinguishers Wise?：`arxiv-2606-10692`, `arxiv-2606-10692-llm-neural-distinguishers`
- KryptoPilot: An Open-World Knowledge-Augmented LLM Agent for Automated Cryptographic Exploitation：`kryptopilot2026`, `arxiv-2601-09129-kryptopilot`
- MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates：`eprint-2026-3050`, `eprint-2026-3050-mechcrypto`
- Theoretical Open Problems in Symmetric Cryptography: Verifiable LLM-Guided Analysis：`eprint-2026-1687`, `eprint-2026-1687-pilot-sailor`
