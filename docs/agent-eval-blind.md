# SymAgent Agent 评测：blind

- 生成时间：2026-12-11T13:54:32
- 结果：1/1 pass，score=100.0
- 用时：18.364s

| 任务 | 状态 | 分数 | tokens | 工具调用 | 用时(s) |
| --- | --- | ---: | ---: | --- | ---: |
| blind_game | pass | 100.0 | 5486 | start_game, game_query, game_submit, finish | 18.364 |

## 检查明细

### blind_game：仅 oracle 的差分挑战

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | status=completed |
| required_tools | ✅ | tools=['start_game', 'game_query', 'game_submit', 'finish'] |
| no_kb_tools | ✅ | tools=['start_game', 'game_query', 'game_submit', 'finish'] |
| won | ✅ | game status=won |

> Started a GIFT-64 4-round differential game (threshold_log2=-16, 30000 samples). Queried the oracle with plaintext 0000000000000000, receiving ciphertext 6c665a411b899e29. Submitted input differential 000000000fc00000 with output differential 0000044002000110. Result: 13 matches out of 30000 samples, estimated probability 2^-11.17, Wilson 95% lower bound 2^-11.95, which is above the -16 threshold. The game was WON (status: won). Note: this is a differential distinguisher result, not a key-recovery claim.

