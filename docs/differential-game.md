# 差分区分器挑战（安全游戏最小层）

> 代码：`src/symagent/game.py`
> 命令：`symagent game-start/query/submit/list/show`
> Agent 工具：`start_game` / `game_query` / `game_submit`
> 相关论文：CryptanalysisBench（安全游戏 + 自动验证）

## 1. 为什么加这一层

平台之前的结果都是“搜索到一个特征/下界”，再由独立复核确认；这仍然是**离线计算**。安全游戏层把结果变成：

```text
隐藏密钥的 oracle
  → 允许查询的交互
  → 提交攻击/区分器
  → 新样本统计验证
  → won / lost
```

这和 CryptanalysisBench 的“adversary scripts vs challenger”方向一致，但范围刻意缩小。

## 2. 当前范围

| 项 | 当前 |
| --- | --- |
| 算法 | GIFT-64（支持 1–12 轮） |
| 游戏类型 | 差分区分器（differential distinguisher） |
| 秘密 | 随机 128-bit 密钥 |
| oracle | `game-query <session> <plaintext>`，有查询预算 |
| 提交 | `input_diff` / `output_diff`（64-bit hex） |
| 验证 | 在**同一隐藏密钥**上采样新明文，Wilson 95% 下界 > 阈值 |
| 胜利含义 | 该输入/输出差分在指定轮数上可区分；**不是完整密钥恢复** |

## 3. 协议

```text
game-start
  → 生成 key/session/threshold/query_budget
game-query (可选)
  → 用隐藏密钥加密 chosen plaintext
game-submit
  → 采样 N 个 x，计算 (E(x) xor E(x^α)) == β 的频率
  → 计算 Wilson 95% 下界
  → lower > 2^threshold ? won : lost
  → 写 game_result 证据
```

默认阈值 `-4 * rounds`：

| 轮数 | 默认阈值 |
| ---: | ---: |
| 3 | 2^-12 |
| 4 | 2^-16 |
| 5 | 2^-20 |
| 6 | 2^-24 |

这个阈值是“挑战难度”，不是安全强度。GIFT-64 4 轮已知最优差分特征约 2^-11.4；用默认 2^-16 可以通过。

## 4. 命令

```powershell
# 开始 4 轮挑战（可复现测试用固定 key；正式使用不要传 --key）
symagent game-start --rounds 4 --threshold -16 --budget 2000 --samples 30000
symagent game-start --rounds 4 --key 00000000000000000000000000000000 --json

# 查询 oracle
symagent game-query 1 0000000000000000

# 提交差分
symagent game-submit 1 --input-diff 000000000fc00000 --output-diff 0000044002000110 --samples 30000 --seed 123

# 查看
symagent game-list
symagent game-show 1
```

实测（固定 key，4 轮，已知特征）：

```text
estimate = 2^(-11.550747)
95% lower = 2^(-12.431133)
threshold = 2^(-16)
won = True
```

这说明“已知特征 + 新样本统计验证”的闭环成立。

## 5. Agent 集成

工具：

```json
{"name": "start_game", "arguments": {"rounds": 4, "threshold_log2": -16}}
{"name": "game_query", "arguments": {"session": "1", "plaintext": "0000000000000000"}}
{"name": "game_submit", "arguments": {"session": "1", "input_diff": "...", "output_diff": "..."}}
```

一个完整 agent 任务可以是：

1. `get_research_context(gift, differential)` 读基准；
2. `run_experiment` 或 `run_hull` 找候选路径；
3. `start_game` 创建挑战；
4. `game_query` 少量确认 oracle；
5. `game_submit` 提交；
6. `check_claim_contract` 写结果边界。

注意：当前 agent 还能直接读平台分析结果，所以这个游戏更像“验证层”，不是盲测能力评测。要变成盲测，应隐藏 KB/分析工具，只暴露 oracle。

## 6. 安全边界

**这不是生产安全 oracle。** 密钥以明文存在本地 SQLite 的 `game_sessions.key_hex`，因为这是一个本地教学/研究演示：

- 同机进程/数据库读取者可以拿到 key；
- 没有 Docker/容器隔离；
- 没有网络 API 限流；
- 没有第三方时间戳；
- 统计验证使用同一 key，不是新 key 重放（可扩展）。

论文中应写成“本地差分挑战/自动验证层”，不要写成“安全评测服务”。

## 7. 与 CryptanalysisBench 的差距

| 能力 | CryptanalysisBench | 本平台 |
| --- | --- | --- |
| 任务数 | 191，六个 primitive 家族 | GIFT-64 差分，单类 |
| 安全游戏 | TKR/IND-CPA/IND-CCA/forgery/collision | 差分区分器 |
| 验证 | 独立 challenger 容器 + HTTP + 20 次重放 | 本地 SQLite + 单次统计 |
| 攻击脚本 | 自包含脚本 | 差分对提交 |
| 论文级新攻击 | 支持 | 不支持 |

因此它适合作为**平台内的自动验证入口**，不是 CryptanalysisBench 替代品。

## 8. 下一步

1. 支持 PRESENT/SPECK 的 reduced-round oracle（需要给 cipher 类加 rounds 参数或统一包装）；
2. 加入密钥恢复游戏（缩小的 key space 或 partial-key guess）；
3. 把游戏 session 做成独立进程/HTTP controller，key 不落 SQLite；
4. 多次独立 session 重放，统计 false positive；
5. 与 `agent-eval` 结合，做“盲测：只给 oracle，不给 KB 分析结果”的任务。
