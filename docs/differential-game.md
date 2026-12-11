# 安全游戏层（差分 / TKR / IND-CPA）

> 代码：`src/symagent/game.py` + `src/symagent/game_controller.py`
> 命令：`symagent game-start/query/submit/submit-key/challenge/guess/replay/list/show`
> Agent 工具：`start_game` / `game_query` / `game_submit` / `game_submit_key` / `game_challenge` / `game_guess` / `game_replay`
> 相关论文：CryptanalysisBench（安全游戏 + 自动验证）

## 1. 为什么加这一层

平台之前的结果都是“搜索到一个特征/下界”，再由独立复核确认；这仍然是**离线计算**。安全游戏层把结果变成：

```text
独立 controller（key 只在内存）
  → 允许查询的 oracle
  → 提交攻击/区分器/猜测
  → 新样本统计验证
  → won / lost → 证据
```

这和 CryptanalysisBench 的“adversary scripts vs challenger”方向一致，但范围刻意缩小。

## 2. 当前游戏类型

| 游戏 | 目标 | 验证 |
| --- | --- | --- |
| `differential` | 找一个高概率差分对 (α, β) | 新明文采样，Wilson 95% 下界 > 阈值 |
| `tkr` | 恢复缩放密钥空间中的完整密钥 | 提交 key hex，与 controller 内存 key 比较 |
| `ind-cpa` | 区分 challenge ciphertext 对应 m0 还是 m1 | 20 轮独立 challenge，≥17 次正确 |

支持算法：

| 算法 | 轮数 | 备注 |
| --- | --- | --- |
| GIFT-64 | 1–12 | 原生 `rounds` 参数 |
| PRESENT-80/128 | 1–31 | `PresentCipher(rounds=...)`；减少轮为 r 个完整 S/P 轮，无 final key |
| SPECK | 1–32 | 通过 `SpeckCipher(word_bits, rounds)`，如 `SPECK32/64` |

## 3. Controller 架构

```text
symagent CLI / agent tool
  → HTTP localhost
  → symagent.game_controller (独立进程，内存 session/key)
  → SQLite 只存公开元数据/结果（game_sessions）
```

- `game-start` 首次调用会自动启动 controller（随机端口），配置写入 `data/game-controller.json`；
- 也可以前台运行：`symagent game-controller --port 8765`，然后用 `SYMAGENT_GAME_URL=http://127.0.0.1:8765` 指定；
- `symagent game-controller-stop` 停止自动启动的 controller；
- 测试/无进程模式：`SYMAGENT_GAME_INPROC=1`，使用同进程 `ControllerState`，key 仍不写 SQLite。

**SQLite 中没有 key/seed。** `game_sessions` 只有：
`game_type, cipher, rounds, variant, key_bits, controller_url, controller_session, threshold, query_budget, queries_used, trials, wins, status, result_json, ...`

## 4. 差分游戏

```powershell
symagent game-start --game differential --cipher gift --rounds 4 --threshold -16 --samples 30000
symagent game-query <id> 0000000000000000
symagent game-submit <id> --input-diff 000000000fc00000 --output-diff 0000044002000110 --samples 30000
symagent game-replay <id> --trials 3     # 新 key 独立重放 3 次
```

实测（固定 key，4 轮 GIFT）：

```text
estimate = 2^(-11.550747)
95% lower = 2^(-12.431133)
threshold = 2^(-16)
won = True
```

默认阈值 `-4 * rounds`：3 轮 2^-12、4 轮 2^-16、5 轮 2^-20、6 轮 2^-24。阈值是挑战难度，不是安全强度。

## 5. TKR（缩放密钥空间）

```powershell
symagent game-start --game tkr --cipher gift --rounds 4 --key-bits 16 --key <known_key_for_test>
symagent game-query <id> 0000000000000000
symagent game-submit-key <id> --key <full_key_hex>
```

- key 由 16-bit seed 派生到完整密钥（GIFT 16B / PRESENT 10B / SPECK 8B），所以可以暴力搜索；
- 这是 **scaled TKR**，不是对完整 80/128-bit 密钥的攻击；
- 正式使用时不要传 `--key`，让 controller 随机生成 seed。

## 6. IND-CPA（猜测游戏）

```powershell
symagent game-start --game ind-cpa --cipher gift --rounds 1 --trials 20
symagent game-challenge <id> --m0 0000000000000000 --m1 1111111111111111
symagent game-guess <id> --bit 0
```

- 每轮提交两个等长消息，controller 随机选一个加密；
- 20 轮中正确 ≥17 轮为 won；
- 对安全轮数，正确率应接近 50%；对极低轮数，差分/线性区分器可能赢；
- 当前没有强制“只给 oracle、不给 KB”的盲测模式，agent 仍可读平台分析结果。

## 7. 独立重放

`game-replay` 只对 differential 会话生效：

```powershell
symagent game-replay <id> --trials 5
```

每次用**新 key**创建新 controller session，重新提交同一差分，报告 `wins/trials/win_rate`，写 `game_replay` 证据。这比单次 `won` 更接近“稳定区分器”。

TKR/IND-CPA 的“重放”需要解题策略，而不是固定答案；当前未实现自动策略重放。

## 8. 安全边界

**这不是生产安全 oracle。** Controller 是本地进程：

- key 只在 controller 内存，不在 SQLite；支持 `X-Game-Token` 与 Docker 部署，见 `docs/game-controller-docker.md`；
- 但默认无 TLS/细粒度认证/容器资源隔离；Docker 模板只是基础，不是生产安全服务；
- 没有第三方时间戳；
- differential 验证使用同一 key 重新采样；跨 key 稳定性由 `game-replay` 近似；
- IND-CPA/TKR 是教学/研究游戏，不是安全证明。

论文中应写成“本地安全游戏/自动验证层”，不要写成“安全评测服务”。

## 9. 与 CryptanalysisBench 的差距

| 能力 | CryptanalysisBench | 本平台 |
| --- | --- | --- |
| 任务数 | 191，六个 primitive 家族 | 3 类游戏，3 个算法 |
| 安全游戏 | TKR/IND-CPA/IND-CCA/forgery/collision | differential / scaled TKR / IND-CPA |
| 验证 | 独立 challenger 容器 + HTTP + 20 次重放 | 本地 controller + 单次/多次重放 |
| 攻击脚本 | 自包含脚本 | 差分对/密钥/猜测 |
| 论文级新攻击 | 支持 | 不支持 |

## 10. 下一步

1. TKR 支持 partial-key guess / 已知密钥位，而不是全 key 比较；
2. IND-CPA 盲测模式：隐藏 KB/分析工具，只暴露 oracle；
3. 独立 controller 容器化 + API token；
4. 把 `game_result`/`game_replay` 接入 scorecard 和论文表格；
5. 与 `agent-eval` 结合：增加“只给 oracle”的 live 任务，测真实盲测能力。
