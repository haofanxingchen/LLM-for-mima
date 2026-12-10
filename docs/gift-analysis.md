# GIFT-64 差分与线性分析

> 目标：验证 SymAgent 能否从参考实现扩展到第二个 SPN 目标，并给出可复现的差分/线性基线。

## 1. 参考实现

`src/symagent/ciphers/gift.py` 实现 GIFT-64：

- 28 轮；
- 4 比特 S 盒 + PermBits；
- 轮常数、key schedule、round key；
- 3 组官方/URCA 测试向量。

```text
symagent verify
112/112 passed
```

## 2. 差分特征

命令：

```powershell
symagent research --cipher gift --max-rounds 5 --timeout 90
```

| 轮数 | 状态 | 概率 log2 | 活跃 S 盒 | 用时 |
| ---: | --- | ---: | ---: | ---: |
| 1 | optimal | -1.415 | 1 | 0.32s |
| 2 | optimal | -3.415 | 2 | 0.84s |
| 3 | optimal | -7.000 | 3 | 1.60s |
| 4 | optimal | -11.415 | 6 | 5.31s |
| 5 | optimal | -17.000 | 7 | 46.34s |
| 6 | feasible | -22.415 | 10 | 60–120s |

实验：

```text
#13 gift-differential-20261209t065447  5 轮 2^-17
```

> 6 轮在 120s 内仍未证明最优，只给出可行解；不要把 `feasible` 写成 `optimal`。

## 3. 线性特征

命令：

```powershell
symagent research --cipher gift --method linear --max-rounds 7 --timeout 60
```

| 轮数 | 状态 | 相关性 log2 | 活跃 S 盒 | 用时 |
| ---: | --- | ---: | ---: | ---: |
| 1 | optimal | -1 | 1 | 0.44s |
| 2 | optimal | -2 | 2 | 1.17s |
| 3 | optimal | -3 | 3 | 2.05s |
| 4 | optimal | -5 | 5 | 3.67s |
| 5 | optimal | -7 | 7 | 5.76s |
| 6 | optimal | -10 | 10 | 15.93s |
| 7 | optimal | -13 | 12 | 31.31s |
| 8 | feasible | -16 | 15 | 60–120s |

实验：

```text
#15 gift-linear-20261209t065927  7 轮 2^-13
```

## 4. 复现与复核

两个模型都独立复核：

- 差分：重算 DDT 概率、PermBits、轮边界；
- 线性：重算 LAT 相关性、符号、PermBits、轮边界。

因此结果不是“只相信求解器”。

## 5. 差分聚类估计

```powershell
symagent hull --cipher gift --rounds 4 --max-trails 5 --timeout 60
```

实现方式：

- 先求固定端点下最优差分 trail；
- 再枚举不同整数权重的 trail；
- 对概率求和，得到 hull 概率的**下界**；
- 输出 best-trail 与 lower-bound 的 gap。

注意：

- 只枚举“不同权重”的 trail，不枚举同权重所有 trail；
- 因此 `log2_lower_bound` 是下界，不是完整 hull；
- 轮数较高时枚举代价很大，当前主要用于演示方法链。

## 6. 可以怎么写论文

可以写：

- “平台将同一套 CP-SAT + 独立复核流程从 PRESENT 扩展到 GIFT-64；”
- “GIFT-64 1–5 轮差分、1–7 轮线性得到最优特征；”
- “6 轮差分/8 轮线性在给定超时下只得到可行解；”
- “差分/线性结果与 DDT/LAT 重算一致。”

不要写：

- “首次给出 GIFT-64 差分/线性结果”；
- “6 轮差分最优”（当前只是 feasible）；
- 把差分特征直接写成完整密钥恢复攻击。

## 7. 下一步

1. GIFT-64 差分-线性：需要单独定义 middle part 与相关性计算，不能简单拼接两个特征。
2. GIFT-64 线性壳/聚类：枚举多条线性特征，比较单特征与 hull。
3. 与 2026 differential-linear 文献（ePrint 2026/2013、2026/2255）逐条对照后再决定是否值得做。
