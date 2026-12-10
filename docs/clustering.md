# 差分 Trail 聚类估计：PRESENT / GIFT / SIMON

> 目标：比较“单条最优差分特征”和“多条 trail 的聚类下界”，为 hull/clustering 实验提供可复现入口。

## 1. 方法

```powershell
symagent hull --cipher present --rounds 4 --max-trails 4 --timeout 60
symagent hull --cipher gift --rounds 4 --max-trails 3 --timeout 60
symagent hull --cipher simon --rounds 8 --max-trails 4 --timeout 60
```

实现：

1. 先用 CP-SAT 求固定轮数下最优差分 trail；
2. 固定该 trail 的输入/输出差分；
3. 枚举不同整数权重的 trail；
4. 对概率求和，得到 hull 概率下界；
5. 输出 `best` 与 `lower_bound` 的 gap。

默认只枚举不同权重，不枚举同权重全部 trail，所以是 **lower bound**，不是完整 hull。

可选：

```powershell
symagent hull --cipher present --rounds 5 --max-trails 20 --same-weight --record
```

`--same-weight` 用 blocking clause 排除已找到的完整 S 盒转移组合，允许枚举同权重多 trail（借鉴 CryptoSMT）。

## 2. PRESENT 4 轮

```text
best = 2^-12
lower_bound = 2^-11.66015
gap = 0.33985 bit
trails = 3
input  = 0000d00d00000000
output = 0000040400000404
```

三条 trail：

| log2 p | 活跃 S 盒 |
| ---: | ---: |
| -12 | 6 |
| -14 | 6 |
| -18 | 8 |

这说明单条最优 trail 之外，较弱的 trail 对固定端点概率有可测贡献。

## 2.1 PRESENT 5 轮线性

```powershell
symagent hull --cipher present --method linear --rounds 5 --max-trails 3 --timeout 60
```

```text
best = 2^-8
sum_sq = 2^-15.676945
gap = 0.323055 bit
trails = 3
input  = 00a0000000000000
output = 0080000000800080
```

三条 trail：

| correlation log2 | 符号 | 活跃 S 盒 |
| ---: | ---: | ---: |
| -8 | -1 | 5 |
| -9 | +1 | 5 |
| -13 | -1 | 7 |

这说明线性单 trail 之外也有可测的聚类贡献。

## 3. GIFT 4 轮

```text
best = 2^-11.415
lower_bound = 2^-11.415
gap = 0
trails = 1
```

在这个固定端点下，枚举到不同权重的 trail 只有一条；不能据此说 GIFT 没有聚类，只能说明当前端点/枚举深度下没有发现。

GIFT 4 轮线性：

```text
best = 2^-5
sum_sq = 2^-10
gap = 0
trails = 1
```

同样只枚举到一条不同权重 trail。

## 2.2 PRESENT 5 轮 differential 同权重枚举

```powershell
symagent hull --cipher present --rounds 5 --max-trails 20 --same-weight --record
```

```text
实验 #50
best = 2^-20
lower_bound = 2^-19.070519
gap = 0.929481 bit
trails = 20
```

其中在 2^-36 权重附近找到 6 条同权重 trail；blocking clause 生效。  
novelty_scan = medium（命中 AutoDiVer 等 2024/2025 工作），仍需人工核对；不能声称新结果。

线性 hull 也支持 `--same-weight`：

```powershell
symagent hull --cipher present --method linear --rounds 5 --max-trails 20 --same-weight --record
```

实验 #51 得到 20 条 trail；一次运行 `sum_sq=2^-15.511407`、gap≈0.4886，另一次端点 `sum_sq=2^-15.816481`、gap≈0.1835。说明**端点选择会显著影响聚类下界**。

多端点扫描：

```powershell
symagent hull --cipher present --method linear --rounds 5 --max-trails 20 `
  --same-weight --endpoint-attempts 5 --record
```

实验 #54（端点扫描取最大 gap）：

```text
best = 2^-8
sum_sq = 2^-15.085568
gap = 0.914432 bit
trails = 20
```

注意：线性 hull 的 `gap_sq_vs_best = log2_sum_squares - 2*best_corr`，**gap 越大表示聚类下界越强**。因此 #54 比旧的 0.323 bit 更强，但 novelty_scan 为 high（2024 PRESENT 线性密钥恢复、2026 clustering 工作），人工复核 covered；只能写成平台基线改进，不是新攻击。

此前 #52 的 0.212 bit 是较弱端点，不应作为“更紧”的结果；端点扫描应选最大 gap，而不是最小 gap。

## 3.1 SIMON 8 轮 active-AND 聚类

```powershell
symagent hull --cipher simon --rounds 8 --max-trails 4 --timeout 60 --record
```

```text
实验 #45
best = 2^-18
lower_bound = 2^-17.540504
gap = 0.459496 bit
trails = 4
input  = 04001914
output = 16410100
```

四条不同权重 trail：18、20、21、22 个 active-AND。  
这是 distinct-weight 枚举下界，不是完整 SIMON hull；也没有做密钥恢复复杂度。

新颖性扫描：

```text
novelty_risk = medium
命中 2025 ePrint "Improved Differential and Linear Cryptanalysis on Round-Reduced SIMON"
命中 2026 Crossref "Automated differential–linear cryptanalysis of SIMON-like ciphers..."
```

因此只能写成“待核对的候选聚类结果”，不能直接写“新结果”。人工复核后标记为 `covered`：2021 Leurent et al. 已系统计算 SIMON/Simeck 窗口内全部 trail，2025/178 进一步改进动态窗口。

## 4. 记录为实验/证据

```powershell
symagent hull --cipher present --method linear --rounds 5 --max-trails 3 --record
```

会写入 `experiments` 表，生成：

```text
data/reports/<cipher>-<method>-hull-<time>.md
```

并记录 `experiment_bundle` 证据（配置哈希、报告 sha256、git commit、依赖版本）。

## 5. 解释边界

- `lower_bound` 不是完整 hull；
- `gap` 是“已枚举 trail 的下界”与“单 trail”的差；
- 同权重 trail 没有枚举，可能仍有遗漏；
- 高轮数枚举代价很大；
- 不能把 gap 直接写成“攻击改进”。

## 6. 下一步

1. 枚举同权重 trail（blocking clause）；
2. 给 PRESENT 5–6 轮做聚类；
3. 把 GPU 采样结果与 hull 下界放在一起比较；
4. 对 2026/2973、2026/3079 的 clustering 理论做逐条对照，再决定是否有新结论。
