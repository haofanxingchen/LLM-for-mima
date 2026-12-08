# PRESENT 线性特征搜索

> 模块四“线性分析”的可执行实现：CP-SAT + LAT + 独立相关性复核。

## 1. 模型

对每一轮：

- `x_r`：64 比特输入掩码；
- `y_r`：S 盒层输出掩码；
- 每个 S 盒选择一个非零 LAT 转移 `(din, dout)`；
- `x_{r+1} = pLayer(y_r)`；
- 目标：最小化 `sum -log2(|LAT[din][dout]| / 16)`；
- 约束：首轮和末轮掩码非零，避免平凡路径。

LAT 定义：

```text
LAT[a][b] = sum_x (-1)^(parity(a & x) ^ parity(b & S(x)))
```

PRESENT S 盒的 `LAT[0][0]=16`，其余零掩码项为 0；最大绝对值为 16。

## 2. 独立复核

`verify_trail` 不复用求解器状态，而是：

1. 从记录中读取每轮 `input_mask / after_sbox / after_p`；
2. 重算 `pLayer(after_sbox)`；
3. 检查下一轮输入是否等于上一轮 `after_p`；
4. 按 `LAT[din][dout]` 重算相关性绝对值与符号；
5. 返回 `correlation_log2`、`correlation_sign`、`active_sboxes`。

## 3. 结果

复现：

```powershell
symagent search --cipher present --method linear --rounds 4 --timeout 30
symagent research --cipher present --method linear --max-rounds 4 --timeout 30
```

单次搜索（weight 目标，timeout 30s）：

| 轮数 | 状态 | 相关性 log2 | 活跃 S 盒 | 用时 |
| ---: | --- | ---: | ---: | ---: |
| 1 | optimal | -1 | 1 | 0.74s |
| 2 | optimal | -2 | 2 | 2.30s |
| 3 | optimal | -4 | 3 | 4.94s |
| 4 | optimal | -6 | 4 | 8.34s |
| 5 | optimal | -8 | 6 | 15.09s |

> 4 轮存在多个同权重最优解，活跃 S 盒数可能为 4 或 5；当前目标只最小化权重，不约束活跃 S 盒数。

## 4. 与文献基准的关系

`kb/benchmarks/collected.yaml` 中 PRESENT 的线性攻击记录包含区分器轮数和密钥恢复轮数。本模块只搜索**线性特征/区分器**，不自动做密钥恢复，因此：

- 可比字段：区分器轮数、相关性 log2；
- 不可直接比较：密钥恢复总轮数、Time/Data/Memory 复杂度；
- 报告模板会自动把方法标注为“线性特征”，避免与差分/密钥恢复混淆。

## 5. 下一步

- 加 SAT/CP-SAT 双后端交叉验证；
- 支持固定输入/输出掩码的约束搜索；
- 将线性区分器接到密钥恢复复杂度估算；
- 扩展到 GIFT/SKINNY/SM4 等 SPN 结构。
