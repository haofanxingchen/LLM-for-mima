# SIMON 差分特征搜索

## 1. 模型

`src/symagent/analysis/simon_diff.py` 用 OR-Tools CP-SAT 对 SIMON 的逐比特差分建模。

SIMON 轮函数：

```text
x' = y ^ ((x <<< 1) & (x <<< 8)) ^ (x <<< 2) ^ k
y' = x
```

AND 门的差分传播：

- 两个输入差分都为 0：输出差分必为 0，权重 0；
- 至少一个输入差分非 0：输出差分可取 0/1，权重 1。

模型最小化活跃 AND 门总数，并强制：

- `y' = x` 的轮边界；
- 非活跃 AND 门必须满足 `dx' = dy ^ (dx <<< 2)`；
- 首轮和末轮差分非零。

这是一条 **differential characteristic** 的 active-AND 权重，不是完整差分 hull，也不是密钥恢复攻击。

## 2. 独立复核

`verify_trail()` 不调用求解器，而是重新计算：

- 每轮 `dy_out == dx_in`；
- `active_mask = ROL1(dx) | ROL8(dx)`；
- 非活跃门位置的 XOR 关系；
- 每轮与总权重。

## 3. 实测

```powershell
symagent research --cipher simon --max-rounds 8 --timeout 30 --engine cpsat
```

当前结果（SIMON32/64，word_bits=16）：

```text
8 轮：weight = 18，probability = 2^-18
```

实验 #31，报告：

```text
data/reports/simon-differential-20261209t122313.md
```

## 4. 边界

- 这是 reduced-round 差分特征搜索，不涉及密钥恢复复杂度；
- `weight` 是 active-AND 特征权重，不能直接写成“完整 SIMON 被攻破”；
- 与文献比较时必须区分特征轮数、概率、数据复杂度和密钥恢复轮数。
