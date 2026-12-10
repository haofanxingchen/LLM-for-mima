# SM4 差分特征与聚类下界

## 1. 模型

`src/symagent/analysis/sm4_diff.py` 用 OR-Tools CP-SAT 对 SM4 的 128-bit 状态差分建模。

SM4 轮函数：

```text
u  = x1 ^ x2 ^ x3
y  = SBOX(u)        # 4 个并行 8-bit S 盒
v  = y ^ ROL2(y) ^ ROL10(y) ^ ROL18(y) ^ ROL24(y)
x4 = x0 ^ v
```

模型：

- 用 4 个 32-bit 字的逐比特差分表示状态；
- 每个 8-bit S 盒用精确 DDT 转移表 `(din, dout, cost)`；
- 线性层 `L` 用 bit-level 旋转 XOR 建模；
- 目标最小化 `sum(-log2(DDT[din][dout]/256))`；
- 也支持 `objective=active`，只最小化活跃 S 盒数。

边界：`sm4_diff.py` 是 reduced-round **differential characteristic** 搜索，不是完整差分 hull，也不是密钥恢复攻击。多 trail 聚类见 `sm4_hull.py`，但它给出的是 clustering lower bound，不是完整 hull 概率。

## 2. 独立复核

`verify_trail()` 重新计算：

- 每轮状态边界 `x1,x2,x3` 是否连续；
- 每个 S 盒的 `din = (x1^x2^x3)` 对应字节；
- `DDT[din][dout]` 概率；
- `L(after_sbox)`；
- `x4 = x0 ^ L(after_sbox)`。

## 3. 实测

```powershell
symagent research --cipher sm4 --max-rounds 4 --timeout 60 --engine cpsat
```

当前结果：

```text
实验 #37
4 轮
weight = 6
probability = 2^-6
active S-boxes = 1
```

早期轮数存在零权重路径（活跃 S 盒为 0），说明 SM4 某些字差分不会在低轮触发 S 盒；这不等于高轮仍可保持零权重。高轮搜索会变慢，7/8 轮在 90s 内只能给可行解。

## 4. 差分聚类下界（sm4_hull）

`src/symagent/analysis/sm4_hull.py` 复用 `sm4_diff` 的 CP-SAT 模型：

1. 先找一条最优（weight 最小）的差分特征，固定其输入/输出差分；
2. 用 blocking clause 禁止该特征的状态序列，再求同端点的下一条特征；
3. 把找到的 trail 概率相加，得到 **clustering lower bound**。

```powershell
symagent hull --cipher sm4 --rounds 5 --max-trails 4 --timeout 90 --same-weight
symagent hull --cipher sm4 --rounds 5 --max-trails 4 --timeout 90 --same-weight --record
```

实验 #57（5 轮）结果：

```text
best = 2^-12
lower_bound = 2^-12
gap = 0.0
trail_count = 1
```

这说明当前端点下只枚举到 1 条 trail；`gap=0` 不是“hull 已收敛”的证据，只是该次枚举没有找到第二条 trail。写论文时必须区分：

- 单 trail characteristic 概率；
- 多 trail clustering lower bound；
- 完整 differential hull 概率（需要更完整的枚举/证明）。

## 5. 边界

- `sm4_diff` 只搜索单条差分特征；`sm4_hull` 只给出有限 trail 的聚类下界；
- 1 条 trail 时 `differential-hull` 标签只能当“单 trail 下界”，不能写成 hull 概率；
- 与文献比较时必须区分特征轮数、概率、数据复杂度和密钥恢复轮数；
- 结果不能写成“SM4 被攻破”或“首个结果”。
