# SM4 差分特征搜索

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

边界：这是 reduced-round **differential characteristic** 搜索，不是差分 hull，也不是密钥恢复攻击。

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

## 4. 边界

- 只搜索单条差分特征，不包含多 trail 聚类；
- 与文献比较时必须区分特征轮数、概率、数据复杂度和密钥恢复轮数；
- 结果不能写成“SM4 被攻破”或“首个结果”。
