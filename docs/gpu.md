# GPU 加速：适用边界与 GIFT 差分采样

## 1. 当前硬件

本机检测到：

```text
NVIDIA GeForce RTX 3060 Laptop GPU, 6144 MiB
PyTorch 2.14.1+cu126, CUDA available
```

检查命令：

```powershell
symagent gpu
```

## 2. GPU 适合什么、不适合什么

| 任务 | GPU 是否适合 | 说明 |
| --- | --- | --- |
| SAT / CP-SAT / MILP 求解 | ❌ 基本不适合 | OR-Tools / PySAT / SCIP 主要吃 CPU；CP-SAT 的并行是 CPU 线程 |
| 固定差分概率 Monte Carlo | ✅ 很适合 | 数百万随机对并行加密，估计 full differential probability |
| 差分/线性 trail 批量打分 | ✅ 适合 | 大量候选 trail 的概率/相关性计算 |
| S 盒 DDT/LAT 批量扫描 | 🟡 小任务没必要 | 单表很小，GPU 启动开销可能更大 |
| 神经网络区分器 | ✅ 适合 | 训练/推理天然 GPU |
| 大整数/密钥搜索 | 🟡 取决于实现 | 需要位切片/批处理，不能直接套 Python 循环 |

结论：**GPU 不是替代 SAT/CP-SAT，而是补上“大批量采样/评分/验证”这一层。**

## 3. GIFT-64 差分采样

新增：

```text
src/symagent/analysis/gpu_gift.py
```

命令：

```powershell
symagent sample `
  --cipher gift --rounds 4 `
  --input-diff 0000f60000000000 `
  --output-diff 4400220010000000 `
  --samples 4000000 --batch-size 500000 `
  --record
```

`--record` 会把采样写进 `experiments`、生成 `data/reports/gift-sample-*.md`，并记录 `experiment_bundle` 证据（含报告/代码快照和 git/source 哈希）。

实现方式：

- 位切片表示 64 个 bit；
- PyTorch 在 CUDA 上批量做 S 盒/置换；
- 轮密钥与轮常数在差分中抵消，所以采样器跳过它们；
- 统计 `E(x) xor E(x^Δ) == Δ_out` 的比例。

## 4. 实测结果

3 轮：

```text
input  = 000a000000000000
output = 0000000000020001
samples = 200000
matches = 1486
p = 0.00743
log2 p = -7.072
```

CP-SAT 单 trail：

```text
2^-7 = 0.0078125
```

采样与单 trail 接近，说明实现正确。

4 轮：

```text
input  = 0000f60000000000
output = 4400220010000000
samples = 4000000
matches = 1488
p = 0.000372
log2 p = -11.392
```

CP-SAT 单 trail：

```text
2^-11.415
```

采样概率略高，说明固定端点下可能存在小的聚类/多 trail 效应；差距约 0.02 bit，仍需要更大样本和置信区间确认。

## 5. 重要边界

- 这是 **Monte Carlo 估计**，不是证明；
- 采样概率包含所有到达该输出差分的 trail，因此可以用于估计 hull/clustering；
- 单 trail 概率是 CP-SAT 的输出，二者不能混写；
- 4 轮差距很小，不能据此声称“显著聚类”；
- 更高轮数需要更多样本，否则匹配数太少。

## 6. 下一步

1. 给采样器加置信区间（Wilson / bootstrap）；
2. 把 PRESENT 也做成位切片 GPU 采样；
3. 用 GPU 对 `gift_hull` 的候选 trail 批量打分；
4. 训练神经区分器时接 PyTorch；
5. 保持 CPU 求解器 + GPU 采样的分工，不要期待 GPU 直接加速 CP-SAT。
