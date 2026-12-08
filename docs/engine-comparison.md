# 求解后端交叉验证：SAT vs CP-SAT

> 目的：证明两个完全独立的模型/求解器在同一 PRESENT 差分特征问题上给出一致结果，并比较可扩展性。

## 1. 实验设置

- 算法：PRESENT-80，差分特征（characteristic）搜索；
- 目标：最小化路径权重（weight，即 `-log2 p`）；
- SAT 后端：`analysis/present_diff.py`，PySAT + RC2，加权偏 MaxSAT；
- CP-SAT 后端：`analysis/present_cpsat.py`，OR-Tools CP-SAT；
- 两个模型都使用同一 DDT 转移表与 pLayer，但编码方式相互独立；
- 求解后都由 `present_diff.verify_trail` 独立重算概率和轮边界；
- 机器：本机 Windows，Python 3.13，OR-Tools 9.15，单次 timeout 30s。

复现：

```powershell
symagent compare --max-rounds 5 --timeout 30
```

## 2. 结果

| 轮数 | SAT 状态 | SAT log2 p | SAT 用时 | CP-SAT 状态 | CP-SAT log2 p | CP-SAT 用时 | 一致 |
| ---: | --- | ---: | ---: | --- | ---: | ---: | --- |
| 1 | optimal | -2 | 0.059s | optimal | -2 | 0.569s | ✅ |
| 2 | optimal | -4 | 0.107s | optimal | -4 | 1.655s | ✅ |
| 3 | optimal | -8 | 1.831s | optimal | -8 | 3.448s | ✅ |
| 4 | optimal | -12 | 9.783s | optimal | -12 | 4.897s | ✅ |
| 5 | timeout | - | 40.262s | optimal | -20 | 9.254s | — |

> 5 轮 SAT 显示 40.262s 是因为 RC2 在中断后完成清理/返回；实际配置 timeout 为 30s。

## 3. 结论

1. **1–4 轮两个后端的结果完全一致**：概率和活跃 S 盒数相同，说明 DDT/pLayer 模型和求解结果可相互验证。
2. **5 轮 CP-SAT 明显更强**：SAT 在 30s 内未完成，CP-SAT 约 9.3s 求得 2^-20。
3. 这不代表 CP-SAT 在所有实例上都更快；SAT 在 1–3 轮更快，适合快速小规模搜索。
4. 平台保留两个后端，默认 `auto` 走 SAT；大规模/更长轮数可显式用 `--engine cpsat`。

## 4. 与论文写作的关系

- 可以在“实验章”里用这张表说明：
  - 平台不是只调用一个黑盒求解器；
  - 同一密码模型有独立实现与交叉验证；
  - 不同建模范式（MaxSAT vs CP）在密码分析问题上的可扩展性差异。
- 这比单独报告“跑出一条路径”更有工程和实验价值。

## 5. 固定差分约束

CP-SAT 后端支持固定输入/输出差分，用于复现文献中的已知特征：

```powershell
symagent search --cipher present --rounds 3 \
  --input-diff 0000000000090000 \
  --output-diff 0000400400004004
```

给定固定差分后，求解器只在该子空间内最小化路径权重；可用于验证某条已知路径是否自洽、或寻找同端点下的更优路径。

## 6. 后续

- 将 CP-SAT 模型扩展到 AES 活跃 S 盒 / 宽轨迹搜索；
- 加入 MILP 凸包后端，形成 SAT / CP-SAT / MILP 三后端；
- 把 `compare` 结果写入实验数据库，生成自动对比报告。
