# 求解后端交叉验证：SAT vs CP-SAT vs SMT vs MILP

> 目的：证明多个独立模型/求解器在同一 PRESENT 差分特征问题上给出一致结果，并比较可扩展性。

## 1. 实验设置

- 算法：PRESENT-80，差分特征（characteristic）搜索；
- 目标：最小化路径权重（weight，即 `-log2 p`）；
- SAT 后端：`analysis/present_diff.py`，PySAT + RC2，加权偏 MaxSAT；
- CP-SAT 后端：`analysis/present_cpsat.py`，OR-Tools CP-SAT；
- MILP 后端：`analysis/present_milp.py`，OR-Tools SCIP/CBC，使用 DDT 转移选择器 + 二进制状态位；
- SMT 后端：`analysis/present_smt.py`，Z3 Optimize，布尔选择器 + 整数权重目标；
- 四个模型都使用同一 DDT 转移表与 pLayer，但编码方式相互独立；
- 求解后都由 `present_diff.verify_trail` 独立重算概率和轮边界；
- 机器：本机 Windows，Python 3.13，OR-Tools 9.15，单次 timeout 30s。

复现：

```powershell
symagent compare --max-rounds 5 --engines sat,cpsat --timeout 30
symagent compare --max-rounds 3 --engines sat,cpsat,milp --timeout 30
symagent compare --max-rounds 3 --engines sat,cpsat,smt --timeout 30 --record
```

## 2. SAT vs CP-SAT

| 轮数 | SAT 状态 | SAT log2 p | SAT 用时 | CP-SAT 状态 | CP-SAT log2 p | CP-SAT 用时 | 一致 |
| ---: | --- | ---: | ---: | --- | ---: | ---: | --- |
| 1 | optimal | -2 | 0.059s | optimal | -2 | 0.569s | ✅ |
| 2 | optimal | -4 | 0.107s | optimal | -4 | 1.655s | ✅ |
| 3 | optimal | -8 | 1.831s | optimal | -8 | 3.448s | ✅ |
| 4 | optimal | -12 | 9.783s | optimal | -12 | 4.897s | ✅ |
| 5 | timeout | - | 40.262s | optimal | -20 | 9.254s | — |

> 5 轮 SAT 显示 40.262s 是因为 RC2 在中断后完成清理/返回；实际配置 timeout 为 30s。

### 2.1 CP-SAT 扩展到 6–10 轮

| 轮数 | SAT 30s | CP-SAT 状态 | CP-SAT log2 p | 活跃 S 盒 | CP-SAT 用时 |
| ---: | --- | --- | ---: | ---: | ---: |
| 6 | timeout | optimal | -24 | 12 | 11.66s |
| 7 | — | optimal | -28 | 14 | 14.16s |
| 8 | — | optimal | -32 | 16 | 20.94s |
| 9 | — | optimal | -36 | 18 | 14.53s |
| 10 | — | optimal | -41 | 20 | 26.65s |

> 这些是平台复现/扩展结果，不是“首次发现”。在写论文前必须与 PRESENT 原始差分分析和后续文献逐条比对。

## 3. SMT 交叉验证（Z3）

SMT 后端使用与 SAT/CP-SAT 相同的 DDT 转移选择器，但由 Z3 `Optimize` 求解，
目标同样是权重和。它适合作为第三个独立实现，也便于后续扩展到 bit-vector
模型或调用 CVC5/Bitwuzla。

| 轮数 | SAT | CP-SAT | SMT | SMT 用时 | 一致 |
| ---: | --- | --- | --- | ---: | --- |
| 1 | optimal 2^-2 | optimal 2^-2 | optimal 2^-2 | 0.80s | ✅ |
| 2 | optimal 2^-4 | optimal 2^-4 | optimal 2^-4 | 1.56s | ✅ |
| 3 | optimal 2^-8 | optimal 2^-8 | optimal 2^-8 | 2.54s | ✅ |
| 4 | optimal 2^-12 | optimal 2^-12 | optimal 2^-12 | 5.27s | ✅ |

> 4 轮 SMT 是在单独测试中完成的；`compare --record` 写入实验 #56 的是 1–3 轮，
> 三后端结果全部一致。5 轮 SMT 在 60s 内未完成，当前定位是“短轮数独立校验”，
> 不是替代 CP-SAT 的主力后端。

## 4. MILP 交叉验证

MILP 使用“每条 DDT 转移一个 0/1 选择变量”的精确编码：

- 每个 S 盒恰好选择一个 DDT 转移；
- 选择变量通过线性约束强制 4 个输入/输出掩码位；
- pLayer 与轮边界用等式约束连接；
- 目标函数为转移权重之和。

| 轮数 | SAT | CP-SAT | MILP | MILP 用时 | 一致 |
| ---: | --- | --- | --- | ---: | --- |
| 1 | optimal 2^-2 | optimal 2^-2 | optimal 2^-2 | 0.37s | ✅ |
| 2 | optimal 2^-4 | optimal 2^-4 | optimal 2^-4 | 5.27s | ✅ |
| 3 | optimal 2^-8 | optimal 2^-8 | feasible 2^-12 | 30.17s | — |

> 3 轮 MILP 在 30s 内只找到较差可行解（2^-12），未证明最优；这不是模型错误，而是 transition-selector MILP 的规模/松弛较弱。SAT 与 CP-SAT 在 3 轮都证明 2^-8 最优。

## 5. 结论

1. **1–4 轮 SAT/CP-SAT 结果完全一致**：概率和活跃 S 盒数相同，说明 DDT/pLayer 模型和求解结果可相互验证。
2. **5 轮 CP-SAT 明显更强**：SAT 在 30s 内未完成，CP-SAT 约 9.3s 求得 2^-20。
3. **SMT 在 1–4 轮与 SAT/CP-SAT 完全一致**：Z3 Optimize 是第三个独立实现；5 轮在 60s 内未完成，适合短轮数交叉验证。
4. **MILP 在 1–2 轮与另外两个后端一致**，但 3 轮开始明显变慢；当前定位是“独立校验/教学后端”，不是默认求解器。
5. **CP-SAT 可稳定扩展到 10 轮**：当前记录为 2^-41、20 个活跃 S 盒、26.65s；SAT 在 6 轮 30s 超时。
6. 平台默认 `auto` 走 SAT；大规模/更长轮数可显式用 `--engine cpsat`；需要 SMT/MILP 对照时分别用 `--engine smt` / `--engine milp`。

## 6. 与论文写作的关系

- 可以在“实验章”里用这张表说明：
  - 平台不是只调用一个黑盒求解器；
  - 同一密码模型有 SAT / CP-SAT / SMT / MILP 四种独立编码与交叉验证；
  - 不同建模范式在密码分析问题上的可扩展性差异；
  - 后续可把 transition-selector MILP 升级为 DDT 凸包 MILP。
- 这比单独报告“跑出一条路径”更有工程和实验价值。

## 7. 固定差分约束

CP-SAT 后端支持固定输入/输出差分，用于复现文献中的已知特征：

```powershell
symagent search --cipher present --rounds 3 \
  --input-diff 0000000000090000 \
  --output-diff 0000400400004004
```

给定固定差分后，求解器只在该子空间内最小化路径权重；可用于验证某条已知路径是否自洽、或寻找同端点下的更优路径。

## 8. 后续

- 将 CP-SAT 模型扩展到 AES 活跃 S 盒 / 宽轨迹搜索；
- 把 transition-selector MILP 升级为 DDT 凸包 MILP，减少二进制变量；
- 把 `compare` 结果写入实验数据库，生成自动对比报告。

已完成：

```powershell
symagent compare --cipher present --max-rounds 2 --engines sat,cpsat --timeout 20 --record
symagent compare --cipher present --max-rounds 3 --engines sat,cpsat,smt --timeout 30 --record
```

实验 #55（SAT/CP-SAT）与 #56（SAT/CP-SAT/SMT）写入 `experiments`，生成：

```text
data/reports/present-differential-compare-*.md
```

并记录 `experiment_bundle` 证据；`feasible`、`timeout`、`error` 都保留在 rows 中，不删除失败模式。
