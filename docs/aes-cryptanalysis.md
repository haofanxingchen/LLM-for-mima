# AES 改进与可执行攻击路线（2026-12-17）

> 目标：围绕“用 SymAgent 完成 AES 的破解”这一需求，补齐平台真正能跑、能复核、能写进论文的 AES 能力，同时把**不能声称的部分**写清楚。

## 1. 先说结论：完整 AES 没有被实用破解

- **AES-128 完整 10 轮**：目前公开最好的单密钥攻击是 biclique（Bogdanov–Khovratovich–Rechberger，ePrint 2011/449），时间约 `2^126.18`、数据 `2^88`、存储 `2^8`——相对 `2^128` 暴力搜索只有约 3.5 bit 的边际加速，**不是实用破解**。
- **AES-192 / AES-256 完整轮**：公开的显著结果（AES-192 12 轮 time `2^176`、AES-256 14 轮 time `2^99.5`）是 **related-key boomerang**（Biryukov–Khovratovich，ePrint 2009/317），需要攻击者控制相关密钥，**不能当成单密钥 AES 被破解**。
- 因此“完成 AES 的破解”在平台上应被拆成可验证的研究目标：
  1. 复现 reduced-round AES 的确定性攻击与区分器；
  2. 把 5–10 轮的前沿攻击路线做成可建模/可规划/可审计的研究任务；
  3. 完整 10 轮只允许引用 KB 中已核验的文献记录，不能把 reduced-round 结果包装成 full-round 结论。

## 2. 本轮新增的 AES 能力

| 能力 | 位置 | 说明 |
| --- | --- | --- |
| 纯 Python AES-128 参考模型 | `src/symagent/ciphers/aes.py` | 支持减少轮数 `rounds=1..10`、标准末轮省略 MixColumns，或 `final_mixcolumns=True` 强制每轮 MixColumns；含 `expand_key_128`、`invert_key_schedule_128`、加密/解密和 `AesReducedCipher`；完整 10 轮与 FIPS-197 Appendix C.1 一致 |
| 3 轮积分区分器 | `src/symagent/analysis/aes_integral.py` | 1 个活跃输入字节、256 个明文的集合，经 3 个完整 AES 轮后 16 个输出字节异或和均为 0（经典 Square 性质）；跨随机密钥/基值试验并返回 `model_boundary` |
| 4 轮 Square 积分密钥恢复 | `src/symagent/analysis/aes_integral.py` | 3 个完整轮 + 标准末轮（SubBytes/ShiftRows/AddRoundKey，无 MixColumns）：逐字节猜末轮密钥、InvSubBytes 后做平衡过滤、多集合求交；恢复 16 字节末轮密钥后反向展开 AES-128 密钥编排得到主密钥；独立 re-encryption + key-schedule 一致性复核 |
| 注册表 / 流水线 | `analysis/registry.py`、`research/pipeline.py` | `run_search("aes", "integral"/"key-recovery", 4, ...)`；`run_experiment("aes", "integral", max_rounds=4)` 走专用实验记录；报告/运行/结果指标/证据/重放/复现检查全部打通 |
| CLI | `cli.py` | `symagent aes-attack --mode attack/distinguish/plan`；`--record` 写实验/报告/证据；`symagent search --cipher aes --method integral --rounds 4 --engine square-integral` |
| Agent 工具与技能 | `agent/tools.py`、`kb/skills/aes-cryptanalysis/SKILL.md` | 新工具 `aes_attack`（attack/distinguish/plan，可选 record）；`run_experiment` 支持 AES integral 路由；技能包写入 FIPS 边界、4 轮攻击流程和 5+ 轮路线图 |
| 能力矩阵 | `capabilities.py` | AES 的 `integral` 与 `key-recovery` 现在由真实引擎 `square-integral` 实现（`status=implemented`、`scope=reduced-round`），不再依赖 generic method-planner；平台缺口审计中 AES 由“无边界”变为 reduced-round 边界 |
| 知识库 | `kb/benchmarks/aes-integral.yaml`、`kb/literature/aes-square.yaml`、`kb/ciphers/aes.yaml`、`kb/methods/method-cards.yaml` | 新增 3 轮积分区分器与 4 轮 Square 密钥恢复 2 条攻击记录（source = Daemen–Knudsen–Rijmen 1997，verified，平台复现）；补充 AES-192/AES-256 FIPS-197 Appendix C.2/C.3 向量；AES/SM4 S-box 的 `table_hex` 现在被组件检查解析并算出 DU=4、max_linear_bias=0.125、nonlinearity=112；积分方法卡补充 Square 文献与平台现状 |
| 文档 | `docs/aes-cryptanalysis.md`（本文件） | 结论、复现结果、边界和下一步路线 |
| 声明契约 | `src/symagent/contracts.py` | 新增第 10 类契约 `integral-key-recovery`：要求 reduced-round 边界与独立复核；允许已验证的 reduced-round 密钥恢复，同时拦截“完整 10 轮 AES 破解 / 5+ 轮外推 / 首次 / 新颖”等越界表述 |

## 3. 可直接复现的实验

### 3.1 3 轮积分区分器

```powershell
symagent aes-attack --mode distinguish --rounds 3 --trials 3 --seed 1
```

预期结果：`status=balanced`，`balanced_bytes_count=16`，`balanced_byte_mask=ffff`，`verified=true`；模型边界注明是“3 个完整轮（含 MixColumns）+ 1 个活跃字节 -> 16 个输出字节平衡”，**不是全 10 轮区分器**。

### 3.2 4 轮 AES-128 Square 密钥恢复（可运行）

```powershell
symagent aes-attack --rounds 4 --sets 3 --seed 42
```

本机实测（Python 实现，seed=42）：

- 状态：`recovered`，`verified=true`，`key_matched=true`
- 数据：`sets=3` × 256 = **768 个选择明文**（`data_log2=9.585`）
- 时间模型：`16 × 256 × 256 × 3 = 3,145,728` 次平衡检查（`2^21.585`；每集合基础量 `2^20`），实际 Python 用时约 0.36s
- 恢复主密钥：`390c8c7d7247342cd8100f2f6f770d65`
- 恢复末轮密钥：`061ed71ad7a294291ebd74d0c7fac050`
- 独立复核：重新加密校验样本 + 主密钥展开末轮密钥一致，`verification.ok=true`
- 模型边界：**4/10 轮 reduced-round AES-128；未破解 5–10 轮或完整 AES**
- 该实验已写入实际库（实验 #124，`completed`），并通过 `reproduction_check`（重放实验 #125）与专用 `integral-key-recovery` 契约检查（0 error / 0 warning）。

写入实验/报告/证据库：

```powershell
symagent aes-attack --rounds 4 --sets 3 --seed 42 --record
# 或
symagent research --cipher aes --method integral --max-rounds 4 --engine square-integral
```

当前实际库中已记录该实验 **#124**（`aes-integral-20261217t100953`，completed/verified），并用 `experiment-reproduce 124` 生成重放实验 **#125**（`recovered_key_hex`、末轮密钥、data/time 字段全部一致，`reproduction_check` 通过）；`contract-check 124` 使用专用 `integral-key-recovery` 契约，结论 **pass**（0 error / 0 warning）。

### 3.3 为什么只支持 4 轮，而不支持 1–3 轮直接复用？

- 1–3 轮标准 AES（末轮省略 MixColumns）的“平衡过滤”是退化的：部分密文字节是常量，或经过 2 个完整轮后每个字节是活跃字节的双射，错误密钥猜测的异或和同样为 0，因此 `square_attack` 明确只允许 `rounds=4`，避免把退化的全通过误报为密钥恢复。
- 3 个完整轮的积分区分器（`final_mixcolumns=True`）仍然是经典且正确的区分器，由 `distinguish` 单独验证。
- 5 轮及以上需要更大数据量/部分和（partial-sum）扩展、不可能差分、MITM 或条件线性等新模型，当前没有实现，`aes_integral.plan(5..10)` 返回 `not_implemented` 并给出边界。

## 4. 知识库中的 AES 攻击全景（当前 DB 记录）

| 变体 | 攻击类型 | 模型 | 区分轮 | 攻破/总轮 | Time log2 | Data log2 | 核验 | 来源 |
| --- | --- | --- | ---: | --- | ---: | ---: | --- | --- |
| AES-128 | biclique | single-key | - | 10/10 | 126.18 | 88 | ✅ | eprint-2011-449 |
| AES-128 | impossible-differential | single-key | 4 | 7/10 | 110 | 106 | 待核 | doi-10-1007-978-3-642-17401-8-20 |
| AES-128 | meet-in-the-middle | single-key | - | 7/10 | 99 | - | 待核 | eprint-2012-477 |
| AES-128 | linear (conditional) | known-plaintext | 4 | 4/10 | 115.28 | 115.28 | ✅ | eprint-2026-1563 |
| AES-192 | biclique | single-key | - | 12/12 | 189.74 | 80 | ✅ | eprint-2011-449 |
| AES-192 | boomerang | related-key | - | 12/12 | 176 | - | ✅ | eprint-2009-317 |
| AES-256 | biclique | single-key | - | 14/14 | 254.42 | 40 | ✅ | eprint-2011-449 |
| AES-256 | boomerang | related-key | - | 14/14 | 99.5 | 99.5 | ✅ | eprint-2009-317 |
| AES-128 | integral distinguisher | single-key | 3 | - | - | 8 | ✅（平台复现） | daemen1997square |
| AES-128 | integral key recovery | single-key | 3 | 4/10 | 20（每集合基准） | 8（每集合） | ✅（平台复现） | daemen1997square |

> 说明：biclique 10 轮并非实用破解；related-key boomerang 不适用于单密钥场景；4 轮 Square 与 3 轮积分区分器是本平台可运行、可复核的 reduced-round 基线。

## 5. 平台其他 AES 能力

- **Wide-trail active-byte 下界**（`analysis/aes_active.py`）：1/2/3/4/5 轮最少活跃 S 盒为 1/5/9/25/26；这是差分/线性路径活跃 S 盒下界，**不是差分概率或线性相关度特征**，不能写成 `probability_log2`。
- **S-box 组件检查**：`components.py` 现能解析 KB 中 `table_hex`，AES S-box 实测 `differential_uniformity=4`、`max_linear_bias=0.125`、`nonlinearity=112.0`。
- **官方 KAT**：AES-128 Appendix C.1、AES-192 C.2、AES-256 C.3 与零密钥向量全部可验证；`health.verify_vectors` 可重新运行。
- **Agent 工具**：`aes_attack` 可直接跑 attack/distinguish/plan，支持 `record=true` 写实验证据；`run_experiment(cipher="aes", method="integral", max_rounds=4)` 自动走 Square 攻击流水线；技能 `aes-cryptanalysis` 约束智能体先 KAT、再区分器、再密钥恢复，并禁止把 4 轮结果写成“破解 AES”。

## 6. 下一步：把 AES 研究推进到 5–10 轮（按可行性排序）

1. **4 轮条件线性密钥恢复模型**：KB 已有 ePrint 2026/1563 记录（4 轮、time/data `2^115.28`、memory `2^61`）。当前平台只有 wide-trail 下界，下一步可把 AES 的条件线性/掩码传播建模为 CP-SAT 或迹枚举，并对方差/数据复杂度做透明核算——这是可复现的 4 轮单密钥密钥恢复而非线性壳宣称。
2. **5–6 轮积分/部分和扩展**：在 3 轮积分区分器基础上增加部分和、密钥猜测顺序与数据-时间权衡模型；5 轮经典 Square 攻击需要 `2^32` 数据量级，适合先做**成本规划器/复杂度模型**，而不是本机全跑。需要明确数据量超过本机可执行范围时只输出 `plan` 与边界。
3. **7 轮不可能差分/MITM（KB 已有记录）**：把 AES 的 4/5 轮不可能差分证明（截断/活动字节或 CP-SAT 端点不可行性）做成可执行证明器，再结合 7 轮密钥恢复复杂度结果做 attack-cost 对照；当前 `aes_integral` 不处理这部分。
4. **8-bit S-box 通用 division property / monomial prediction**：将现有 PRESENT/GIFT/RECTANGLE 的 bit-based division-property 搜索推广到 AES 的 8-bit S-box；需要 ANF/单项式传播约束，适合 SAT/CP-SAT。这是 5+ 轮积分区分器自动搜索的必要基础。
5. **AES-192/256 与相关密钥模型**：把 key schedule 变体纳入 `aes_integral`/规划器；相关密钥 boomerang 记录只能作为单独模型边界，不能混入单密钥攻击结论。
6. **自动“区分器 -> 外围轮 -> 猜测密钥 -> 复杂度”拼接**：当前 `aes_integral` 的 4 轮攻击是手工构造的专用模型；下一步把 `attack.py`/`key_recovery.py` 通用化，使 5–7 轮攻击可以把区分器与部分和/预猜测层组合起来。

## 7. 复现命令

```powershell
# 3 轮积分区分器
symagent aes-attack --mode distinguish --rounds 3 --trials 3 --seed 1

# 4 轮 Square 密钥恢复（直接运行）
symagent aes-attack --rounds 4 --sets 3 --seed 42

# 4 轮 Square 密钥恢复（写实验/报告/证据）
symagent aes-attack --rounds 4 --sets 3 --seed 42 --record

# 走通用搜索/研究入口
symagent search --cipher aes --method integral --rounds 4 --engine square-integral --json
symagent research --cipher aes --method integral --max-rounds 4 --engine square-integral

# 边界与复杂度规划
symagent aes-attack --mode plan --rounds 5

# 测试
pytest tests/test_aes_integral.py tests/test_aes_active.py tests/test_platform_audit.py -q
```
