# 黑盒 10 轮 AES-128 方法组合攻关记录与负结果审计（2026-12-17）

> 目标：使用 SymAgent 平台，在**标准单密钥黑盒模型**下尝试不同 AES 攻击方法及其组合，检验是否存在实用的 10 轮 AES-128 密钥恢复路径。
>
> **结论先说**：本轮没有发现、也没有实现任何实用的黑盒 10 轮 AES-128 破解。平台完成了可复核的方法组合审计、10 轮积分/wide-trail 本地探针、以及 2026-08 局部反演预印本（arXiv:2608.22904）的小规模复现与成本审计；所有证据均按负结果记录，**未恢复任何黑盒 10 轮密钥**。公开最佳单密钥 10/10 轮结果仍是 biclique 家族（原始 `2^126.18`；Tao–Wu 2015 改进到 `2^126.01` 时间/`2^72` 数据；ePrint 2014/932 的全码本 biclique 类到 `2^125.56` 时间），相对 `2^128` 穷举只有约 1.8–2.4 bit 边际加速，不是实用破解。

## 1. 模型边界

- **允许**：标准 AES-128 黑盒加解密/密钥猜测 oracle；选择明文或已知明文；单密钥；不使用故障、相关密钥、侧信道、白盒查表、神经网络实现 oracle 或特定明文分布假设。
- **目标**：恢复完整 128-bit 主密钥的 10 轮 AES-128（总轮数 10）。
- **不允许计入黑盒结论**：
  - 平台已有的 10 轮单比特故障 DFA（`analysis/aes_fault.py`，实验 #126/#127）需要故障注入模型，**不是**黑盒破解；
  - related-key 攻击需要相关密钥 oracle（AES-256 可到 13/14 轮）；
  - 白盒/侧信道/DNN/神经实现攻击只针对特定实现或实数 oracle；
  - ASCII 英文分布下的 ciphertext-only 攻击不是通用黑盒攻击；
  - 局部反演预印本的 partial-key 实验只恢复“已知其余密钥位”条件下的未知位，不能直接外推为完整 AES 破解。
- **负结果**：`practical_blackbox_break=false`、`blackbox_key_recovered=false`、`recovered_key_hex=null`。本记录不是破解声明。

## 2. 平台实际运行了什么

新增模块 `src/symagent/analysis/aes_blackbox_campaign.py`，并打通：

- CLI：`symagent aes-attack --mode campaign --rounds 10 --seed 42 --record --json`
- Agent 工具：`aes_attack(mode="campaign", ...)`
- 流水线：`run_experiment(cipher="aes", method="blackbox-campaign", max_rounds=10)`
- 声明契约：第 12 类 `blackbox-campaign`，强制负结果边界，拦截“本实验完成黑盒 AES 破解 / 实用密钥恢复”等越界表述
- 能力矩阵：AES 方法 `blackbox-campaign`（engine `campaign-audit`，verifier `aes_blackbox_campaign.verify_campaign`）

实际库记录：

| 项目 | 值 |
| --- | --- |
| 主实验 | **#128** `aes-blackbox-campaign-20261217t111721`（completed，内部复核通过，`status=no_practical_blackbox_break`） |
| 重放实验 | **#129** `aes-blackbox-campaign-20261217t111802` |
| 复现检查 | `reproduction_check` 通过（`practical_blackbox_break`、`blackbox_key_recovered`、`recovered_key_hex`、`rounds` 等字段一致） |
| 契约检查 | `contract-check 128` 最终 **pass**（0 error / 0 warning；证据 #113） |
| 研究记忆 | `memory-sync` 已写入对应负结果记录（129 条 active memory） |
| 报告 | `data/reports/aes-blackbox-campaign-20261217t111721.md`（运行时生成） |

复现命令（默认参数约 6–10 秒；含 5 秒 CP-SAT 探针）：

```powershell
symagent aes-attack --mode campaign --rounds 10 --seed 42 --record --json
symagent experiment-reproduce 128
symagent contract-check 128 --record
```

## 3. 尝试的方法组合与结果

平台枚举并逐项评估了 8 个公开可迁移的方法/组合。复杂度阈值说明：表中的“预算差距”用显式启发式预算 `2^40` 时间/数据作对照（不同时间单位不能直接等同；这不是安全性下界证明），用于直观展示离实用还差多少 bit。

| 组合 | 覆盖 AES-128 轮数 | 时间 log2 | 数据 log2 | 预算差距 bit | 结果 |
| --- | ---: | ---: | ---: | ---: | --- |
| Square/积分 + partial sums + FFT + 额外恢复轮 | 6 | 46.4（additions） | 33.0 | 6.4 | 把本机可跑的 4 轮 Square 扩展到文献 6 轮；5+ 轮经典积分区分器被 IET 2025 证明不存在，无法到 10 轮 |
| Mixture differential + 积分 + multiple-of-8 | 6 | 70.74（enc） | 22.88 | 30.74 | 5 轮密钥恢复最佳（`2^21.5`）；6 轮 `2^22.88` 数据/`2^70.74` 时间；7 轮仅 AES-192/256 |
| Boomerang（retracing + truncated）+ mixture | 6 | 61.0 | 57.0 | 21.0 | 6 轮 AES-128 最佳 boomerang 量级；未到 10 轮 |
| Impossible polytopic + MITM stitching | —（仅 AES-192 7 轮 / AES-256 8 轮） | 176.0（AES-192） | 16.0 | 136.0 | 提升低数据纪录，但没有 10 轮 AES-128 或 10 轮 AES-192/256 结果 |
| DS-MITM + cross-ratio + key-dependent sieve/密钥编排 | 7 | 92.4（online enc；offline 96.6） | 97.0 | 57.0 | AES-128 最佳 MITM 为 7/10 轮；同族到 9 轮 AES-192/256、10 轮 AES-256（`2^105`–`2^253`），但无 10 轮 AES-128 实例 |
| Biclique + MITM/partial matching | **10** | 126.18（原论文；改进 126.01 / 全码本 125.56） | 88.0（改进 72.0） | 86.18 | 唯一到达 10/10 轮的单密钥黑盒路径；仅比 `2^128` 快约 1.8–2.4 bit，非实用 |
| Local inversion / cycle finding + 积分/MITM 候选过滤 | — | 64.0（预期顺序 AES 调用，仅 cycle search） | ~0 | 24.0 | 预印本 partial-key 结果依赖 48–64 位已知密钥；小规模复现几乎全为准周期；`fast powering` 不降低黑盒叶子调用；不构成完整密钥恢复 |
| 代数/SAT 方程 + 积分约束 | — | — | — | — | 仅规划；没有找到靠近实用的完整 10 轮 AES-128 密钥恢复 |

被显式排除的非黑盒模型（记录在 `excluded_methods` 中，不计入上表组合）：

| 方法 | 轮数/结果 | 排除原因 |
| --- | --- | --- |
| 单比特故障 DFA（平台已实现） | 10/10 AES-128，实验 #126 | 需要末轮输入单比特故障注入；**不是**黑盒破解 |
| Related-key differential/MITM | AES-256 可到 13/14 轮（弱密钥） | 需要相关密钥 oracle，不属于标准单密钥模型 |
| White-box / 侧信道 / 神经或 DNN 实现攻击 | 实现特定 | 不威胁标准 Boolean AES 黑盒 |
| ASCII-English 分布下 ciphertext-only 截断差分 | 6 轮 AES-128 | 依赖特定明文分布假设，不是通用黑盒攻击 |

## 4. 本地探针结果（实验 #128，seed=42）

### 4.1 10 轮积分平衡探针

- 2 个 trial，每个 256 个选择明文（单活跃输入字节，10 轮完整 AES-128，含标准末轮省略 MixColumns）。
- 结果：`status=no_balance`，`balanced_bytes_count=0/16`。
- 解释：经典 3 轮 Square 平衡性不会延伸到 10 轮；本探针只验证“没有观察到平衡”，不是证明，也不构成密钥恢复。

### 4.2 10 轮 wide-trail 活跃 S 盒探针（CP-SAT）

- `aes_active.search(10, timeout=5, workers=2, method="differential")`：
  - `status=feasible`，`active_sboxes=55`，`verified=true`，用时约 5.0s（求解器跑到超时，未在本次运行内证明最优性）。
  - 与文献/形式化验证的 10 轮 wide-trail 下界 55 一致。
- 边界：这是**结构下界/候选轨迹约束**，不是差分概率、不是区分器、不是密钥恢复。

### 4.3 局部反演 / cycle finding 小规模复现（arXiv:2608.22904）

论文：Virendra Sule, Kunal Telangi, *Black Box Cryptanalysis of AES128*, arXiv:2608.22904v2（2026-08）。其思路是令 `F(x)=AES_x(P)`，观察 `C=F(K)`，从 `Y(0)=C` 迭代 `Y(k+1)=F(φ(Y(k)))`（只取未知密钥位、其余位固定为已知值），若序列周期且从 `Y(0)` 开始循环，则前驱就是候选密钥。论文报告 64/72/80 个未知密钥位（其余 48–64 位已知）可在“实际可行”时间恢复，并外推用 10-bit 周期搜索 + map fast powering 破解完整 128 位。

本平台实际跑的小规模复现（每个 `n` 30 次 trial；`n` 个最低位为未知密钥位，其余 `128-n` 位已知；`max_steps=200000`）：

| 未知位数 n | 已知密钥位数 | 周期（从 C 开始循环） | 准周期（tail>0） | 超时 | 周期成功时恢复密钥 | 中位周期 | 用时(s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 120 | 2/30 (6.67%) | 28/30 | 0 | 2/2 | 14 | 0.010 |
| 12 | 116 | 0/30 | 30/30 | 0 | — | — | 0.025 |
| 16 | 112 | 0/30 | 30/30 | 0 | — | — | 0.114 |
| 20 | 108 | 0/30 | 30/30 | 0 | — | — | 0.566 |
| 24 | 104 | 0/30 | 30/30 | 0 | — | — | 2.121 |

补充探针（60 trials：n=8/12/16 分别 6、3、1 次周期成功；n=20/24 各 40 trials 均为 0 次周期成功）与上表方向一致：**从起点 C 就落在周期上的概率随未知位数 n 指数下降**；绝大多数轨道是准周期的，周期前驱并不是原像，论文的随机置换修复步骤没有被证明能修复这一点。

成本审计（与 `analysis/aes_local_inversion.py::full_key_cost_audit` 一致）：

- 论文的 partial-key 实验本质上是已知 48–64 位密钥位时的局部未知位恢复，**不是完整 AES-128 攻击**；
- 对 n 位未知空间，随机映射的 rho/cycle 期望长度约为 `2^(n/2)`，起点位于周期上的概率约为 `sqrt(pi/(2^(n+1))) ≈ 2^(-n/2+0.326)`；n=128 时：
  - 周期搜索期望约 `2^64` 次顺序黑盒 AES 调用；
  - 起点位于周期上的概率约 `2^-63.674`；
  - 论文提议在 10-bit 周期窗口检查 `2^10=1024` 个候选周期，每个候选需要约 `2^64` 次黑盒调用，总调用量约 `2^74`；
- **“Fast powering”不减少黑盒调用次数**：代码上的平方映射 `F^(2)(x)=F(F(x))`、`F^(2^k)` 在求值时仍递归到 `2^k` 个叶子 `F` 调用；`fast_power_leaf_calls(10)=1024` 已作为单元测试验证，`k=64` 即 `2^64` 次。
- 因此该预印本不能作为“完整 10 轮黑盒 AES-128 密钥恢复”的依据；平台 KB 只登记其文献信息，不添加为已验证攻击基准。

## 5. 为什么没有找到真正意义上的黑盒 10 轮破解

1. **轮数屏障**：单密钥 AES-128 的公开黑盒密钥恢复在 7 轮后长期停滞：7 轮最佳仍约 `2^92` 在线时间/`2^97` 数据（DS-MITM）；8 轮以上 AES-128 没有低于 biclique 的路径。AES-192/256 的 9–10 轮 MITM 是更大密钥变体，且复杂度仍 `2^105–2^253`。
2. **Integral 屏障**：IET 2025 已证明 5 轮及以上不存在经典积分区分器（独立轮密钥模型）；partial sums/FFT 仅把 4 轮 Square 推到 6 轮。
3. **Full-round 屏障**：唯一到达 10/10 轮的单密钥黑盒攻击是 biclique；它并没有降低对全轮的大部分计算，只是把穷举加速约 1.8–2.4 bit。`2^126+` 操作在本机/现实预算下不可执行。
4. **局部反演不是捷径**：它把密钥恢复转化为随机映射求逆/找周期；通用随机映射需要约 `2^(n/2)` 次 oracle 调用，且起点恰好循环的概率极低；partial-key 结果无法直接拼成完整 128-bit 恢复。
5. **模型隔离**：fault DFA 之所以能在 10 轮做到毫秒级，是因为攻击者获得了故障 oracle；related-key/white-box/side-channel 同理。它们都不能计入标准黑盒破解。

## 6. 结论与后续可做的真实工作

- **本轮结论**：没有发现、也没有实现真正意义上的黑盒 10 轮 AES-128 破解；平台已如实记录负结果与可复核证据。任何相反表述都不符合当前证据。
- 若继续推进，应是**可验证的增量研究**而不是夸大：
  1. 自动搜索 DS-MITM 配置（参考 ePrint 2021/427、2025/2213 的 MILP 模型），尝试在 7 轮 AES-128 / 9–10 轮 AES-192/256 成本上做透明复现或改进；
  2. 为 10 轮 wide-trail CP-SAT 加对称破缺/边界约束，把 30s 内的“找到 55”提升为“证明 55 最优”的结构证书（仍不是密钥恢复）；
  3. 用平台继续实现 5 轮 mixture differential / 6 轮 partial sums 的可运行子组件与成本模型，明确其轮数上限；
  4. 对新预印本（包括 2026 年的各种“完整轮”宣称）先做局部复现与复杂度审计，再决定是否提升为攻击记录。

> 追加：下一轮跨密码方法迁移实验（cube/yoyo/subspace/value-MITM/SAT）见 `docs/aes-method-transfer-lab.md`；实验 #130/#131，契约 #117 pass，仍未找到实用黑盒 10 轮破解。

## 7. 相关文件

- `src/symagent/analysis/aes_blackbox_campaign.py`：方法组合、探针、成本审计、内部复核
- `src/symagent/analysis/aes_local_inversion.py`：局部反演小规模复现与全 128-bit 成本审计
- `src/symagent/contracts.py`：`blackbox-campaign` 声明契约
- `src/symagent/capabilities.py`：AES `blackbox-campaign` 能力行
- `src/symagent/research/pipeline.py` / `report.py`：实验 #128 记录、重放与报告
- `tests/test_aes_blackbox_campaign.py` / `tests/test_aes_local_inversion.py`：单元测试与越界声明拦截
- `kb/literature/aes-high-round.yaml`：arXiv:2608.22904、Tao–Wu 2015 等文献记录
- `docs/aes-9-10-rounds.md`、`docs/aes-cryptanalysis.md`、`docs/aes-latest-literature-2026-12.md`：既有 9–10 轮与文献调研
