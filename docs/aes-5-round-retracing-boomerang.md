# AES-128 5 轮 Retracing Boomerang / Yoyo 全密钥恢复（公共基线复现，2026-12-17）

> 本轮进展：平台从“4 轮 Square 密钥恢复”推进到**可运行的 5/10 轮 AES-128 全密钥恢复**——复现了 Dunkelman–Keller–Ronen–Shamir 的 retracing boomerang / yoyo 攻击（EUROCRYPT 2020；J. Cryptol. 2024；ePrint 2019/1154）。
>
> **边界**：这是公开的 reduced-round 攻击复现，需要 **adaptive chosen plaintext/ciphertext（ACC）** 模型；只能覆盖 **5/10 轮**，不是 10 轮完整 AES 破解，也没有比公开文献更强。完整 10 轮黑盒 AES-128 仍未被实用破解。

## 1. 攻击原理与实现

- 目标：标准 5 轮 AES-128（初始 AddRoundKey + 4 个完整轮 + 末轮无 MixColumns），轮数边界 **5/10**。
- 主要步骤（对应论文 Sect. 4.3–4.5）：
  1. 选择明文对 `(P1,P2)`：字节 5 固定差 `0x01`，字节 0 不同，其余相同；对每对附加 `friend pairs`（改变字节 1，保持字节 0,5,10,15 的结构）。
  2. **yoyo / mixture exchange**：对 `(P1,P2)` 及其 friend pair 加密，交换密文中的 shifted-column 字节 `(0,7,10,13)` 得到 mixture 密文对，再解密；利用 1.5 轮 super-S-box 的 XOR 抵消性质，得到零差分过滤。
  3. 选择解密后字节 10 或 15 差分零的 friend pair，用 AES S-box 的 DDT 行（输入差分 `0x01`）和 Eq. (9) 从 `k0` 推出 `k5` 候选；再用 MITM 方程分别消去 byte 10 / byte 15 项，恢复 `k0,k5,k10,k15` 三元组，并用额外 friend pairs 过滤。
  4. AES 轮函数与**列旋转**可交换（若同时旋转轮密钥）：通过对 5 轮 oracle 做列旋转 `π_s^{-1}∘E_K∘π_s`，依次恢复 4 个 inverse-shifted columns，覆盖全部 16 字节初始密钥（AES-128 中初始白化密钥 = 主密钥）。
  5. 独立复核：用恢复的主密钥重新加密样本明文（5 轮），校验密文与密钥长度、轮数边界。

- 新增模块：`src/symagent/analysis/aes_retracing_boomerang.py`
  - 内含专用快速 5 轮 AES 实现（T-table/查表混合，约 21µs/block，仅用于本轮攻击，已与 `ciphers/aes.py` 的 5 轮参考模型交叉验证）；
  - 实现 `_RoundOracle`（列旋转 oracle）、mixture swap、DDT/MITM 列恢复、四列旋转合并、独立复核 `verify_attack`。

## 2. 实测结果

测试密钥：`000102030405060708090a0b0c0d0e0f`（FIPS-197 风格测试密钥）；seed=42；`max_base_pairs=512, max_friend_pairs=256`。

| 项目 | 值 |
| --- | --- |
| 轮数 | **5/10**（标准 5 轮 AES-128，末轮无 MixColumns） |
| 状态 | `recovered`，`verified=true`，`key_matched=true` |
| 恢复主密钥 | `000102030405060708090a0b0c0d0e0f` |
| 观察用时 | 约 11.7 秒（纯 Python，未并行） |
| 数据/时间/内存（论文模型） | `2^15` ACC / `2^16.5` / `2^9` |
| 4 个列旋转 | shift=0 base pair 0；shift=1 base pair 146；shift=2 base pair 150；shift=3 base pair 137；各列均恢复出唯一候选 |
| 独立复核 | `reencryption_5_rounds=true`，`key_matched=true`，轮数边界 5/10 |

实际库记录：

| 项目 | 值 |
| --- | --- |
| 主实验 | **#134** `aes-retracing-boomerang-20261217t123959`（completed，verified，`status=recovered`） |
| 重放实验 | **#135** `aes-retracing-boomerang-20261217t124015` |
| 复现检查 | `reproduction_check` 通过（恢复密钥、复核、轮数一致） |
| 契约检查 | `contract-check 134 --record` **pass**（证据 #125） |
| 基准对比 | `within_benchmark`：公开 5 轮 retracing boomerang 基准 2^15 ACC / 2^16.5 / 2^9，平台复现轮数 5；不是新攻击/超过公开 |
| 研究记忆 | `memory-sync` 后 135 条 active memory |

复现命令：

```powershell
symagent aes-attack --mode retracing --rounds 5 --seed 42 \
  --key 000102030405060708090a0b0c0d0e0f --record --json
symagent experiment-reproduce 134
symagent contract-check 134 --record
```

## 3. 平台契约与边界

- 新增第 14 类声明契约 `reduced-round-key-recovery`：
  - 允许：已独立复核的 reduced-round 密钥恢复、恢复的主密钥、独立 re-encryption、数据/时间/内存模型、与公开文献的复现/基线对比；
  - 禁止：写成完整 10 轮 AES 破解、外推到 6–10 轮、声称首次/新颖/比公开更强。
- 能力矩阵：AES `retracing-boomerang`（engine `retracing-boomerang-yoyo`，kind `reduced-round-key-recovery`，verifier `aes_retracing_boomerang.verify_attack`，scope `reduced-round`）。
- 知识库：新增 `kb/literature/aes-retracing.yaml`（ePrint 2019/1154）与 `kb/benchmarks/aes-retracing.yaml`（5/10 轮，ACC，data 2^15，time 2^16.5，memory 2^9，verified=true）；当前 papers 337、attacks 214（168 verified，AES 33 条）。

## 4. 这轮推进了什么、没有推进什么

**推进了**：
- 平台从仅有 4 轮 Square 密钥恢复，新增了 **5 轮全密钥恢复** 能力，且是完整的端到端恢复（4 个列旋转覆盖全部 16 字节主密钥）+ 独立复核 + 可重放实验。
- 实现了此前只做结构探针的 yoyo/retracing boomerang 思路，并将其推进为实际密钥恢复。

**没有推进到 10 轮**：
- 该攻击是公开 5 轮攻击复现，模型为 ACC，轮数 5/10；6 轮及以上的公开 retracing/boomerang 攻击复杂度迅速升至 2^55–2^80 或更高，10 轮完整 AES-128 没有实用攻击。
- 因此不能把实验 #134/#135 写成完整 AES 破解；契约和报告均强制标注 5/10 轮边界。
- 上一阶段黑盒 10 轮方法组合审计（#128/#129）与跨密码迁移实验（#130–#133）仍为负结果；完整 10 轮黑盒 AES-128 仍是未解决问题。

## 5. 相关文件

- `src/symagent/analysis/aes_retracing_boomerang.py`
- `tests/test_aes_retracing_boomerang.py`
- `kb/literature/aes-retracing.yaml`、`kb/benchmarks/aes-retracing.yaml`
- `kb/skills/aes-cryptanalysis/SKILL.md`、`docs/aes-cryptanalysis.md`、`docs/handover.md`
