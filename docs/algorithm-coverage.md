# 算法分析覆盖（2026-12-12）

> 本页只记录**平台真正能跑的分析搜索**，不把代码模板、参考实现或文献记录算作“可分析”。
> 数据源：`analysis/registry.py` + `capabilities.py`；审计命令：`symagent platform-gaps`。

## 1. 总览

| 指标 | 当前 |
| --- | ---: |
| 算法档案 | 43 |
| 有可执行分析 | **43/43**（结构 29 + 经验 14） |
| 只有参考实现/组件校验 | 0 |
| differential 结构覆盖 | 24/43（含 DES/Ascon/PRINCE/PHOTON/XOODOO/ALZETTE/CRAFT/Piccolo/LEA/CHAM/SPARX） |
| linear 覆盖 | 9/43 |
| integral 覆盖 | **3/43**（PRESENT/GIFT/RECTANGLE division property） |
| impossible-differential | **3/43**（PRESENT/GIFT/RECTANGLE 证明器） |
| boomerang | **3/43**（PRESENT/GIFT/RECTANGLE 特征估计） |
| differential-linear | **3/43**（PRESENT/GIFT/RECTANGLE 特征估计） |
| key-recovery | **3/43**（PRESENT/GIFT/RECTANGLE 成本规划） |
| Hash 差分 | MD5/SHA-1/SHA-256/SM3 全摘要采样 |
| 消息修改 | MD5 单步原语 |

29 个结构模型算法：

```text
aes, alzette, ascon, cham, craft, des, gift, lblock, lea, led, md5, midori,
photon, piccolo, present, prince, rectangle, sha1, sha256, sha512, simon, skinny, sm3, sm4,
sparx, speck, twine, warp, xoodoo
```

另有 14 个经验采样算法：

```text
belt, camellia, chacha20, clefia, gimli, grain-128, grain-128aead,
hight, salsa20, sha3, tea, trivium, xtea, zuc
```

其中 MD5/SHA-1/SHA-256/SM3 有全摘要差分采样；MD5/SHA-1/SHA-256 另有单步消息修改原语。

## 2. 算法矩阵

| 算法 | differential | linear | hull | sample | active-sbox | 模型/验证 |
| --- | --- | --- | --- | --- | --- | --- |
| PRESENT | ✅ SAT/CP-SAT/SMT/MILP | ✅ CP-SAT | ✅ | - | - | `present_*`，独立 pLayer/DDT/LAT 复核 |
| GIFT-64 | ✅ CP-SAT | ✅ CP-SAT | ✅ | ✅ | - | `gift_*`，独立 PermBits/DDT/LAT 复核 |
| SIMON | ✅ CP-SAT | - | ✅ | - | - | `simon_diff`，active-AND 结构复核 |
| SM4 | ✅ CP-SAT | - | ✅ | - | - | `sm4_diff`，DDT + 32-bit 线性层复核 |
| SPECK | ✅ ARX DP + beam | - | - | - | - | `arx`，模加概率 DP 复核 |
| AES | - | - | - | - | ✅ | `aes_active`，wide-trail 分支数复核 |
| RECTANGLE | ✅ CP-SAT | ✅ CP-SAT | - | - | - | `spn` + `spn_ciphers`，ShiftRows 逐位复核 |
| SKINNY-64 | ✅ CP-SAT | ✅ CP-SAT | - | - | - | `spn` + `spn_ciphers`，SBOX4/ShiftRows/MixColumns 复核 |
| LED | ✅ CP-SAT | ✅ CP-SAT | - | - | - | `spn` + `spn_ciphers`，MDS 线性层复核 |
| MIDORI-64 | ✅ CP-SAT | ✅ CP-SAT | - | - | - | `spn` + `spn_ciphers`，最后 S-box-only 轮支持 |
| TWINE-80/128 | ✅ CP-SAT | ✅ CP-SAT | - | - | - | `twine_trail`，nibble GFN/DDT/LAT 复核 |
| LBlock-80 | ✅ CP-SAT | ✅ CP-SAT | - | - | - | `lblock_trail`，8 个 S-box/Feistel/字旋转复核 |
| WARP-128 | ✅ CP-SAT | ✅ CP-SAT | - | - | - | `warp_trail`，32-nibble GFN/DDT/LAT/置换复核 |
| Piccolo-64 | ✅ F-DDT beam | - | - | - | - | `piccolo_trail`，16-bit F 精确 DDT + RP 置换复核 |
| CRAFT-64/128 | ✅ CP-SAT | - | - | - | - | `craft_trail`，y=M(x) 空间线性先行转 S→L |
| DES | ✅ DDT beam | - | - | - | - | `des_trail`，6-bit S-box DDT + E/P + IP/FP 端点 |
| Ascon | ✅ CP-SAT | - | - | - | - | `ascon_trail`，320-bit 5-bit S-box groups + 线性层 |
| PRINCE | ✅ CP-SAT layered | - | - | - | - | `prince_trail`，forward 1-5 轮 + 完整 12-step core |
| PHOTON | ✅ CP-SAT | - | - | - | - | `photon_trail`，144-bit 4-bit S-box + 旋转/MDS |
| Xoodoo | ✅ CP-SAT | - | - | - | - | `xoodoo_trail`，384-bit 3-bit chi + theta/rho |
| Alzette | ✅ ARX beam | - | - | - | - | `alzette_trail`，32-bit 模加概率精确复核 |
| LEA | ✅ ARX beam | - | - | - | - | `arx_ciphers`，32-bit 模加概率精确复核 |
| CHAM-128 | ✅ ARX beam | - | - | - | - | `arx_ciphers`，4 分支 GFN + 模加概率 |
| SPARX | ✅ ARX beam | - | - | - | - | `arx_ciphers`，16-bit ARX box + L2/L4 |
| MD5 | hash-diff | - | - | - | - | `hash_diff`，全摘要采样 + 单步消息修改 |
| SHA-1 | hash-diff | - | - | - | - | `hash_diff`，全摘要采样 + 单步消息修改 |
| SHA-256 | hash-diff | - | - | - | - | `hash_diff`，全摘要采样 + 单步消息修改 |
| SHA-512 | hash-diff | - | - | - | - | `hash_diff`，全摘要采样 + 单步消息修改 |
| SM3 | hash-diff | - | - | - | - | `hash_diff`，全摘要采样 + compression trace + steps 0-15 单步修改 |

## 3. 新增模型的验证点

### 3.1 通用 SPN（RECTANGLE / SKINNY / LED / MIDORI）

- 统一描述：块大小、S 盒、GF(2) 线性层（置换或整数函数）。
- 线性层不是“照抄论文”：从参考实现的线性函数逐位导出矩阵，并做 GF(2) 线性性检查。
- 验证器不信任求解器：重新读取 DDT/LAT、重新应用线性层、检查轮边界。
- 1 轮最优结果与 DDT/LAT 的理论最优逐项比对；RECTANGLE 使用标准 row-major 状态，
  并用参考实现的 `SubColumn/ShiftRows` 做了 8000 次经验概率抽查。

### 3.2 TWINE GFN

- 轮函数：`odd ^= S(even)`，再做 nibble 置换。
- 关键陷阱：只改 odd nibble 的差分不经过 S 盒，会得到概率 1 的平凡轨迹。
  模型显式要求 `sum(cost) >= 1`，排除这类轨迹。
- 验证器逐轮重算 DDT/LAT、XOR 和置换；1 轮差分经验概率约 0.246（理论 0.25）。

### 3.3 LBlock Feistel

- 轮函数：`(L,R) -> (F(L) ^ ROL32(R,8), L)`，`F` 使用 8 个不同 4-bit S-box。
- 模型按 nibble 建立 DDT/LAT 表约束、XOR 和字旋转；验证器逐轮重算 F、旋转和 Feistel 交换。
- 1 轮最优：差分 `2^-2`、线性相关 `2^-1`，分别匹配 DDT/LAT 最大值；
  用参考 `_f`/`_rol32` 做了 8000 次经验概率抽查（约 0.253，理论 0.25）。

### 3.4 AES active-byte

- 不是 8-bit DDT 特征搜索，而是 wide-trail 下界：
  `SubBytes` 保持活跃性，`ShiftRows` 置换，`MixColumns` 满足
  `active_in + active_out >= 5`。
- 验证结果：
  - 1 轮：1 个活跃 S 盒
  - 2 轮：5 个
  - 3 轮：9 个
  - 4 轮：25 个
  - 5 轮：26 个
- 输出明确标记 `kind=active-sbox`、`probability_log2=null`，不能写成差分概率。

### 3.5 积分经验评估（PRESENT / GIFT）

- 调用方给定活跃输入位集合，枚举 `2^k` 个明文，跨多个随机密钥/基值取“平衡位交集”。
- 已验证 PRESENT：
  - 5 轮、4 阶（低 4 位活跃）：rightmost bit 零和；
  - 7 轮、16 阶（低 16 位活跃）：rightmost bit 零和。
- GIFT-64 5 轮、低 16 位活跃：64 个输出位在 4 次试验中全部平衡（经验）。
- 这是**经验评估**，不是 division-property 证明；输出标记 `kind=integral-empirical`。

### 3.6 Division property

- `analysis/division.py`：S-box 的 monomial-prediction 关系从 ANF 计算，线性层必须是 bit permutation。
- 平衡位判定：输出单位向量 `e_j` 不可达。
- 已验证：
  - PRESENT 6 轮、低 16 位活跃：bits **0–4** 平衡；
  - PRESENT 7 轮：bit 0 不再由标准 BDP 证明（与文献中 7 轮需要额外代数性质一致）；
  - GIFT/RECTANGLE 同样接入。

### 3.7 不可能差分证明

- `analysis/impossible.py`：固定输入/输出差分，用 SPN DDT/线性层 CP-SAT 判可满足性。
- `INFEASIBLE` => `impossible`；`FEASIBLE` => 返回一条 witness trail。
- `search_single_bit` 随机采样单比特端点对，用于找教学/复现样例。
- 已验证 PRESENT 3 轮存在单比特不可能差分（例如 `0x...20000 -> 0x...100`），并用 20 万随机样本做了经验支持。

### 3.8 ARX：LEA / CHAM / SPARX

- `analysis/arx_ciphers.py`：模加概率使用精确 carry DP；trail 搜索是 beam search，标记 `heuristic`。
- LEA：3 个 32-bit 加法/轮 + 旋转。
- CHAM：4 分支 GFN，单加法/轮，奇偶轮旋转不同。
- SPARX：16-bit ARX box（Speck 型）+ L2/L4 线性层。
- 所有 trail 都独立重算每轮概率与状态。

### 3.9 Hash：MD5 / SHA-1 / SHA-256 / SHA-512 / SM3

- `analysis/hash_diff.py`：
  - `hash-diff`：全摘要 XOR 差分采样（MD5/SHA-1/SHA-256/SHA-512/SM3），输出高频输出差与目标命中率；
  - `hash-modify`：纯 Python MD5/SHA-1/SHA-256/SHA-512 compression trace + 单步消息词求解；MD5 强制 `b`，SHA-1 强制 `a`，SHA-256/SHA-512 强制 `e`；
  - SM3 compression trace 与 `hashlib` 对齐；新增 steps 0-15 的 TT1 单步求解（直接消息字）。
- 边界：这不是完整碰撞路径搜索；SM3 的 steps 16-63 和完整多步 message modification 仍未闭环。

### 3.10 WARP

- `analysis/warp_trail.py`：32-nibble type-2 GFN，`odd ^= S(even)` + 32-nibble permutation。
- 差分/线性均支持；1 轮最优匹配 DDT/LAT，2 轮 trail 独立复核。
- 与 TWINE 共用 GFN 建模思路，但状态和置换不同。

### 3.11 Piccolo-64

- `analysis/piccolo_trail.py`：Piccolo 的 16-bit F 函数按需计算精确差分分布（2^16 对），
  再做字节级 beam search；F 的 DDT 行缓存。
- 轮结构：两个 F 调用 + RP 8-byte 置换。
- 1/2 轮 trail 均独立复核；由于 F 分布计算成本高，默认只适合短轮数。
- 这是 heuristic 搜索，不是全轮 Piccolo 攻击。

### 3.12 密钥恢复成本规划

- `analysis/key_recovery.py`：从 SPN 差分 trail 推：
  - 区分器输出活跃 S 盒
  - 恢复轮数、活跃恢复 S 盒、猜测密钥位数
  - Data / Time / Memory / 成功率 / 暴力搜索差距
- 支持 PRESENT/GIFT/RECTANGLE。
- 多恢复轮采用保守假设：额外轮所有 S 盒都活跃；key schedule 共享暂不建模。
- 输出明确标记 `implemented-planner`，不是已经执行的密钥恢复攻击。

### 3.13 Boomerang 特征估计

- `analysis/boomerang.py`：先搜索上部差分 `α -> β`，再以 β 为固定输入搜索下部差分 `β -> δ`。
- 四元组概率按基本 boomerang 公式 `p²q²` 估计；data 加 `log2(4)=2`。
- 验证器独立复核上下两条 trail；明确标记 `heuristic`，不声称已证明 switching property。

### 3.14 差分-线性特征估计

- `analysis/differential_linear.py`：上部差分概率 p + 下部线性相关 c，估计
  `DL correlation ≈ p·c`、`bias ≈ p·c/2`、`data ≈ 1/(p·c)²`。
- 中间差分 β 直接作为下部线性 trail 的输入掩码。
- 验证器独立复核差分 trail 和线性 trail；明确标记 `heuristic`。

### 3.15 CRAFT

- `analysis/craft_trail.py`：CRAFT 轮是 `x -> M -> P -> S`，令 `y=M(x)` 后变成
  `y -> S -> L`，`L=M∘P`，因此可复用通用 SPN CP-SAT 模型。
- 结果端点从 y-space 用 `M^{-1}` 转回 cipher x-space。
- 1/2 轮 trail 独立复核；`M`/`M^{-1}` 做随机 round-trip 测试。

### 3.16 DES

- `analysis/des_trail.py`：标准 DES 的 E 扩展、8 个 6-bit S-box、P 置换、IP/FP。
- S-box DDT 精确计算；F 输出差用 8 个 S-box 的 beam 组合。
- Feistel 差分 beam search，端点转回 plaintext/ciphertext 空间。
- 1/2 轮 trail 独立复核；标记 `heuristic`。
- 表来源：pyDes（MIT）/ FIPS 46-3。

### 3.17 Ascon

- `analysis/ascon_trail.py`：320-bit 状态，5 个 64-bit lane；5-bit S-box 作用在同一 bit 位置的 5 个 lane。
- S-box 由位运算定义生成 5-bit 真值表；线性层用 lane 旋转/XOR 函数。
- 显式 groups：`[j, 64+j, 128+j, 192+j, 256+j]`。
- 1 轮搜索约 15s，2 轮约 96s；标记为 CP-SAT 特征搜索。

### 3.18 PRINCE

- `analysis/prince_trail.py`：分层 CP-SAT 模型。
  - `mode=forward`：前 1-5 轮 `S -> M`。
  - `mode=full`：完整 12-step core：
    `5×(S,M), S,M',S^-1, 5×(M^-1,S^-1)`。
- S/S^-1 用 DDT，M/M'/M^-1 用 GF(2) XOR rows；keys/constants 在差分中消去。
- 完整 12-step 搜索实测：`feasible`, p=2^-180, 88 个活跃 S 盒，约 122s。
- 1/2 轮 forward trail 独立复核；完整模式是 feasible trail，不是全局最优证明。

### 3.19 PHOTON

- `analysis/photon_trail.py`：144-bit 状态（18 字节 / 36 nibbles）。
- 4-bit S-box + 行旋转 + 6×6 MDS over GF(2^4)；常量和轮常数在差分中消去。
- 1 轮搜索约 16s；线性层做 GF(2) 线性性随机测试。
- 这是 PHOTON permutation 的差分特征搜索，不是完整 Hash 碰撞路径。

### 3.20 Xoodoo

- `analysis/xoodoo_trail.py`：384-bit 状态，12 个 32-bit lane。
- chi 是 3-bit S-box，按 x 位置的 3 个 y-lane 分组；theta/rho 为 GF(2) 线性层。
- iota/轮常数在差分中消去；1 轮约 7s。
- 线性层做随机 GF(2) 线性性测试。

### 3.21 Alzette

- `analysis/alzette_trail.py`：64-bit ARX box，4 轮，每轮一个 32-bit 模加 + 旋转。
- 使用精确 carry DP 计算模加差分概率；trail 用 beam search。
- 1/2/4 轮均通过独立复核；标记 heuristic。

## 4. 复现命令

```powershell
cd D:\毕设相关\symagent
chcp 65001

# 单个算法
symagent search --cipher rectangle --method differential --rounds 6
symagent search --cipher skinny --method linear --rounds 5
symagent search --cipher twine --method differential --rounds 6
symagent search --cipher lblock --method differential --rounds 5
symagent search --cipher aes --method differential --rounds 4 --engine cpsat-active
symagent integral-eval --cipher present --rounds 7 --active-bits 0-15 --keys 2
symagent division-search --cipher present --rounds 6 --active-bits 0-15 --bits 0-7
symagent impossible-check --cipher present --rounds 3 --search-single-bit
symagent search --cipher lea --method differential --rounds 3
symagent search --cipher cham --method differential --rounds 3
symagent search --cipher sparx --method differential --rounds 3
symagent search --cipher warp --method differential --rounds 3
symagent search --cipher piccolo --method differential --rounds 2
symagent search --cipher craft --method differential --rounds 2
symagent search --cipher des --method differential --rounds 2
symagent search --cipher ascon --method differential --rounds 1
symagent search --cipher prince --method differential --rounds 2
symagent search --cipher photon --method differential --rounds 1
symagent search --cipher xoodoo --method differential --rounds 1
symagent search --cipher alzette --method differential --rounds 4
symagent search --cipher prince --method differential --rounds 12 --engine cpsat --timeout 180
symagent hash-diff --algorithm md5 --message 00 --diff 00 --samples 100
symagent key-recovery-plan --cipher present --rounds 4 --recovery-rounds 1 --key-bits 80
symagent boomerang-search --cipher present --upper-rounds 3 --lower-rounds 3
symagent dl-search --cipher present --differential-rounds 2 --linear-rounds 2

# 走完整实验流水线（搜索 → 独立复核 → 入库）
symagent discover --cipher rectangle --method differential --max-rounds 4
symagent discover --cipher twine --method linear --max-rounds 3

# 能力矩阵与缺口
symagent capabilities
symagent platform-gaps --out docs/platform-gaps.md
```

## 5. 边界

- 所有新模型都是**特征/下界搜索**，不是密钥恢复，也不是完整 differential/hull 概率。
- `verified` 表示平台独立复核了结构、DDT/LAT 和线性层，不等于复现了论文中的完整攻击。
- AES 只覆盖 active-byte 下界；完整 8-bit DDT 特征搜索仍未实现。
- 剩余 14 个算法目前只有**经验差分采样**，还没有结构模型：CLEFIA/Camellia/BELT/HIGHT/TEA/XTEA、SHA-3/Gimli、ChaCha/Salsa/Grain/Trivium/ZUC。
- 当前 Hash 做到全摘要差分采样与 MD5/SHA-1/SHA-256 单步消息修改；SM3 的 compression-level 修改仍未实现。
- division property 目前只支持 bit permutation 线性层（PRESENT/GIFT/RECTANGLE）；SKINNY/LED/MIDORI 的 XOR/MDS 层需要通用 BDP 编码。
