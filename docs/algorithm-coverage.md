# 算法分析覆盖（2026-12-12）

> 本页只记录**平台真正能跑的分析搜索**，不把代码模板、参考实现或文献记录算作“可分析”。
> 数据源：`analysis/registry.py` + `capabilities.py`；审计命令：`symagent platform-gaps`。

## 1. 总览

| 指标 | 当前 |
| --- | ---: |
| 算法档案 | 43 |
| 有可执行分析 | **43/43**（结构 43 + 经验 0） |
| 只有参考实现/组件校验 | 0 |
| differential 结构覆盖 | 38/43（新增 TEA/XTEA/HIGHT/CLEFIA/Camellia/BELT/Gimli/SHA-3/ZUC/ChaCha/Salsa/Grain/Trivium） |
| linear 覆盖 | 26/43（AES active-byte bound、Ascon/PHOTON/Xoodoo/SHA-3 LAT、Alzette/CHAM/SPECK/LEA/SPARX/TEA/XTEA ARX linear、SM4 LAT、SIMON active-AND、Gimli bit-expr、ChaCha20/Salsa20 单 quarter-round component） |
| integral 覆盖 | **3/43**（PRESENT/GIFT/RECTANGLE division property） |
| impossible-differential | **6/43** 固定差分对 CP-SAT 证明（PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI）+ **6/43** 自动搜索（PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI：ternary MITM + 有界 CP-SAT 端点扫描兜底） |
| boomerang | **3/43**（PRESENT/GIFT/RECTANGLE 特征估计） |
| differential-linear | **3/43**（PRESENT/GIFT/RECTANGLE 特征估计） |
| key-recovery | **3/43**（PRESENT/GIFT/RECTANGLE 成本规划） |
| Hash 差分 | MD5/SHA-1/SHA-256/SM3 全摘要采样 |
| 消息修改 | MD5 单步原语 |

43 个结构模型算法：

```text
aes, alzette, ascon, belt, camellia, cham, chacha20, clefia, craft, des,
gift, gimli, grain-128, grain-128aead, hight, lblock, lea, led, md5,
midori, photon, piccolo, present, prince, rectangle, salsa20, sha1,
sha256, sha3, sha512, simon, skinny, sm3, sm4, sparx, speck, tea,
trivium, twine, warp, xoodoo, xtea, zuc
```

其中 MD5/SHA-1/SHA-256/SHA-512/SM3 有全摘要差分采样；MD5/SHA-1/SHA-256/SHA-512 另有单步消息修改原语，SM3 有 compression trace 与 steps 0-15 单步求解。

## 2. 算法矩阵

| 算法 | differential | linear | hull | sample | active-sbox | 模型/验证 |
| --- | --- | --- | --- | --- | --- | --- |
| PRESENT | ✅ SAT/CP-SAT/SMT/MILP | ✅ CP-SAT | ✅ | - | - | `present_*`，独立 pLayer/DDT/LAT 复核 |
| GIFT-64 | ✅ CP-SAT | ✅ CP-SAT | ✅ | ✅ | - | `gift_*`，独立 PermBits/DDT/LAT 复核 |
| SIMON | ✅ CP-SAT | ✅ CP-SAT-linear | ✅ | - | - | `simon_diff` / `simon_linear` / `bit_expr`，active-AND 结构复核 |
| SM4 | ✅ CP-SAT | ✅ CP-SAT-linear | ✅ | - | - | `sm4_diff` / `sm4_linear`，DDT/LAT + 32-bit 线性层复核；4 轮 linear 约 2^-3 |
| SPECK | ✅ ARX DP + beam | ✅ ARX linear CP-SAT | - | - | - | `arx` / `arx_linear` / `bit_expr`，模加差分/线性相关 DP 复核 |
| AES | ✅ active-sbox bound | ✅ active-sbox bound | - | - | ✅ | `aes_active` wide-trail 下界；另 `aes_integral` 3 轮积分区分器 + 4 轮 Square 密钥恢复（reduced-round，独立复核） |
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
| Ascon | ✅ CP-SAT | ✅ CP-SAT-linear | - | - | - | `ascon_trail`，320-bit 5-bit S-box groups + 线性层（DDT/LAT） |
| PRINCE | ✅ CP-SAT layered | - | - | - | - | `prince_trail`，forward 1-5 轮 + 完整 12-step core |
| PHOTON | ✅ CP-SAT | ✅ CP-SAT-linear | - | - | - | `photon_trail`，144-bit 4-bit S-box + 旋转/MDS（DDT/LAT） |
| Xoodoo | ✅ CP-SAT | ✅ CP-SAT-linear | - | - | - | `xoodoo_trail`，384-bit 3-bit chi + theta/rho（DDT/LAT） |
| Alzette | ✅ ARX beam | ✅ ARX linear CP-SAT | - | - | - | `alzette_trail` / `arx_linear`，模加差分/线性相关自动机 |
| TEA | ✅ CP-SAT carry | ✅ bit-expr CP-SAT | - | - | - | `arx_trails` 差分；`bit_expr` 线性（门级 Kogge-Stone 加法） |
| XTEA | ✅ CP-SAT carry | ✅ bit-expr CP-SAT | - | - | - | `arx_trails` 差分；`bit_expr` 线性（shift/add 电路） |
| HIGHT | ✅ CP-SAT carry | - | - | - | - | `arx_trails`，首 N regular rounds，8-bit carry + f0/f1 复核 |
| CLEFIA | ✅ CP-SAT byte-DDT | - | - | - | - | `clefia_trail`，GFN4 首 N 轮，M0/M1 GF(2^8) 线性层复核 |
| Camellia | ✅ CP-SAT byte-DDT | - | - | - | - | `camellia_trail`，首 N Feistel 轮，S1-S4/P 层复核，FL 省略 |
| BELT | ✅ CP-SAT ARX+DDT | - | - | - | - | `belt_trail`，首 N 轮，H S-box + 32-bit add/sub 自动机，固定密钥 |
| Gimli | ✅ CP-SAT Boolean | ✅ bit-expr CP-SAT | - | - | - | `gimli_trail` 差分；`bit_expr` 线性（AND 门 + OR 降级 XOR/AND） |
| SHA-3 | ✅ CP-SAT 5-bit | ✅ CP-SAT-linear | - | - | - | `sha3_trail`，Keccak-f 首 N 轮，320 个 5-bit chi S-box（DDT/LAT）+ theta/rho/pi |
| ZUC | ✅ CP-SAT ARX+S-box | - | - | - | - | `zuc_trail`，单次 F 函数，32-bit add + S0/S1 DDT |
| ChaCha20 | ✅ ARX DP beam | ✅ bit-expr CP-SAT | - | - | - | `stream_qr` 差分；`bit_expr` 单 quarter-round 线性（component） |
| Salsa20 | ✅ ARX DP beam | ✅ bit-expr CP-SAT | - | - | - | `stream_qr` 差分；`bit_expr` 单 quarter-round 线性（component） |
| Grain-128 | ✅ CP-SAT Boolean | - | - | - | - | `boolean_trails`，首 N 初始化拍，AND 门级差分 |
| Grain-128AEAD | ✅ CP-SAT Boolean | - | - | - | - | `boolean_trails`，Grain-128 core；AEAD 封装未建模 |
| Trivium | ✅ CP-SAT Boolean | - | - | - | - | `boolean_trails`，首 N 初始化拍，AND 门级差分 |
| LEA | ✅ ARX beam | ✅ CP-SAT-linear | - | - | - | `arx_ciphers` / `arx_linear` / `bit_expr`，32-bit 模加概率与线性相关自动机复核 |
| CHAM-128 | ✅ ARX beam | ✅ ARX linear CP-SAT | - | - | - | `arx_ciphers` / `arx_linear` / `bit_expr`，4 分支 GFN + 模加差分/线性自动机 |
| SPARX | ✅ ARX beam | ✅ CP-SAT-linear | - | - | - | `arx_ciphers` / `arx_linear` / `bit_expr`，16-bit ARX box + L2/L4 线性层复核 |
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

### 3.4.1 AES 积分区分器与 4 轮 Square 密钥恢复

- `analysis/aes_integral.py` + 纯 Python reduced-round AES-128/192/256（`ciphers/aes.py`；通用 `expand_key`，完整轮 10/12/14，AES-256 含额外 SubWord）：
  - **3 个完整轮积分区分器**：1 个活跃输入字节（256 明文）→ 16 个输出字节异或和均为 0（`full_rounds=True`，经典 Square 性质；`variant=AES-128/192/256` 均验证通过）。
  - **4 轮 Square 密钥恢复（仅 AES-128）**：3 个完整轮 + 标准末轮（SubBytes/ShiftRows/AddRoundKey，无 MixColumns）；逐字节猜末轮密钥，InvSubBytes 后做平衡过滤，多集合求交；恢复 16 字节末轮密钥后用 `invert_key_schedule_128` 反推主密钥；独立 re-encryption 与密钥编排一致性复核。AES-192/256 无法从 4 轮末轮密钥直接反推主密钥，平台显式拒绝并提示只用 distinguish。
  - 默认 `sets=3`：768 选择明文，`16*256*256*3 = 3,145,728` 次平衡检查（`2^21.585`）；纯 Python 实测约 0.36s。
  - **边界与最新文献**：只覆盖 4/10 轮 reduced-round AES-128；1–3 轮标准末轮的平衡过滤退化，被显式拒绝；5+ 轮需要 partial-sum/FFT、mixture differential、impossible polytopic、MITM 等模型，`plan(rounds)` 输出 4–14 轮最新文献景观。IET 2025 已证明 5 轮及以上无经典积分区分器；完整 10 轮 AES-128 未被实用破解（biclique 原论文 `2^126.18`，Tao–Wu 2015 改进到 `2^126.01` 时间/`2^72` 数据，全码本 biclique 类 `2^125.56`，均非实用）。
  - **10 轮故障模型 DFA**：`analysis/aes_fault.py` 在单比特末轮输入故障模型下（80 个故障密文）端到端恢复完整 10 轮 AES-128 主密钥，独立复核通过，第 11 类契约 `fault-key-recovery` 强制标注非黑盒边界；9–10 轮黑盒 MITM/biclique 仅作文献成本规划。
  - **黑盒 10 轮方法组合负结果**：`analysis/aes_blackbox_campaign.py` 枚举 8 类单密钥黑盒方法组合并运行 10 轮积分/wide-trail 探针、局部反演预印本审计；结论 `no_practical_blackbox_break`、未恢复密钥，第 12 类契约 `blackbox-campaign` 强制负结果边界（实验 #128/#129，契约 #113 pass）。详见 `docs/aes-cryptanalysis.md`、`docs/aes-latest-literature-2026-12.md`、`docs/aes-9-10-rounds.md` 与 `docs/aes-blackbox-10-round-campaign.md`。
  - **跨密码方法迁移实验**：`analysis/aes_method_transfer.py` 实测 cube/高阶差分、yoyo、subspace trail、内部差分/列对称与旋转对称迁移、value-MITM 依赖与限时 SAT，并扩展结构/代数/key-schedule 桥接探针（4 轮 impossible differential、轮密钥线性秩 448/449/960、S-box 39 个二次关系与 7800 二次方程规模、key-schedule activity 4 活跃 S 盒、精确 byte-XOR 模型 + DDT 可实现 2^-24 差分 trail + base-key witness、fixed key-schedule trail 下 10 轮 related-key cipher 差分精确 XOR activity 下界 ≥35 活跃 cipher S 盒且单 trail DP ≤2^-210、列周期 32/64-bit 对称子空间被 key schedule/ARK 立即破坏且 S-box/MixColumns 无旋转对称、BCT 最大 6/switch prob 2^-5.415、Z3 证明 4 连续周期 2 对称轮密钥窗口全 UNSAT（最长 3 连续/状态对称最多 2 完整轮）、4 项结构拼接评估、related-key boomerang 分拆 3+7/5+5/7+3 下界合计 36/38/35 且标准 boomerang 数据下界 2^432/2^456/2^420、slide/自相似审计给出恰好 10 个弱密钥/单相等轮密钥对、最大连续相等轮密钥 2、弱密钥类占比 2^-124.68 且 non-periodic、AES S-box DLCT 精确计算 max|DLCT|=32/归一化偏差 2^-3/直方图 {8:21420,16:18870,24:13260,32:3315}/非零零对 56865/8160、mixture/exchange 恒等式审计 Lemma1/Lemma2/Theorem1/4轮 exchange-difference relation 全部 48/48 匹配、S-box 代数免疫审计 8 坐标 AI=4/255 非零线性组合 AI 直方图 {4:255}/无 degree≤3 零化子、中国玄学/术数对照审计 5 种映射在 key-byte 排名/Hamming/16-bit 10轮 cube 上均与随机猜测统计一致无加速、阴阳/太极/五行生克/洛书对宫/卦变 5 种对立启发式在 key-byte 排名/互补对排名/Hamming/10轮 cube 上均与随机一致且 S-box 互补匹配 2/256、key-schedule 互补匹配(除K0)=0、密文互补 Hamming=62.81/128，另增 zero-correlation 评估行）；3 轮积分对照/4 轮 yoyo/2 轮 subspace trail 成立但止步，10 轮 SAT 超时，key-schedule/related-key 结果仅为密钥差分自由度结构性质或负界；结论 `no_practical_blackbox_break`、未恢复密钥，第 13 类契约 `method-transfer` 强制负结果边界（实验 #130–#165，契约 #185 pass）；详见 `docs/aes-method-transfer-lab.md`。
  - **5 轮 retracing boomerang / yoyo 全密钥恢复**：`analysis/aes_retracing_boomerang.py` 复现公开 5/10 轮 AES-128 全密钥恢复（ACC；数据 2^15 / 时间 2^16.5 / 内存 2^9）；实现 5 轮快速 AES、mixture swap、DDT/MITM 列恢复与 4 个列旋转，独立 5 轮 re-encryption 复核；公共基线复现，不是 10 轮完整 AES 破解；第 14 类契约 `reduced-round-key-recovery`，实验 #134/#135，契约 #125 pass；详见 `docs/aes-5-round-retracing-boomerang.md`。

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

### 3.7 不可能差分证明与自动搜索

- `analysis/impossible.py`：固定输入/输出差分，用 SPN DDT/线性层 CP-SAT 判可满足性；`INFEASIBLE` => `impossible`，`FEASIBLE` => 返回一条 witness trail。
- 固定差分对证明覆盖 PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI（6/43）。
- `auto_search`：自研 ternary miss-in-the-middle 自动搜索（`0/1/*` 模式过近似传播；中间位冲突即证明不可能），再用精确 CP-SAT 做二次不可行性认证；若 ternary 模式无冲突，则在剩余时间预算内启动有界精确 CP-SAT 单 bit/nibble 端点扫描兜底；默认覆盖 PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI（6/43）。
- 实测 PRESENT/GIFT/RECTANGLE/SKINNY 2–5 轮、LED 2–3 轮、MIDORI 2–4 轮均自动找到并认证 `impossible` 对（例如 PRESENT 4 轮 `...10 -> ...01`）；`search_single_bit` 保留为随机采样基线。
- 边界：自动搜索的候选空间是单 bit/nibble 差分，不声称覆盖所有不可能差分；ternary 模式传播是过近似，因此“找到冲突”是可靠证明，“未找到冲突”不等于不存在；LED/MIDORI 部分轮数依赖有界 CP-SAT 扫描，超时可能返回 `not_found`。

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

### 3.22 本轮新增的 14 个结构模型

- **TEA / XTEA**：`analysis/arx_trails.py`；首 N cycles（每 cycle 2 个 Feistel 半轮），固定参考密钥；模加使用精确 carry 自动机，报告中对所有 carry 路径求和得到差分概率。
- **HIGHT**：首 N 个 regular round（默认 2），8-bit carry 自动机；`x1 + f1(x0)` 采用标准 ARX 加数独立假设。
- **CLEFIA**：`analysis/clefia_trail.py`；首 N 个 GFN4 轮，S0/S1 的 8-bit DDT + M0/M1 的 GF(2^8) 扩散；密钥调度/白化在 XOR 差分中消去。
- **Camellia**：`analysis/camellia_trail.py`；首 N 个 Feistel 轮，SBOX1-SBOX4 的 8-bit DDT + P 层；FL/FL^-1 与白化未建模。
- **BELT**：`analysis/belt_trail.py`；首 N 轮（默认 1），H S-box DDT + 32-bit 加/减自动机；使用固定 256-bit 参考密钥，加数独立假设。
- **Gimli**：`analysis/gimli_trail.py`；首 N 个 permutation 轮（24 轮中），SP-box 的 AND/OR 门级差分权重，XOR/旋转/移位线性。
- **SHA-3**：`analysis/sha3_trail.py`；Keccak-f[1600] 首 N 轮，320 个 5-bit chi S-box + theta/rho/pi 线性层；1 轮约 3–4 分钟，默认只跑 1 轮。
- **ZUC**：`analysis/zuc_trail.py`；单次 F 函数，两个 32-bit 模加 + L1/L2 + S0/S1；LFSR 与初始化未建模。
- **ChaCha20 / Salsa20**：`analysis/stream_qr.py`；单 quarter-round 的 ARX 差分 trail，精确模加 DP；不是完整 20 轮流密码模型。
- **Grain-128 / Grain-128AEAD**：`analysis/boolean_trails.py`；首 N 个初始化拍（默认 16/256），布尔 AND 门级差分；AEAD 封装未建模。
- **Trivium**：首 N 个初始化拍（默认 70/1152），布尔 AND 门级差分。

所有模型都带 `model_boundary` 字段；`verified` 只表示模型内部一致/独立复核通过，不等于复现论文的完整攻击。

### 3.23 本轮可复现的实验结果（节选）

下表是平台在本机跑出的**模型内特征概率**，用于展示深度，不代表完整 cipher 攻击：

| 模型 | 轮数/拍数 | 特征概率 | 独立复核 |
| --- | ---: | ---: | --- |
| TEA | 1 cycle (2 半轮) | 2^-10.98 | ✅ |
| XTEA | 1 cycle | 2^-9.00 | ✅ |
| HIGHT | 2 regular rounds | 2^-11.00 | ✅ |
| CLEFIA | 1 / 2 / 3 GFN4 rounds | 2^-5.42 / 2^-27.68 / 2^-41.25 | ✅ |
| Camellia | 1 / 2 Feistel rounds | 2^-6.00 / 2^-36.00 | ✅ |
| Gimli | 2 / 4 / 8 rounds | 2^-6 / 2^-28 / 2^-212 | ✅ |
| BELT | 1 round | 2^-57.87 | ✅ |
| Grain-128 | 16 / 256 init clocks | 2^-3.00 | ✅ |
| Trivium | 70 / 1152 init clocks | 2^-2.00 | ✅ |
| ZUC F | 1 F call | 2^-23.42 | ✅ |
| ChaCha20 QR | 1 quarter-round | 2^-4.00 | ✅ |
| Salsa20 QR | 1 quarter-round | 2^-3.00 | ✅ |
| SHA-3 | 1 / 24 rounds | 2^-2.00（约 4 分钟） | ✅ |

### 3.24 本轮新增 linear 模型

- **AES**：`analysis/aes_active.py` 增加 `linear` 模式，复用 wide-trail 分支数下界；4 轮给出 25 个活跃 S 盒下界，标记 `active-sbox-linear-bound`，不是完整 8-bit LAT 特征。
- **Ascon / PHOTON / Xoodoo**：复用 `spn.search_linear`，用 S 盒 LAT 与线性层转置；1 轮实测均 2^-1 相关、独立复核通过。
- **SHA-3**：`sha3_trail.search_linear`，5-bit chi LAT + theta/rho/pi；1 轮约 4 分钟。
- **Alzette / CHAM / SPECK / LEA / SPARX**：`analysis/arx_linear.py`，模加线性相关 carry 自动机 + 精确 DP/线使用 parity 复核；SPECK 6 轮相关 2^-58、LEA 6 轮 2^-174、SPARX 6 轮 2^-42（均为 reduced-round/component 边界）。

### 3.25 2026-12-15 新增：专用 linear、Bit Expression 前端、Trail Graph 与不可能差分自动搜索

- **SM4 linear**：`analysis/sm4_linear.py`，精确 8-bit S 盒 LAT（60946 个非零 LAT 转移）+ 32-bit `L` 线性层转置/线使用 parity；4 轮最优相关 2^-3（1 个活跃 S 盒）；1–3 轮存在因 Feistel 字移位产生的 weight-0 线性 trail，已在 `model_boundary` 标注，属于真值而非 bug。
- **SIMON linear**：`analysis/simon_linear.py`，active-AND 线性特征（每个活跃 AND 权重 1，符号由 `a&b` 奇偶决定），6 轮权重 6 → 2^-6，独立 wire-use parity 复核；结构签名忽略 round-key parity。
- **LEA / SPARX linear**：`analysis/arx_linear.py` 新增 `lea_search`、`sparx_search`；SPARX 用 16-bit ARX box + 每 3/4 个 ARX 轮后的 L2/L4 线性层；所有模加相关均用精确 DP 重算。
- **BONC 风格 Bit Expression 前端**：`analysis/bit_expr.py` 用纯 Python 符号位向量 `SymWord` 符号执行参考实现代码（调用真实 `_f`、`_encrypt_words`、`_a/_l2/_l4` 等），抽取哈希一致的 bit-expression DAG；支持与参考加密随机样本精确比对，并自动编译为 CP-SAT 线性模型（`engine=bit-expr`）。**扩展至 10 个算法**：SIMON/SPECK/LEA/SPARX/TEA/XTEA/ChaCha20/Salsa20/CHAM/Gimli；新增 shift/AND-const 线性 mask 传播、OR 降级为 XOR+AND、常量加法用 Kogge-Stone XOR/AND/shift 电路降级（TEA 门级模型避免 word-level add 的零相关掩码问题）。SIMON 4 轮 2^-3、SPECK 4 轮 2^-8、LEA 3 轮 2^-55、SPARX 3 轮 2^-4、SPECK/LEA/SPARX 与专用模型最优值一致；CHAM 2 轮 2^-1 与专用模型一致。
- **新增 bit-expr linear 覆盖**：TEA 2 cycles 2^-11（1 cycle 存在相关 1 的 LSB 线性关系）、XTEA 3 cycles 2^-82、ChaCha20/Salsa20 单 quarter-round 2^-1（component）、Gimli 3/4 轮 2^-1/2^-3、CHAM 2 轮交叉验证 2^-1；真实 linear 覆盖从 21/43 提升到 **26/43**。
- **cryptagraph 风格 Trail Graph**：`analysis/trail_graph.py` 把 CP-SAT 枚举的 linear trail 建成分层 mask-state 多重图（节点=轮边界 mask，边=单轮局部相关与符号），做 k-best 路径搜索（可重组未单独枚举的路径）与中间层状态聚类；接入 PRESENT/GIFT `linear-hull` 的 `engine=trail-graph`，并记录 PRESENT 4 轮 graph hull 实验（4 条 trail、分层图与 dominant cluster 输出）。
- **impossible-differential 自动搜索**：见 3.7；`auto_search` 采用 ternary miss-in-the-middle 模式传播 + 有界精确 CP-SAT 端点扫描兜底 + CP-SAT 认证；覆盖扩展到全部 6 个 SpnSpec（新增 LED/MIDORI，缓存 DDT/线性层矩阵后模式传播显著加速）；注册表在未给固定差分对时默认走自动搜索。
- 平台真实 linear 模型覆盖从 17/43 提升到 **26/43**；capability scope 计数保持完整/未标注 19 + reduced-round 20 + component 4；方法族覆盖仍全部达标，`planner_ciphers=38`（规划层单独报告）。
- 本轮新增 11 个实验（#113–#123）：SIMON/LEA/SPARX/SM4/TEA/XTEA/ChaCha20/Salsa20/Gimli linear、SIMON bit-expr、PRESENT trail-graph linear hull。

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
symagent search --cipher xoodoo --method linear --rounds 1
symagent search --cipher ascon --method linear --rounds 1
symagent search --cipher photon --method linear --rounds 1
symagent search --cipher sha3 --method linear --rounds 1
symagent search --cipher aes --method linear --rounds 4
symagent search --cipher alzette --method linear --rounds 4
symagent search --cipher cham --method linear --rounds 12
symagent search --cipher speck --method linear --rounds 6
symagent search --cipher simon --method linear --rounds 6
symagent search --cipher sm4 --method linear --rounds 4
symagent search --cipher lea --method linear --rounds 6
symagent search --cipher sparx --method linear --rounds 6
symagent search --cipher simon --method linear --rounds 4 --engine bit-expr
symagent search --cipher tea --method linear --rounds 2
symagent search --cipher xtea --method linear --rounds 3
symagent search --cipher chacha20 --method linear --rounds 1
symagent search --cipher salsa20 --method linear --rounds 1
symagent search --cipher gimli --method linear --rounds 3
symagent search --cipher present --method impossible-differential --rounds 4
symagent hull --cipher present --method linear --rounds 4 --engine trail-graph --max-trails 4
symagent search --cipher alzette --method differential --rounds 4
symagent search --cipher tea --method differential --rounds 1
symagent search --cipher xtea --method differential --rounds 1
symagent search --cipher hight --method differential --rounds 2
symagent search --cipher clefia --method differential --rounds 1
symagent search --cipher camellia --method differential --rounds 1
symagent search --cipher belt --method differential --rounds 1
symagent search --cipher gimli --method differential --rounds 4
symagent search --cipher sha3 --method differential --rounds 1
symagent search --cipher zuc --method differential --rounds 1
symagent search --cipher chacha20 --method differential --rounds 1
symagent search --cipher salsa20 --method differential --rounds 1
symagent search --cipher grain-128 --method differential --rounds 16
symagent search --cipher trivium --method differential --rounds 70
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

- 除 AES 4 轮 Square 专用密钥恢复外，新模型主要是**特征/下界搜索**，不是密钥恢复，也不是完整 differential/hull 概率。
- `verified` 表示平台独立复核了结构、DDT/LAT 和线性层（或 AES 的 re-encryption/密钥编排一致性），不等于复现了论文中的完整攻击。
- AES 的 wide-trail 仍只覆盖 active-byte 下界，完整 8-bit DDT 特征搜索仍未实现；AES 可运行条件密钥恢复为 4/10 轮 Square，另在明确故障模型下有 10 轮单比特 DFA（非黑盒）；黑盒 10 轮方法组合审计为负结果（未找到实用黑盒密钥恢复），均不构成完整黑盒 AES 破解。
- 43/43 现在都有结构模型，但其中多个是**reduced-round 或 component 模型**，不是完整 cipher 概率模型：SHA-3（1 轮）、Grain（16/256 拍）、Trivium（70/1152 拍）、ZUC（单次 F）、ChaCha/Salsa（单 quarter-round）、BELT（首轮）、Alzette（4 轮 ARX box）、SM4/SIMON/LEA/SPARX/SM4 linear、AES 4 轮 Square 等；具体边界见每节和结果的 `model_boundary`。当前能力 scope 计数为完整/未标注 18 + reduced-round 21 + component 4。
- 方法族覆盖为 **family-aware**：块/AEAD/流密码按 7 个方法族检查；置换/component 不要求 key-recovery；Merkle-Damgård Hash 检查 `hash-differential/message-modification`。没有专用特征/证明模型的算法族由 `analysis/method_plans.py` 的 **generic method-planner** 补齐（`kind=method-plan`、`status=implemented-planner`），审计会单独报告 `planner_ciphers=38`；规划层不冒充已验证 trail/证明，真实模型仍以非方法的专用模块为准。
- 当前 Hash 做到全摘要差分采样与 MD5/SHA-1/SHA-256 单步消息修改；SM3 的 compression-level 修改仍未实现。
- division property 目前只支持 bit permutation 线性层（PRESENT/GIFT/RECTANGLE）；SKINNY/LED/MIDORI 的 XOR/MDS 层需要通用 BDP 编码。
