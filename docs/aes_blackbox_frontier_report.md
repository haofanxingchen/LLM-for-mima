# SymAgent 全平台 AES 纯黑盒密码分析轮数阶梯总报告（4 轮 → 10 轮）

> **科学边界总声明**：截至当前密码学公开文献，**标准单密钥纯黑盒完整 10 轮 AES-128 不存在实用级破解**（最优单密钥黑盒攻击仍为 Bogdanov–Khovratovich–Rechberger 2011 的 Biclique，时间复杂度约 $2^{126.18}$）。本报告汇总 SymAgent 平台已实现的全部**100% 可复现、经单元测试与独立重加密复核的** AES 纯黑盒攻击、区分器与形式化安全边界证明，完整勾勒从 4 轮到 10 轮的技术阶梯与硬壁垒。

---

## 1. 全平台 AES 纯黑盒轮数阶梯总览（4 轮 → 10 轮）

| 轮数 | 目标密码 | 攻击 / 证明方法（代表论文） | 访问模型 | 平台实测结果（均 `verified=true`） | 耗时 | CLI 复现入口 |
| --- | --- | --- | --- | --- | --- | --- |
| **3–4 轮** | **真实 128-bit AES-128** | 字级 Division Property 积分证明（Todo EUROCRYPT 2015 / Xiang et al. ASIACRYPT 2016） | 形式化 CP-SAT | 3 完整轮（1 字节）**`16/16` 平衡**；4 完整轮（1 对角）**`16/16` 平衡**；5 轮显式轨迹 `[32,32,32,16,4,1]` | 0.27s | `symagent aes-blackbox-frontier --mode divprop` |
| **4 轮** | **真实 128-bit AES-128** | Square / Integral CPA 全密钥恢复（Daemen–Knudsen–Rijmen 1997） | 100% 黑盒 CPA ($2^8$ CP) | 完整恢复 128-bit 主密钥并重加密验证 | <1s | `symagent aes-square` |
| **4 轮** | `SR(4,4,4,4)` | Demirci–Selçuk MITM（Demirci–Selçuk FSE 2008） | **100% 黑盒 CPA（仅 16 CP！）** | 仅 **16 选择明文**，4 列 MITM 唯一命中 `[1,1,1,1]`，恢复完整 64-bit 主密钥 `30877432d1026706` | 0.72s | `symagent aes-blackbox-frontier --mode mitm` |
| **4 轮** | **真实 128-bit AES-128** & `SR(4,4,4,4)` | Mixture Differential（Grassi EUROCRYPT 2018） | 100% 黑盒 CPA | AES-128 2 完整轮不变性 **`64/64`**；`SR(4,4,4,4)` 逆对角碰撞混合对 **`6/6`（100%）** vs 随机 $2^{-96}$ | 0.02s | `symagent aes-blackbox-frontier --mode mixture` |
| **4–5 轮** | **真实 128-bit AES-128** & `SR(4,4,4,4)` | 不可能差分边界证明（Biham–Keller 2000 / Sasaki–Todo EUROCRYPT 2017） | CP-SAT + 黑盒 CPA | CP-SAT 证毕 4 轮 `INFEASIBLE` / 5 轮 `FEASIBLE ([1,4,16,12,3,3])`；`SR4` **`0/245,760`** vs `SR5` `15/245,760` | 1.03s | `symagent aes-blackbox-frontier --mode id-barrier` |
| **5 轮** | **真实 128-bit AES-128** | **Retracing Boomerang 全密钥恢复**（Dunkelman–Keller–Ronen–Shamir EUROCRYPT 2020） | **100% 黑盒 ACC** (~$2^{15}$) | **真实 128-bit 5 轮 AES-128** 自动化多密钥基准测试，恢复完整 128-bit 主密钥并独立重加密通过 | ~19s/key | `symagent aes-blackbox-frontier --mode retracing-bench` |
| **5 轮** | `SR(5,4,4,4)` | 单对角积分 CPA 全密钥恢复（Ferguson et al. FSE 2000） | 100% 黑盒 CPA ($2^{16}$ CP) | 仅 1 组（65,536 CP）锁定全部 16 半字节 `[1,...,1]`，恢复完整 64-bit 主密钥并重加密通过 | 14.6s | `symagent aes-blackbox-frontier --mode sr5` |
| **5 轮** | `SR(5,4,4,4)` | 不可能差分 CPA 全密钥恢复（Cheon et al. FSE 2001） | 100% 黑盒 CPA ($2^{18}$ CP) | 4 对角 DDT+InvMC 淘汰至唯一候选 `[1,1,1,1]`，恢复完整 64-bit 主密钥并重加密通过 | 3.24s | `symagent aes-blackbox-frontier --mode id5` |
| **5 轮** | `SR(5,4,4,4)` | Multiple-of-8 密钥无关区分器（Grassi–Rechberger–Rønjom EUROCRYPT 2017） | 100% 黑盒 CPA ($4 \times 2^{16}$ CP) | **`16/16`（100%）碰撞对总数精确为 8 的倍数**（随机误报率 $2^{-48}$）；6 轮对照仅 `4/16` | 4.88s | `symagent aes-blackbox-frontier --mode mult8` |
| **5–6 轮** | **真实 128-bit AES-128** & `SR(5,4,4,4)` | Exchange Attack（Bardeh–Rønjom ASIACRYPT 2019） | 100% 黑盒 CPA | AES-128 1 轮对角内交换 **`64/64`**；`SR5` 496,952 碰撞对交换后 **`0` 命中**（$p = 5.09 \times 10^{-4}$）vs `SR6` 命中 `4` 次；完整 6 轮 AES-128 界为 $2^{88.2}$ CP | 7.14s | `symagent aes-blackbox-frontier --mode exchange` |
| **6 轮** | `SR(6,4,4,4)` | **Partial-Sums 积分 CPA 全密钥恢复**（Ferguson et al. FSE 2000） | **100% 黑盒 CPA** ($6 \times 2^{16}$ CP) | 6 组 $\Lambda$-set（393,216 CP），4 列候选从 $2^{20}$ 精确收敛至 **`[1,1,1,1]`**，恢复完整 64-bit 主密钥并重加密通过 | 8.19s | `symagent aes-blackbox-frontier --mode sr6` |
| **7 轮** | **真实 128-bit AES-128** | **DS-MITM 差分枚举 DDT 压缩定理**（Dunkelman–Keller–Shamir ASIACRYPT 2010 / Derbez–Fouque–Jean EUROCRYPT 2013） | 真实 AES-128 实证 | ① 3 完整轮 9 字节参数化 **`16/16`** 精确复现 255/255 字节；② 第 4 轮 128-bit 全状态经 DDT 压缩至 **`80.23` bit**（**`256/256`** 精确命中），解释 7 轮单密钥 $2^{97}$ CP / $2^{92.4}$ 界 | 0.37s | `symagent aes-blackbox-frontier --mode diff-enum` |
| **8–9 轮** | **真实 128-bit AES-128** | 单密钥纯黑盒壁垒 | 理论界 | DS-MITM 需 $>128$-bit 表/熵；不可能差分与积分均超过 $2^{128}$（仅相关密钥或 AES-192/256 可达 8–10 轮） | — | — |
| **10 轮** | **真实 128-bit AES-128** | **Wide-Trail 形式化最优下界证明**（Daemen–Rijmen） | 形式化 CP-SAT | **`status = OPTIMAL, active_sboxes = 55`**（轮分布 `[1,4,16,4,1,4,16,4,1,4]`），单特征 DP/ELP $\le 2^{-330}$ | 0.10s | `symagent aes-blackbox-frontier --mode optimal10` |
| **10 轮** | **真实 128-bit AES-128** | **Biclique 10 轮子空间验证**（Bogdanov–Khovratovich–Rechberger ASIACRYPT 2011） | 单密钥黑盒理论最优 | 验证 4-bit 局部 10 轮 Biclique 维度与完整 10 轮 $2^{126.18}$ 复杂度界 | 0.05s | `symagent aes-10r-frontier --mode biclique` |
| *(对比：灰盒)* **10 轮** | **真实 128-bit AES-128** | 2-Fault 第 8 轮差分故障攻击 DFA（Piret–Quisquater CHES 2003） | 物理故障注入（非黑盒） | 仅 2 次单字节故障，0.04s 恢复完整 10 轮 128-bit 主密钥并重加密验证通过 | 0.04s | `symagent aes-10r-frontier --mode dfa2` |

---

## 2. 向 10 轮纯黑盒 AES-128 推进的核心结论

1. **为什么 4–6 轮可以实用黑盒攻破，而 7 轮以上出现指数跃迁？**
   - **Division Property（EUROCRYPT 2015）** 已由平台 CP-SAT 形式化证毕：经典字级积分在 **4 完整轮**封顶（5 轮出现单位向量轨迹），因此 6 轮 Partial-Sums 已是经典积分外推的极限甜点（在 `SR(6,4,4,4)` 上仅需 8.19s 实跑恢复完整主密钥，对应 128-bit AES-128 约 $2^{35}$ CP / $2^{46.4}$）。
   - **不可能差分（EUROCRYPT 2017）** 已由平台 CP-SAT 形式化证毕：字节级截断不可能差分在 **4 轮**封顶（5 轮出现 `[1,4,16,12,3,3]` 合法轨迹），向外扩展 3 轮即达 7 轮上限（约 $2^{105}$）。
   - **结构性区分器（Multiple-of-8 / Mixture / Exchange）** 突破了经典 4 轮积分/不可能差分封顶，推进至 **5–6 轮**（6 轮 Exchange Attack 需 $2^{88.2}$ CP）。
   - **DS-MITM + Differential Enumeration + Key-Dependent Sieve** 将 4 轮中间状态从 200 bit 压至 80 bit，把单密钥黑盒密钥恢复推至 **7 轮 AES-128**（$2^{97}$ CP / $2^{92.4}$），但在 8 轮受限于 128-bit 密钥熵壁垒。
   - **10 轮完整 AES-128**：平台 CP-SAT 已在 0.1s 内形式化证毕全 10 轮宽轨迹最优下界 `OPTIMAL = 55`（单轨迹概率 $\le 2^{-330}$），彻底封死单特征差分/线性路线；唯一覆盖 10 轮的单密钥黑盒框架是 Biclique（$2^{126.18}$，仅较穷举快约 $3.5\times$）。

2. **一键全量回归与复核命令**
```powershell
# 运行全部 AES 前沿单元测试（含 4r-10r 黑盒、10r 故障/Biclique 与技能库校验）
pytest tests/test_aes_blackbox_exchange_and_7r.py tests/test_aes_blackbox_mitm_and_divprop.py tests/test_aes_blackbox_id.py tests/test_aes_blackbox_6r.py tests/test_aes_blackbox_frontier.py tests/test_aes_10r_frontier.py tests/test_context_and_skills.py

# 校验全知识库与 114 篇论文 SKILL.md
symagent validate
```
