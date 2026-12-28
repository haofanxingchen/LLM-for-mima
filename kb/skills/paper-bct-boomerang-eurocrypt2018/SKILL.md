---
name: paper-bct-boomerang-eurocrypt2018
description: Paper reproduction playbook for Cid-Huang-Peyrin-Sasaki-Song (EUROCRYPT 2018, cid2018bct) Boomerang Connectivity Table (BCT), S-box boomerang uniformity, and empirical PRESENT-80 quartet verification.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, get_method_card, search_kb, verify_evidence, check_claim_contract, context_read, finish
tags: [paper-reproduction, BCT, boomerang, S-box, PRESENT, AES, SM4, EUROCRYPT-2018, cid2018bct]
---

# 论文复现指南：Boomerang Connectivity Table（EUROCRYPT 2018）

## 1. 论文信息与边界声明
- **论文**：Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song, *"Boomerang Connectivity Table: A New Cryptanalysis Tool"*（EUROCRYPT 2018，LNCS 10821，pp. 683–714；DOI `10.1007/978-3-319-78375-8_22`，库内 slug `cid2018bct`）。
- **复现对象**：
  1. 11 个标准对称密码 S 盒（PRESENT、GIFT、RECTANGLE、SKINNY-4、MIDORI-Sb0、CRAFT、TWINE、PRINCE、WARP、AES、SM4）的精确 BCT、回旋镖均匀度（Boomerang Uniformity）与理论不变量检验；
  2. reduced-round PRESENT-80（1–3 / 31 轮）上 BCT 概率 1 开关、BCT=0 不相容陷阱与 3 轮三明治（`1r E0 + 1r BCT + 1r E1`）的 fresh-key 实测四元组验证。
- **严格边界**：仅复现 S 盒 BCT 性质与 1–3 轮 PRESENT 区分器级验证；**不是**完整 31 轮 PRESENT 破解，也不覆盖多轮 BCT 扩展（FBCT / UBCT / LBCT / DLCT）。

## 2. 论文核心思想
1. **为什么传统回旋镖估计 `p²q²` 既可能低估也可能高估**：
   - 经典 Wagner 回旋镖攻击假设上下两半 $E_0, E_1$ 相互独立，返回概率近似为 $p^2 q^2$。但在中间边界（特别是单层 S 盒开关）上，四元组 $(P_1, P_2, P_3, P_4)$ 的 4 个状态并非独立，传统方法忽略了四元组在同一 S 盒上的相关性：
     - **低估（S-box Switch 增益）**：某些 $(\Delta_i, \nabla_o)$ 的真实开关概率远高于 $\mathrm{DDT}^2$，甚至在 4-bit S 盒上可达 **概率 1**；
     - **高估（不相容陷阱 / Incompatibility）**：即使 $\Delta_i$ 与 $\nabla_o$ 各自在 DDT 中都有高概率差分，若中间层 $\mathrm{BCT}(\Delta_i, \nabla_o) = 0$，实际四元组返回概率严格为 **0**。
2. **BCT 精确定义（Definition 1）**：
   对于 $n$-bit 双射 S 盒 $S$ 与输入/输出差分 $(\Delta_i, \nabla_o)$：
   $$\mathrm{BCT}(\Delta_i, \nabla_o) = \bigl|\{ x \in \mathbb{F}_2^n \mid S^{-1}(S(x) \oplus \nabla_o) \oplus S^{-1}(S(x \oplus \Delta_i) \oplus \nabla_o) = \Delta_i \}\bigr|$$
   其非平凡最大值 $\beta(S) = \max_{\Delta_i \neq 0, \nabla_o \neq 0} \mathrm{BCT}(\Delta_i, \nabla_o)$ 称为 **Boomerang Uniformity（回旋镖均匀度）**。
3. **四大核心数学性质**：
   - 边界恒等：$\mathrm{BCT}(0, \nabla_o) = \mathrm{BCT}(\Delta_i, 0) = 2^n$；
   - 偶性：对任意双射 S 盒，所有 BCT 项均为偶数；
   - 控制不等式：$\mathrm{BCT}(\Delta_i, \nabla_o) \ge \mathrm{DDT}(\Delta_i, \nabla_o)$（差分成立时自动满足同差回旋镖条件）；
   - 逆 S 盒对称性：$\mathrm{BCT}_S(\Delta_i, \nabla_o) = \mathrm{BCT}_{S^{-1}}(\nabla_o, \Delta_i)$。

## 3. 平台复现思路
- **核心模块**：`src/symagent/analysis/bct_boomerang.py`（CLI 入口 `symagent bct-analyze`）
  1. **精确表构建与性质自检**：`compute_bct` 与 `verify_bct_invariants` 对 11 个内置 S 盒逐一计算 BCT 并验证上述 4 条理论不变量（全部 `all_invariants_ok=true`）。
     - 实测与论文一致的关键数值：AES 与 SM4 均为 `DU=4, BU=6`（0 个概率 1 开关，32,640 个不相容零项）；TWINE 为 `DU=4, BU=6`；PRINCE 为 `DU=4, BU=10`；PRESENT / RECTANGLE / SKINNY-4 / MIDORI / CRAFT / WARP 均为 `DU=4, BU=16`（含概率 1 开关）；GIFT 为 `DU=6, BU=16`。
  2. **1 轮 PRESENT 极端对照实验（fresh-key 四元组采样）**：
     - **概率 1 开关**：选取 PRESENT S 盒 $(\Delta_i=1, \nabla_o=5)$（`BCT=16`），在 16 把随机密钥、512 个四元组上实测命中 **512/512（100.0%）**；
     - **不相容陷阱**：选取 $(\Delta_i=1, \nabla_o=1)$（`BCT=0`），同样 512 个四元组实测命中 **0/512（0.0%）**。
  3. **3 轮 PRESENT BCT 三明治实验（`1r E0 + 1r Em(BCT) + 1r E1`）**：
     - 自动搜索单半字节活跃三明治：选出 `alpha=0000000000000007`、`delta=0000000000100010`（中间轮 `ddt_mid=0` 而 `bct_mid=4`）；
     - 朴素 `DDT^2` 预测概率为 `0.0`，单三明治 BCT 下界为 `2^-10.0`；在 32 把随机密钥、8192 个四元组上实测命中 **4185/8192（51.09%，`2^-0.969`）**（叠加了多路径 boomerang hull 增益），直观验证了 BCT 与回旋镖聚合效应。

## 4. 复现关键要点与易错陷阱
- **必须使用 fresh random keys 采样四元组**：单把固定密钥下可能因密钥相关路径产生显著偏差，复现必须跨多把随机密钥平均并固定随机种子（`seed=42`）保证可重放。
- **注意轮数与末轮线性层约定**：`PresentCipher(key, rounds=r)` 对应 `r` 轮完整 `AddRoundKey → SBox → pLayer`（无末轮白化密钥），因此 1 轮开关的密文侧差分必须经过 `p_layer(do)` 变换。
- **区分单三明治下界与真实 Boomerang Hull**：3 轮实测命中率远高于单条 `p²·r_BCT·q²`（`2^-0.969` vs `2^-10`），原因是除目标单路径外还存在大量共享端点的多路径回旋镖开关；报告中须明确区分“单三明治 BCT 理论下界”与“实测总返回概率”。
- **4-bit 与 8-bit S 盒的设计权衡**：复现结果直观说明为何 TWINE（4-bit, `BU=6`）与 AES/SM4（8-bit, `BU=6`）抗单轮 BCT 开关显著优于 PRESENT/GIFT/SKINNY-4（`BU=16`）。

## 5. 复现命令与关联文件
```powershell
symagent bct-analyze --mode sboxes
symagent bct-analyze --mode reproduce --samples-1r 512 --samples-3r 8192 --seed 42
pytest tests/test_bct_boomerang.py
```
- 实现：`src/symagent/analysis/bct_boomerang.py`
- 测试：`tests/test_bct_boomerang.py`
- 文献条目：`kb/literature/index.yaml`（`cid2018bct`）、`kb/literature/enrichment.yaml`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_306_cid2018_bct`｜命令：`symagent repro-paper cid2018bct`
- **严格边界**：精确计算 AES（BU=6）、PRESENT（BU=16）、SKINNY（BU=16）的完整回旋镖连通表 BCT 并验证 BCT ≥ DDT²/2^n 理论下界。
- **实测耗时**：`1.733s`
- **实测指标**：
  - `aes_boomerang_uniformity`: `6`
  - `present_boomerang_uniformity`: `16`
  - `skinny_boomerang_uniformity`: `16`
  - `bct_ddt_lower_bound_exact`: `True`
  - `verified`: `True`
