# AES 最新相关文献调研（2024–2026，检索日 2026-12-17）

> 目的：在继续扩展 SymAgent 的 AES 能力之前，先核对最新公开文献，避免把已经过时的攻击方向（例如“5 轮经典积分区分器”）当成下一步目标。
> 检索来源：IACR ePrint（按 AES/年份/攻击类型）、Open Cryptology 全文/摘要镜像、Designs Codes and Cryptography、IET Information Security、IACR Communications in Cryptology、Anthropic 技术报告页面。所有“verified”仅表示出处与指标已核对，**不等于**本平台已复现该攻击。

## 1. 一句话结论

**完整 10 轮 AES-128 仍然没有被实用破解；最新进展集中在 reduced-round 的低数据/低时间权衡、7 轮 AES-128 的 DS-MitM 改进、AES-192/256 低数据不可能多面体攻击、以及结构性区分器（related-differential / zero-difference / mixture-differential）。**

对 SymAgent 的直接含义：

1. 目前实现的 **3 个完整轮积分区分器 + 4 轮 AES-128 Square 密钥恢复** 是经典积分方向上的正确基线；**5 轮及以上不存在经典积分区分器**（IET 2025 已证明在独立轮密钥下 5 轮 AES 无积分区分器），不应把“找 5 轮积分区分器”作为下一步。
2. 5–6 轮更有希望的是 **mixture-differential、partial sums + FFT、低数据 polytopic sieving**；7 轮是 **DS-MitM + cross-ratio / Möbius bridge、impossible polytopic、related-differential 区分器**。
3. 低数据攻击的代价通常是指数级时间；平台应先把它们做成**透明的成本/边界规划**，而不是在本机假装复现 `2^34~2^105` 数据/时间攻击。
4. 2026 年出现了若干**实现特定**的攻击（DNN AES、neural realization、white-box WBSLT），它们不威胁标准 Boolean AES，不能混入标准 AES 的安全结论。
5. **2026-08 局部反演预印本（arXiv:2608.22904）**声称用 cycle finding + fast powering 做完整 AES-128 黑盒密钥恢复；平台审计见 `docs/aes-blackbox-10-round-campaign.md` 第 4.3 节：partial-key 实验需要已知 48–64 位密钥，小规模复现几乎全为准周期，n=128 预期约 `2^64` 次顺序黑盒调用、起点循环概率约 `2^-63.67`，fast powering 仍需要 `2^k` 次叶子调用。**不构成完整黑盒 10 轮破解**，KB 只登记文献信息、不登记为已验证攻击。
6. 2026-12 平台黑盒 10 轮方法组合探索（`aes-blackbox-campaign`，实验 #128/#129，契约 #113 pass）未找到实用黑盒 10 轮 AES-128 密钥恢复；公开最佳 full-round 仍为 biclique（原论文 `2^126.18`，Tao–Wu 2015 `2^126.01`/`2^72` 数据，全码本类 `2^125.56`）。

## 2. 按轮数的最新最佳结果（精选）

### 4 轮

| 攻击/区分器 | 数据 | 时间 | 内存 | 来源 | 备注 |
| --- | ---: | ---: | ---: | --- | --- |
| Square 积分密钥恢复（本平台可运行） | 768 CP（sets=3） | 3×2^20 次平衡检查 | 2^8 | `analysis/aes_integral.py`；Daemen–Knudsen–Rijmen 1997 | 4/10 轮；每集合 256 CP；约 0.36s（Python） |
| Polytopic Sieving | 3 CP | 2^40 | 2^32 | ePrint 2026/1865 | 论文作者报告完整工作站实现；非本地复现 |
| Polytopic Sieving | 4 CP | <2^34 | 2^24 | ePrint 2026/1865 | 数据最低方向；时间仍很高 |
| Guess-and-Determine | 1 KP / 2 CP | 2^120 / 2^80 | 2^120 / 2^80 | Biham et al. 2011（综述表） | 经典低数据基线 |

### 5 轮

| 攻击/区分器 | 数据 | 时间 | 内存 | 来源 | 备注 |
| --- | ---: | ---: | ---: | --- | --- |
| Mixture differential key recovery | 2^21.5 | 2^21.5 | 2^21.5 | Bar-On et al., CRYPTO 2018（ePrint 2018/527） | 2^21.5 恢复 24 key bits；完整密钥 <2^25；目前最佳 5 轮 CP 密钥恢复 |
| Polytopic Sieving | 10 CP | 2^61.7–2^62 | 2^41 | ePrint 2026/1865 | 极低数据、高时间；5/10 轮 |
| Multiple-of-8 key recovery | 2^32.6 CP | 2^32.6 | 2^31 | Shin et al., IEICE Trans. Fundamentals 2025/2026 | 首个基于 multiple-of-8 的密钥恢复；32-bit 子密钥、50.5% 成功率；不是最佳 5 轮 |
| Related-differential + zero-difference 区分器 | 2^27.2 CP / 2^23.32 ACP | 2^28.05 / 2^23.54 | 2^15.6 / 2^18 | Yan–Tan–Qi, ePrint 2026/1039 | 区分器，不是密钥恢复；63% / 81% 成功 |
| 经典积分区分器 | — | — | — | Zeng–Tian, IET Information Security 2025 | **证明 5 轮及以上不存在经典积分区分器**（独立轮密钥假设） |

### 6 轮

| 攻击/区分器 | 数据 | 时间 | 内存 | 来源 | 备注 |
| --- | ---: | ---: | ---: | --- | --- |
| Square + partial sums + FFT | 2^33 CP | 2^46.4 additions | — | Dunkelman et al., EUROCRYPT 2024（ePrint 2023/1659） | 最佳 6 轮攻击；作者完整实验实现；时间单位为 additions |
| 改进 mixture-differential | 2^22.88 CP | 2^70.74 encryptions | — | Yang–Tian, DCC 94:147 (2026) | 比以往 mixture-differential 6 轮攻击快约 2^8；同时给出 7 轮 AES-192/256（2^23.25 CP / 2^137.36） |
| 改进 boomerang（retracing+truncated） | 2^57 | 2^61 | 2^33 | Bariant et al., ePrint 2024/977 | 6 轮第二好攻击（仅次于 Square） |
| 多对角截断差分（ciphertext-only） | 2^99.2 ciphertexts | 2^113.4 additions（AES-128/192）；2^131 enc（AES-256） | 2^106.4 bytes | Kara–Balıkçı, ePrint 2026/1637 | **依赖 ASCII-encoded English plaintext 分布**；不是通用 ciphertext-only 攻击 |

### 7 轮

| 攻击/区分器 | 变体 | 数据 | 时间 | 内存 | 来源 | 备注 |
| --- | --- | ---: | ---: | ---: | --- | --- |
| DS-MitM + cross-ratio | AES-128 | 2^97 | 在线 2^92.4 enc（另 2^88.3 table MAs）；离线 2^96.6 enc | 2^92 states | Bao–Guo–List–Wang, ePrint 2026/1549 | 改进 Derbez et al. 2013 的 7 轮 AES-128；7/10 轮 |
| DS-MitM + Möbius bridge（预印本） | AES-128 | 2^105 | 2^89.3–2^91.4（rebalanced 2^96.3） | — | Nasr–Carlini, Anthropic 技术报告 2026-07-28 | **非同行评审预印本**；数据主导；完整攻击未运行，仅组件测试；待核验 |
| Impossible polytopic | AES-192 | 2^16 CP | 2^176 | 2^152.39 | Jiao et al., ePrint 2026/1963 | 7/12 轮；同轮数已知单密钥攻击中最低数据 |
| Mixture differential | AES-192/256 | 2^23.25 CP | 2^137.36 | — | Yang–Tian, DCC 2026 | 7 轮 AES-192/256 |
| Related-differential distinguisher | AES-128 | 2^125.6 CP | 2^127.18 | 2^129.4 | Yan–Tan–Qi, ePrint 2026/1039（ASIACRYPT 2026） | 首个数据低于全码本的 7 轮 secret-key 区分器；**非密钥恢复** |
| Key-independent zero-difference distinguisher | AES-128 | 2^126.2 | 2^126.2 | 2^126.2 | Shin et al., ePrint 2026/980（ASIACRYPT 2026） | 首个 7 轮 key-independent 区分器；成功率 ~77.8%；**非密钥恢复** |

### 8–14 轮（含 oversized-key 变体）

| 轮数 | 变体 | 攻击 | 数据 | 时间 | 内存 | 来源 |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 8/12 | AES-192 | DS-MitM | 2^107 CP | 2^172 | 2^96 | Derbez–Fouque–Jean, EUROCRYPT 2013（ePrint 2012/477） |
| 8/14 | AES-256 | DS-MitM | 2^107 CP | 2^196 | 2^96 | 同上 |
| 8/14 | AES-256 | Impossible polytopic（low-data） | 2^24 CP | 2^232 | 2^241.04 | ePrint 2026/1963 |
| 8/14 | AES-256 | Impossible polytopic（low-complexity） | 2^32 CP | 2^195.20 | 2^201.04 | ePrint 2026/1963 |
| 9/14 | AES-256 | DS-MitM | 2^120 CP | 2^203 | 2^203 | ePrint 2012/477 |
| 9/12 | AES-192 | MITM | 2^121 CP | 2^187.5 | 2^185 | Li–Jia–Wang, FSE 2014 |
| 10/10 | AES-128 | Biclique | 2^88 | 2^126.18 | 2^8 | Bogdanov–Khovratovich–Rechberger, ePrint 2011/449 |
| 12/12 | AES-192 | Biclique | 2^80 | 2^189.74 | 2^8 | 同上 |
| 14/14 | AES-256 | Biclique | 2^40 | 2^254.42 | 2^8 | 同上 |

> 全轮 biclique 相对暴力搜索只有边际加速，不是实用破解；AES-192/256 的相关密钥 boomerang（2009）需要 related-key 模型，不能当作标准单密钥结论。

## 3. 其他重要 2024–2026 文献

### 3.1 自动化/建模方法（可借鉴到 SymAgent）

- **Minimalist Model for Impossible Differentials**（Derbez–Euler，ePrint 2025/1552，SAC 2025）：用“probable ID + inactive/unknown 两态”的正向 MILP 模型直接搜索不可能差分攻击；对 AES 能瞬间恢复 7 轮 AES-128 的最佳不可能差分攻击（匹配 Mala et al. 2010，经 Leurent–Pernot 改进）。**这是未来给 SymAgent 增加 AES 不可能差分自动搜索的直接建模参考。**
- **Triangulating Meet-in-the-Middle Attack**（Zhao–Hou–Qin–Dong，ePrint 2026/598，CRYPTO 2024）：用改进三角算法解非线性约束的 neutral words，将 4/5 轮 AES-128 单明文密钥恢复的内存从 `2^80/2^96` 降到 `2^24/2^40`，并做了 4 轮 AES-128 部分密钥恢复实验。**说明低数据单明文攻击的关键瓶颈在内存/方程求解，不是数据。**
- **Conditional Linear Cryptanalysis 通用框架**（Che–Tian–Yang–Yang，ePrint 2026/1563）：提出 CLAT 与 conditional linear weight，MILP 自动搜索 conditional linear trails；4 轮 AES 条件线性区分器约 `2^115.60`（99.8% 成功），KB 已收录其 4 轮条件线性密钥恢复记录（time/data `2^115.28`、memory `2^61`）。另有 Ashur–Takke 的 4 轮线性区分器（ePrint 2023/398，JOC 2025）：`2^125.72` known plaintexts 并直接恢复 32 key bits。
- **New Techniques for Analyzing Differentials with Application to AES**（Dinur，ePrint 2025/1326，EUROCRYPT 2026）：证明 8 轮 AES 任意非平凡差分概率与随机置换期望 `1/(2^128-1)` 的加性误差不超过 `2^-128/50`，以及 40 轮 AES 与 pairwise independent permutation 的距离 ≤ `2^-135`。**这是理论安全证据，不是攻击。**
- **New Records for Practical-data Chosen-plaintext Attacks on Round-reduced AES**（Bao–Guo–List–Wang，IACR CiC 2(4)，2026）：改进 DS-MitM 约束，改进所有 AES 版本的 practical-data chosen-plaintext 攻击；与 ePrint 2026/1549 同一作者团队的近期工作。

### 3.2 区分器与结构性分析

- **Related-Differential Distinguishers on up to 7 Rounds of AES**（ePrint 2026/1039，ASIACRYPT 2026）：5 轮 CP/ACP 区分器 `2^27.2`/`2^23.32` 数据；6 轮 shifted diagonal 替代区分器；7 轮第一个数据低于全码本的 secret-key 区分器（`2^125.6` CP）。**是 distinguisher，不是 key recovery。**
- **Key-Independent Secret-Key Distinguisher for 7-Round AES**（ePrint 2026/980，ASIACRYPT 2026）：joint generalized zero-difference property，数据/时间/内存均 `2^126.2`，成功率约 77.8%；仅在小规模 AES 上实验验证。
- **Multiple-of Property for Related-Differential Distinguishers on 5-Round AES**（ePrint 2026/1286）：指出 5 轮相关差分区分器的 quartet 计数具有 multiple-of 形式，并修正了成功概率/数据估计（`2^27.2` 数据下 63% 成功；小 bundle pairing 可到 65%）。
- **Revisiting the Transferability of Chosen- to Known-plaintext Attacks**（ePrint 2026/1759，SAC 2026）：将不可能差分、rectangle、mixture 等差分类攻击迁移到 random known-plaintext 模型，复杂度仍极高，不威胁完整 AES。

### 3.3 实现特定攻击（不要混入标准 AES 结论）

- **Second Round Key Recovery and a Floating-Point Attack on DNN-based AES Implementations**（ePrint 2026/1919）：针对 DNN 实现的 AES；包括 float 输入未取整导致的密钥恢复（128 chosen queries）和 AES-256 第二轮密钥恢复（约 `2^39` 查询）；作者同时给出 clamp 防护。**不是标准 AES 攻击。**
- **Assessing Geometric Security of AES Neural Realizations**（ePrint 2026/734）：自然 ReLU 网络实现虽在 Boolean 输入上 bit-exact，但在实数 oracle 访问下泄露 key-dependent linear regions，可线性时间恢复主密钥。**威胁模型是连续实数 oracle，不是标准 AES。**
- **Quotienting Redundant Tables: Practical Master-Key Recovery from WBSLT White-Box AES**（ePrint 2026/2729）：利用 white-box 查表结构中的 16×16 商空间恢复 master key（中位 146 次编码输入）；**仅针对 WBSLT white-box 实现。**

## 4. 对 SymAgent 下一步的判断

### 4.1 已有能力如何对齐最新文献

- 我们的 **4 轮 AES-128 Square 密钥恢复** 仍是“实际时间可运行”的基线（768 CP、约 0.36s），与最新低数据 polytopic 攻击形成清晰的**数据-时间权衡**：最新文献追求 3–4 CP，但时间 `2^34–2^40`；平台追求实际运行速度，仍用 768 CP / `2^21.6` 检查。
- 我们的 **3 个完整轮积分区分器** 与 IET 2025 的“5 轮无积分区分器”结论一致；**不应实现/宣称 5 轮经典积分区分器**。6 轮 Square 攻击必须走 partial sums + FFT（`2^33` CP / `2^46.4` additions），不是本机能全量跑的。
- 7 轮的分水岭是 **DS-MitM 类**（时间/数据仍 `2^92+`/`2^97+`）与 **impossible polytopic / mixture differential（AES-192/256）**；现有 KB 的 7 轮 AES-128 impossible differential/MITM 记录需要被 2026 cross-ratio 结果更新（已在 KB 新增）。
- 2026 年 “7 轮 AES 被 AI 改进”的新闻对应 Nasr–Carlini 预印本：仅 7/10 轮，数据 `2^105` 起主导作用，完整攻击未跑；平台不应把它当作“AES 被破解”。

### 4.2 建议的后续实现优先级（结合文献）

1. **已完成（本轮）**：
   - 把上述 2024–2026 文献与 benchmark 记录固化进 `kb/literature/aes-recent.yaml`、`kb/benchmarks/aes-recent.yaml`；
   - `aes_integral.plan` 增加按 4–14 轮的最新文献景观（`literature_best_known`）与每项边界/来源；CLI `aes-attack --mode plan` 可见；
   - 纯 Python 参考模型从 AES-128 扩展到 **AES-192/256 reduced-round**（`expand_key`/`encrypt_block`/`decrypt_block`/`AesReducedCipher`），积分区分器支持 AES-128/192/256（`variant`），为后续研究 oversized-key 文献提供基础。
2. **下一优先（建议）**：
   - **5 轮/6 轮攻击成本规划器**：把 mixture differential（5 轮 `2^21.5` 数据/时间/内存；6 轮 `2^22.88`/`2^70.74`）、partial sums+FFT（6 轮 `2^33` CP / `2^46.4` additions）、boomerang 纳入 `aes-attack --mode plan`/KB；若要在本机做大实验，5 轮 mixture-differential 的 `2^21.5` 数据仍偏重，应先用已有模型做小规模验证/成本核算，而不是假称全量复现。
   - **7 轮 impossible-differential / DS-MitM 建模**：优先参考 Derbez–Euler 2025 的正向 MILP 模型（AES 不可能差分自动搜索）与 ePrint 2026/1549 的 cross-ratio 匹配（仅作建模/规划）；这类攻击数据/时间仍远超本机，结果应明确 `literature_plan`。
   - **4 轮条件线性区分器**：ePrint 2026/1563 的 CLAT/MILP 框架与 KB 已有记录（time/data `2^115.28`）适合做“条件线性 trail 自动搜索”建模练习；同样不是本机可枚举的数据量。
   - **AES-192/256 低数据 impossible polytopic 规划**：最新 ePrint 2026/1963 给出了 7 轮 AES-192 / 8 轮 AES-256 的低数据结果；平台可在 `plan` 中提供对比，但不宣称实现其攻击。
3. **必须保留的边界**：
   - 4 轮及以下 reduced-round / 区分器与密钥恢复分开标注；
   - 文献值 vs 平台复现严格区分（`verified` 语义、`platform_reproduced=false`）；
   - 不把 5 轮以上经典积分、AES-192/256 结果、7 轮区分器、预印本、实现特定攻击写成完整 AES 破解。

## 5. 参考文献（精选，均已核对摘要/页面）

1. Kölbl, *Polytopic Sieving: Practical Low-Data Key-Recovery Attacks on Reduced-Round AES*, ePrint 2026/1865.
2. Bao, Guo, List, Wang, *The Cross-ratio Property and Its Use for Cryptanalysis of Round-reduced AES*, ePrint 2026/1549.
3. Kara, Balıkçı, *Multi-Diagonal Truncated Differentials and Ciphertext-Only Attacks on Reduced-Round AES*, ePrint 2026/1637.
4. Yan, Tan, Qi, *Related-Differential Distinguishers on up to 7 Rounds of AES*, ePrint 2026/1039 (ASIACRYPT 2026).
5. Shin et al., *Key-Independent Secret-Key Distinguisher for 7-Round AES based on the Joint Generalized Zero-Difference Property*, ePrint 2026/980 (ASIACRYPT 2026).
6. Jiao, Hu, Li, Wang, Feng, *Impossible Polytopic Cryptanalysis: A Framework for Block Ciphers with Oversized Keys*, ePrint 2026/1963.
7. Zhao, Hou, Qin, Dong, *Triangulating Meet-in-the-Middle Attack*, ePrint 2026/598 (CRYPTO 2024).
8. Derbez, Euler, *Minimalist Model for Impossible Differentials*, ePrint 2025/1552 (SAC 2025).
9. Dinur, *New Techniques for Analyzing Differentials with Application to AES*, ePrint 2025/1326 (EUROCRYPT 2026).
10. Bariant, Dunkelman, Keller, Leurent, Mollimard, *Improved Boomerang Attacks on 6-Round AES*, ePrint 2024/977.
11. Dunkelman, Ghosh, Keller, Leurent, Marmor, Mollimard, *Partial Sums Meet FFT: Improved Attack on 6-Round AES*, ePrint 2023/1659 (EUROCRYPT 2024).
12. Shin et al., *Multiple-of Property for Related-Differential Distinguishers on 5-Round AES*, ePrint 2026/1286.
13. Sun, List, Zhang, *Revisiting the Transferability of Chosen- to Known-plaintext Attacks and Applications to Round-reduced AES*, ePrint 2026/1759 (SAC 2026).
14. Yang, Tian, *Revisiting mixture-differential cryptanalysis on AES: new techniques and results*, Designs Codes and Cryptography 94:147 (2026), DOI 10.1007/s10623-026-01868-0.
15. Zeng, Tian, *A New Method for Constructing Integral-Resistance Matrix for 5-Round AES*, IET Information Security 2025, DOI 10.1049/ise2/3447652.
16. Bao, Guo, List, Wang, *New Records for Practical-data Chosen-plaintext Attacks on Round-reduced AES*, IACR CiC 2(4), 2026, DOI 10.62056/a33zzo-3y.
17. Che, Tian, Yang, Yang, *A Generalized Framework for Conditional Linear Cryptanalysis and Its Application to AES-Like Ciphers*, ePrint 2026/1563.
18. Ashur, Takke, *A New Linear Distinguisher for Four-Round AES*, ePrint 2023/398, J. Cryptology 38:30 (2025).
19. Bar-On, Dunkelman, Keller, Ronen, Shamir, *Improved Key Recovery Attacks on Reduced-Round AES with Practical Data and Memory Complexities*, ePrint 2018/527 (CRYPTO 2018).
20. Nasr, Carlini, *Cryptanalysis of 7-Round AES via the Algebraic Structure of its S-box*, Anthropic technical report, 2026-07-28 (preprint, not peer-reviewed).
21. Kim, Lee, Lee, *Second Round Key Recovery and a Floating-Point Attack on DNN-based AES Implementations*, ePrint 2026/1919.
22. Kim, *Assessing Geometric Security of AES Neural Realizations: Linear-Time Key Recovery via Neural Leakage*, ePrint 2026/734.
23. Bang, Lee, *Quotienting Redundant Tables: Practical Master-Key Recovery from WBSLT White-Box AES*, ePrint 2026/2729.
24. Bogdanov, Khovratovich, Rechberger, *Biclique Cryptanalysis of the Full AES*, ePrint 2011/449.
