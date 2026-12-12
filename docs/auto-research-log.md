# 自主研究日志（2026-12-12 夜）

## 00:10 起点

- Bel-T-256 2 轮 IC1/IC2 已复现（IC1 5 位、IC2 37 位）。
- 3 轮 BDP 在 IC1/IC2/64-active/随机 8/9-active 模式下均无平衡位。

## 00:35 Bel-T 参考实现

- 新增 `scripts/belt_ref.py`。
- 用 STB 34.101.31 官方测试向量验证：

```text
plaintext  504C41494E5445585431364259544553
key        454E4352595054494F4E2F44454352595054494F4E204B455933324259544553
ciphertext BD7611FF2EC7545C0734381E30CBB2DD
```

- 结果：完全匹配。

## 00:55 经验积分搜索工具

- 新增 `scripts/belt_empirical_integral.py`（Python，适合 ≤2^20）。
- 新增 `scripts/belt_empirical.c`（C，支持把 2^32 立方拆成多进程）。
- 新增 `scripts/belt_ic2_split.sh`（16 路拆分 2^32 IC2 立方）。

## 01:10 3 轮经验搜索结果

### 16 位立方

- `C` 分支 bits 11–26（对应全局 75–90），3 轮：
  - Python 6 keys 曾出现 5 个共同零位；
  - 扩展到 20 keys 后共同零位为 0；
  - C 版本 30 keys、零常数基也得到 0。
  - 结论：此前的 5 个零位是噪声，不是积分。
- `D` 分支 bits 0–15，3 轮：6 keys 后共同零位 0。
- IC1 的 9 位，3 轮：8 keys 后共同零位 0。

### 32 位 IC2 全立方

- 输入：`C` bits 11–26 + `D` bits 0–15，共 2^32 个明文。
- 3 轮，16 路并行，每次约 62 秒。
- 6 个不同 key/base：
  - 单 key 零位数 57–77；
  - 交集逐 key 缩小，第 6 个 key 后为 0。
- 结论：**没有观察到 3 轮 IC2 积分**。单 key 的零位数接近随机函数期望（~64），不构成区分器。

## 当前结论

- Bel-T-256 的 3 轮 BDP 和经验搜索都没有给出候选区分器。
- 下一步优先级：
  1. 对 2 轮 IC1/IC2 做结构化变形（常数位、活跃 nibble 位置），寻找 3 轮经验候选；
  2. 若找到候选，再做 BDPT/inside-out 证明；
  3. 平台侧：把 Bel-T 参考实现、测试向量、复现记录纳入 KB/实验。

## 边界

- 经验搜索只覆盖有限 key/base；不能把“没找到”写成“不存在”。
- 没有证明的候选不能写成“积分区分器”，只能写“经验候选”。

## 01:45 平台侧：Bel-T 入 KB

- 新增 `kb/ciphers/belt.yaml`：
  - Bel-T-128/192/256 变体；
  - H S-box 256 项表；
  - 官方测试向量（明文/密钥/密文）。
- 新增 `kb/literature/belt.yaml`：
  - SAC 2018 积分攻击论文（`doi-10-1007-978-3-030-10970-7-4`）；
  - 2026 arXiv 规范译本（用于测试向量与实现核对）。
- `kb/benchmarks/collected.yaml` 增加 IC1、IC2 两条攻击记录。
- `kb/standards/standards.yaml` 增加 `stb-34-101-31`。
- 新增平台实现 `src/symagent/ciphers/belt.py`，支持 Bel-T-256 加/解密和 reduced rounds。
- 新增实验 #110 `belt-256-integral-repro-20261212`，证据 #134。
- `symagent ingest`：43 ciphers / 45 standards / 278 papers / 174 attacks / 110 experiments / 134 evidence。
- `validate` 0 errors / 0 warnings；`gaps` `{}`；`pytest` exit 0；FTS 709/709。
- scorecard 91.53/100。

## 01:55 未完成/失败记录

- 32 位分支 A 的 3 轮经验搜索第一次运行时 C 二进制被删，后 3 个 seed 未跑；已有 3 个 seed 的交集为 16 位，和随机期望一致，不构成候选。
- 下一步仍应优先做 BDPT/inside-out，而不是继续随机立方搜索。

## 02:25 2 轮结构化搜索

围绕 IC1 做了 2 轮 BDP 结构化扫描：

- `C` bit 17 或 18 + `D` byte 0..3：只有 `C` bit 17/18 + `D` byte 0 给出 5 个平衡位 `[91..95]`；
- 把 `D` byte 扩成 9 位（bit 0..8）仍是同样 5 位；
- 加上 `C` bit 17 与 18 同时活跃（10 位）仍是同样 5 位；
- `C` bit 18 + `D` byte 1/2/3 没有平衡位。

结论：IC1 不是唯一模式，但没有找到比 5 个平衡位更好的 2 轮 9/10 位 tradeoff。

## 03:05 24 位窗口经验扫描

- 用 C 工具扫描全部 105 个连续 24 位窗口，3 轮，4 个 key：
  - 每个窗口的共同零位数最多 10 个，和随机交集期望（约 8 个）一致；
  - 没有出现 ≥20 个共同零位的强候选。
- 对窗口 95 和 103 追加到 8 个 key：
  - 95 剩 bit 77；103 剩 bit 17；
- 追加到 20 个 key：
  - 两个窗口的共同零位都降为 0。
- 结论：24 位窗口的 3 轮经验候选是噪声，不构成区分器。

## 03:20 其他 2 轮分支对

对 2 轮 BDP 扫描 6 个 32 位分支对：

| 输入活跃分支 | 平衡输出位 |
| --- | --- |
| A+B | 32 位（C 分支） |
| C+D（IC2） | 37 位（A 27–31 + C） |
| 其他 | 0 |

A+B 是另一个 2 轮积分区分器，但平衡位数少于 IC2，且未在 SAC 2018 的两个示例中列出；先记录，不声称新攻击。

## 03:40 A+B 的 3 轮经验候选

- 输入 A+B 全活跃（32 位），3 轮：
  - 前 6 个 key/base：单 key 零位数 56–63，交集只剩 bit 42；
  - 追加 6 个 key/base：交集为 bits 31,77；
  - 12 个 key 的总交集为空（bit 42 在后 6 个 key 中消失，31/77 在前 6 个 key 中不存在）。
- 结论：bit 42 和 31/77 都是 6-key 随机交集的噪声；没有 3 轮 A+B 积分候选。

## 04:10 96-active 与平台收口

- 3 轮 BDP：分别固定 A/B/C/D 一个分支、其余 96 位活跃：均无平衡位。
- 3 轮 BDP：127 活跃（分别固定 bit 0,16,31,32,48,63,64,80,96,112,127）：均无平衡位。
- 平台：
  - BelT 参考实现、测试向量、KB 数据、两条攻击记录、code template 已入库；
  - 实验 #110/#111 的 `contract-check` 已 pass（补了 `reproduction_check`，payload 含 `ok=true`）；
  - `kb-report` 更新：43 算法、174 攻击、8/174 balanced_bits、52/174 access_model；
  - `validate` 0/0，`gaps {}`，`pytest` exit 0，FTS 710/710，scorecard 91.75/100。
- 平台：
  - BelT 参考实现、测试向量、KB 数据、两条攻击记录、code template 已入库；
  - 实验 #110/#111 的 `contract-check` 已 pass（补了 `reproduction_check`，payload 含 `ok=true`）；
  - `kb-report` 更新：43 算法、174 攻击、8/174 balanced_bits、52/174 access_model；
  - `validate` 0/0，`gaps {}`，`pytest` exit 0，FTS 710/710，scorecard 91.75/100。

## 下一步

- 不再做随机低数据立方；3 轮 BDP/经验都没有候选。
- 若继续冲新攻击，只剩：
  1. BDPT/inside-out（需要处理 BelT 的模加/模减，工作量大）；
  2. 差分/线性/密钥编排方向的专门搜索；
  3. 把 BelT 的“2 轮前沿 + 3 轮负结果”写成论文的验证章节。

## 04:40 BDPT 工具可行性

- 查 `external/bdpt`：它是 Python2 + Gurobi，且只针对 KLEIN/PRIDE/MANTIS/PRINCE 等 4 比特 S 盒 + 固定线性层；没有 BelT 的 8 比特 H S-box，也没有模加/模减的 BDPT 约束。
- 查 `external/mpt`：WARP 专用；`external/xoodoosat`：Xoodoo 专用。
- 结论：不能直接复用这些工具做 BelT BDPT/inside-out；需要自己生成 8 比特 S-box 的三子集传播表并写模加/模减约束，工作量和风险都明显高于前面的复现。
- 因此本轮不伪造 BDPT 结果；把“2 轮前沿 + 3 轮 BDP 负结果”作为可复现结论保留。

## 05:10 平台大更新（自动化轮次）

- 新增 `distinguisher-eval`：差分/线性区分器的 fresh-key 统计复核，带 p 值/置信区间，可 `--record` 落实验/证据。
- 新增 `discover`：搜索 → 模型复核 → 统计复核 → 报告的两段式 discovery loop。
- 新增 `method-cards`：A–K 方法卡从 19 张扩到 26 张，补 DLCT/BCT 等。
- 新增 `teacher-audit`：四子库字段/可执行性审计；当前 43 个算法 spec **全部 complete**。
- 新增 `kb/benchmarks/overrides.yaml`：只从 notes 抽 distinguisher_rounds，不改 rounds/source/verified。
- 文献：301 篇（2024+ 130），教材/综述 8 条；代码模板 56；实验 114；证据 140。
- `gaps` 现在不是空：PRESENT/GIFT 有 `platform_behind_benchmark`，这是真实的平台能力差距（差分搜索 10/19 轮 vs 公开 distinguisher 14/20 轮），不是数据缺失。
- 新增 `docs/literature-coverage-audit.md` 与 `docs/teacher-kb-gaps.md`，以后先查覆盖再判断“没人做过”。

## 05:20 当前判断

- 平台侧已经足够支撑“平台工程”主贡献：KB、证据、契约、统计复核、方法卡、教师审计、discovery。
- 新攻击/新区分器仍没有可证明结果；Bel-T 的 3 轮积分边界已反复验证。
- 下一步优先级：
  1. 把 PRESENT/GIFT 的 `platform_behind_benchmark` 作为真实 gap 记录，不强行清零；
  2. 继续补 A–K 方法卡/教材；
  3. 若还要冲新结果，换目标或实现 BDPT/inside-out，不再重复 Bel-T 随机立方。








