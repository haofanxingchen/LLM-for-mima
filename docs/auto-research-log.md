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



