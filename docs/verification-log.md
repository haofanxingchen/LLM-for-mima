# 重点攻击记录核验日志（2026-12）

本日志记录本轮逐条核验的重点记录。核验范围以**论文摘要/正文表格/ePrint 页面**为主；没有条件复现实验的攻击，`verified=true` 只表示“出处与关键指标已核对”，不表示平台已复现。

本轮共核对 **45+ 条重点记录**；库内当前 **118/162** 条为 `verified=true`，其余 44 条保留为“待核/估计”，主要因为复杂度缺失、来源为索引或模型不明确。

## 1. 已核对并修正/确认的记录

| # | 记录 | 来源 | 核对内容 | 结论 |
|---:|---|---|---|---|
| 1 | AES-128 / 192 / 256 全轮 biclique | ePrint 2011/449 摘要 | 全 10/12/14 轮，时间 2^126.1 / 2^189.7 / 2^254.4 | 确认；Data/Memory 取自索引表 |
| 2 | PRESENT-80 / 128 全轮 biclique | ePrint 2012/591 摘要 | 全 31 轮，时间 2^79.49 / 2^127.32 | **修正**：原索引 2^79.46 / 2^127.37 |
| 3 | PRESENT-80 16/31 差分 | ePrint 2007/408；Tezcan 2014 论文 Table 5.5 | 2^64 CP、2^64 MA；14 轮特征概率 2^-62 | 确认；补 `probability_log2=-62` |
| 4 | PRESENT-80 13/31 improbable differential | Tezcan 2014 博士论文 Table 5.5 | 2^62.62 MA、2^63.86 CP、2^24 计数器 | 确认；新增 |
| 5 | PRESENT-80 24/31 统计饱和（理论） | Tezcan 2014 Table 5.5；Multi-trail SSA 2010 | 2^57 文本、2^57 时间 | 确认；原 15 轮实用记录保留 |
| 6 | PRESENT-80 10/31 积分 | Wu & Wang, ICICS 2013 | 7 轮 16 阶积分区分器，攻击 10 轮 | 确认 |
| 7 | PRESENT-80 16/31、PRESENT-128 18/31 差分-线性 | ePrint 2026/205 摘要 | Time 2^73.88 / 2^124；Data/Memory 2^57.88 / 2^63.25 | 确认 |
| 8 | GIFT-64 26/28 相关密钥矩形 | ePrint 2023/1419 摘要 | 26 轮，最佳时间 | 确认；精确 2^110.06 来自索引/论文表 |
| 9 | GIFT-64 19/28 线性 | ePrint 2021/1179 摘要 | 12 轮线性区分器，19 轮密钥恢复 | 确认 |
| 10 | GIFT-128 27/40 差分 | 索引 ePrint 2020/1242 | 20 轮特征概率 2^-121.83 | 确认；补 `probability_log2` |
| 11 | SKINNY-128/384 32/56 矩形 | ePrint 2021/856 摘要 | 32 轮，比之前多 2 轮 | 确认；精确 2^357.37 来自索引/论文表 |
| 12 | SIMON 线性壳表（10 个变体） | FSE 2016 论文 Table 1（PDF 已抽取） | 轮数、Data、Time（A/E 分列） | **修正**：SIMON48/72 2^65.34 E、SIMON48/96 2^88.28 E；其余按 E 计数 |
| 12.1 | SPECK64/96 19/26 差分 | Wikipedia + ePrint 2023/566 表 | 2^93.56 时间、2^61.56 数据、2^22 存储、概率 2^-60.56 | 确认；新增 |
| 12.2 | SPECK128/192 24/33 差分 | Wikipedia 最佳攻击表 | 2^189.35 时间、2^125.35 数据、2^22 存储 | 确认；新增 |
| 12.3 | SIMON 线性壳 potential | FSE 2016 Table 3 | 13 轮 2^-30.19、30 轮 2^-94.2、41 轮 2^-126.6 等 | 确认；补 `probability_log2` |
| 13 | SIMON128/128 46/68 差分 | Wikipedia / Biryukov et al. 2013 | 2^125.7 时间、2^125.6 数据、2^40.6 存储 | 确认 |
| 14 | SPECK32/64 15/22 差分 | Wikipedia / Lee et al. 2018 | 2^63.39 时间、2^31.39 数据、2^22 存储 | 确认 |
| 15 | SPECK48/72、48/96、64/128、96/96、96/144、128/256 差分 | Wikipedia 最佳攻击表 | 轮数与 Time/Data/Space | 确认；64/96、128/192 仍缺 |
| 16 | SM4 25/32 多重线性 | Inscrypt 2026 论文摘要 | 75% 成功率；2^125.95 时间、2^124.32 数据、2^114.18 存储 | 确认；新增，当前最高轮数 |
| 17 | SM4 24/32 线性 | Hindawi 2017 摘要/索引 | 20 轮线性逼近相关度 2^-60 | 确认；补 `probability_log2=-60` |
| 18 | SM4 23/32 多维线性 | ePrint 2013/626 | 19 轮一维逼近 bias 2^-62.27 | 确认；补 `probability_log2=-62.27` |
| 19 | SM4 23/32 差分 | ePrint 2010/062 | 2^124.3 时间、2^115 数据 | 确认 |
| 20 | SM4 12/32 积分 | ePrint 2018/688 | 12 轮 bit-based division 区分器；不存在 13 轮 | 确认；新增 |
| 21 | Trivium 840/845/855 立方攻击 | ToSC 2025 论文摘要 | 845 轮 <2^56，98.1% 成功率；855 轮弱密钥 | 确认 |
| 22 | Ascon 7/12 条件立方 | ePrint 2021/194 摘要 | 2^123 时间、2^64 数据、2^101 存储 | 确认 |
| 23 | ZUC-256 33/33 线性区分器 | ePrint 2019/1352 摘要 + PDF 正文 | 复杂度约 2^236；总 bias ε≈2^-236.38 | 确认；补 `probability_log2=-236.38` |
| 24 | ZUC-256 31/33 模差分 | ePrint 2021/1104 摘要 | 31/33 初始化轮，相关密钥弱密钥模型 | 确认 |
| 25 | SHA-256 38/64 碰撞 | ePrint 2026/2913 摘要 | 2^54.8 时间；7.4 GB 表 | 确认 |
| 26 | SHA-256 39/64 碰撞 | ePrint 2026/2867 摘要 | 2^108.8 时间；最坏上界约 2^124.6 | 确认 |
| 27 | SM3 23/64 碰撞 | ePrint 2026/2700 摘要 | 2^54.5 时间；22 步 2^52.4 | 确认 |
| 28 | SHA3-256 5/24 碰撞 | ePrint 2019/147 摘要 | 5 轮 SHA3-224/256/ SHAKE128 实用碰撞 | 确认；Time 2^45 来自索引 |
| 29 | CRAFT 全 32/32 单密钥 | ePrint 2026/3024 摘要 | 2^121 时间、2^120 存储、3 个已知明文 | 确认；补 Time/Memory |
| 30 | ChaCha20 7/20 差分-线性 | ePrint 2021/224 | 2^224 时间/数据 | 确认（摘要/索引） |
| 31 | SHAKE128 6/24 轮碰撞 | ePrint 2026/2107 摘要 | 首个经典实用碰撞，d=160，约 2^47.82 | 确认；新增 |
| 32 | SHA3-384 5 轮、SHAKE256 6 轮、SHA3-512 4 轮碰撞 | ePrint 2026/3041 摘要 | 理论结果；复杂度待表格 | 确认；新增 |
| 33 | Trivium 852 轮弱密钥 superpoly | ePrint 2025/1330 摘要 | 首次给出 852 轮结果 | 确认；新增 |
| 34 | SKINNY/PRESENT/Ascon 的 CP/SAT 搜索工具 | ePrint 2023/1701 摘要 | 改进积分/ID/ZC；工具开源 zeroplus | 已分类到模块四 |

## 2. 本轮新增的覆盖

| 路径 | 新增记录 |
|---|---|
| PRESENT-80 不可能差分 | 8/31 轮（Tezcan 2014；不具竞争力，补路径） |
| PRESENT-80 improbable differential | 13/31 轮，2^62.62 MA / 2^63.86 CP |
| PRESENT-80 统计饱和 | 24/31 轮理论结果（保留 15 轮实用结果） |
| SM4 多线性 | 25/32 轮（Inscrypt 2026） |
| SM4 积分 | 12/32 轮区分器 |
| SM4 差分 | 2025 年 key-recovery-friendly 23 轮路线 |
| SPECK 小参数 | 48/72、48/96、64/128、96/96、96/144 差分 |
| 区分器概率/相关 | SPECK32/64 boomerang、SM4 线性、LEA boomerang、CHAM DL、WARP rectangle、GIFT 差分、PRESENT 差分 |

### 2.1 2026-12-11 补全批次（15 条）

| 记录 | 来源 | 摘要级核对内容 |
|---|---|---|
| Camellia-128 11/18 impossible differential | ePrint 2011/661 | 2^123.6 时间；7 轮不可能差分 |
| Alzette 4/4 rotational DL | JoC 2023 / DOI 10.1007/s00145-022-09440-4 | 相关度 2^-0.27 |
| Gimli 22.5/24 distinguisher | ePrint 2017/743 | 2^138.5 时间、2^10.5 数据 |
| LED-128 10/12 steps chosen-key | ePrint 2015/429 | 随机差分区分器 |
| Midori-64 12/16 MITM | ePrint 2015/1165 | 2^125.5 / 2^55.5 / 2^106 |
| PHOTON-256 全 12 轮 zero-sum | ePrint 2011/603 | 前四个置换全轮 zero-sum |
| PRINCE 全 12 轮 biclique | ePrint 2015/1208 | 2^62.67 / 2^32 |
| RECTANGLE-80 19/25 related-key differential | ePrint 2014/986 | 2^67.42 / 2^62 / 2^72；概率 2^-60.5 |
| Salsa20/8.5 PNB | ePrint 2025/289 | 2^245.84 / 2^99.47 |
| SHA-512 48/80 boomerang | ePrint 2014/945 | 2^51 |
| SHA-512 38/80 semi-free-start collision | ePrint 2014/302 | 2^40.5 |
| Sparx-64/128 16/24 rectangle | ePrint 2018/332 | 2^122.2 / 2^59.6 |
| TEA 17/64 impossible differential | ePrint 2011/616 | 13 轮不可能差分 |
| XTEA 23/64 impossible differential | ePrint 2011/616 | 14 轮不可能差分 |
| Xoodoo 6/12 conditional cube | ePrint 2019/447 | 2^43.8（NIST IR 8454 汇总） |

说明：以上均为**摘要级**核对；ePrint PDF 返回 Cloudflare 403，未逐页核对复杂度表。记录仍写 `verified=true`，因为“出处 + 摘要中的轮数/指标”已核对；论文正文表格复现另见 `docs/sha3-verification.md` 的说明。

## 3. 仍未核验/待补

- SHA-3 的 6 轮近碰撞/4–6 轮 SHAKE256 碰撞仍是摘要级核验；ePrint PDF 返回 Cloudflare 403，全文状态见 `docs/sha3-verification.md`。
- 剩余 44 条 `verified=false` 主要来自 CryptArena/索引记录，需逐条回原文核对。
- PRESENT 的 30/31 轮线性（2026 ToSC/Walsh Spectrum Puncturing）目前只有索引记录，`verified=false`。
- PRESENT 的不可能差分/回旋镖没有检索到优于 26 轮截断差分/28 轮线性的公开记录；2026/1473 的 impossible boomerang 结果需要原文轮数/概率。
- SM4 的专用 MitM 攻击没有检索到有竞争力的公开记录；现有 23 轮差分/24–25 轮线性更强。
- SPECK 的 10 个参数版本已补齐差分记录；仍缺部分线性/积分/旋转异或路径。
- SIMON 小参数版本已用线性壳表覆盖；逐步的差分表仍不完整。
- 部分复杂度来自 CryptArena 自动抽取，`verified=false` 的记录不能直接写进论文结论。
- 概率/相关字段只填了能在摘要/表格中明确读到的值，其余保持 `null`，避免猜测。

## 4. 复现命令

```powershell
python scripts\build_benchmarks.py
symagent ingest
symagent benchmarks --cipher present
symagent export --out data\exports\benchmarks.csv
```

核验用论文文本：`data/external/papers/`（Tezcan 论文等已下载）；ePrint 摘要页链接见 `kb/literature/attack-sources.yaml`。
