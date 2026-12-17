# 对称密码最佳攻击记录汇总（自动生成）

> 数据来源：CryptArena 公开索引 + Wikipedia 汇总 + 原论文摘要；由 `scripts/build_benchmarks.py` 生成。
> `verified=true` 表示“出处与指标已记录并交叉核对”，不等于本平台已复现该攻击。
> 本轮重点核验记录见 `docs/verification-log.md`。
> 2026-12-17 注：本文件表格仍是 `build_benchmarks.py` 的 curated 快照（下表 AES 分表已手动补入平台复现的 Square 积分记录）；SQLite 当前共 **213 条攻击记录、167 条 verified**（含 promoted、aes-integral、aes-recent、aes-high-round 表与 2026 最新 AES 文献/9–10 轮/black-box 负结果记录）。最新 2024–2026 AES 文献按轮数对比见 `docs/aes-latest-literature-2026-12.md`；9–10 轮攻关与故障模型 DFA 见 `docs/aes-9-10-rounds.md`；黑盒 10 轮方法组合负结果审计见 `docs/aes-blackbox-10-round-campaign.md`；完整字段视图见 `docs/kb-report.md`，按算法查询用 `symagent benchmarks`。AES 完整可执行攻击与边界见 `docs/aes-cryptanalysis.md`。

## 口径

- 轮数：`rounds_broken` 为密钥恢复/碰撞/原像攻破轮数；`distinguisher_rounds` 为区分器轮数；
- 复杂度统一为 `2^x`，缺失记 `-`；
- `概率/相关 log2`：差分/回旋镖记特征概率，线性/差分-线性记相关度或 bias；只有原文明确给出时才填。
- `model` 区分 single-key / related-key / related-tweakey / weak-key / public-message / quantum；
- 没有公开记录或尚未核验的条目，在表中显示为空白或 `verified=false`。
- “最佳记录概览”按算法聚合，具体参数版本见后面的分表；区分器轮数只在原文明确给出时记录，否则记 `-`。

## 最佳记录概览

| 密码 | 最佳密钥恢复 | 最佳区分器 | 最佳碰撞/原像 | 覆盖路径 |
| --- | --- | --- | --- | --- |
| aes | biclique 14/14 | - | - | biclique, boomerang, impossible-differential, meet-in-the-middle |
| ascon | cube 7/12 | zero-sum 12/12 | preimage 4/12 | conditional-cube, cube, preimage, zero-sum |
| camellia | impossible-differential 11/18 | - | - | impossible-differential |
| chacha20 | differential-linear 7/20 | differential-linear 7/20 | - | differential, differential-linear |
| cham | - | differential 56/88 | - | differential, differential-linear |
| clefia | impossible-differential 13/18 | - | - | impossible-differential |
| craft | differential 32/32 | - | - | differential |
| des | differential 16/16 | - | - | differential, linear |
| gift | differential 27/40 | boomerang 19/28 | - | boomerang, differential, differential-linear, linear, rectangle |
| grain-128 | cube 256/256 | - | - | cube |
| grain-128aead | cube 191/384 | - | - | cube |
| hight | biclique 32/32 | - | - | biclique, impossible-differential, integral |
| lblock | impossible-differential 23/32 | - | - | impossible-differential |
| lea | differential 14/24 | boomerang 16/24 | - | boomerang, differential |
| md5 | - | - | collision 64/64 | collision, preimage |
| piccolo | biclique 25/25 | - | - | biclique, meet-in-the-middle |
| present | biclique 31/31 | - | - | biclique, differential, differential-linear, impossible-differential, improbable-differential, integral, linear, statistical-saturation, truncated-differential |
| sha1 | - | - | collision 80/80 | collision |
| sha256 | - | - | preimage 45/64 | collision, preimage |
| sha3 | - | - | collision 6/24 | collision, preimage |
| simon | linear 53/72 | rectangle 25/32 | - | differential, integral, linear, neural-differential, rectangle |
| skinny | rectangle 32/56 | - | - | differential, impossible-differential, neural-integral, rectangle, zero-correlation-linear |
| sm3 | - | boomerang 37/64 | preimage 30/64 | boomerang, collision, preimage |
| sm4 | linear 25/32 | integral 12/32 | - | differential, impossible-differential, integral, linear |
| speck | differential 25/34 | differential 12/22 | - | boomerang, differential, neural-differential |
| trivium | cube 855/1152 | - | - | cube |
| twine | biclique 36/36 | - | - | biclique, impossible-differential |
| warp | impossible-differential 32/41 | - | - | impossible-differential, integral, rectangle |
| zuc | - | linear 33/33 | - | differential, linear |

## aes

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| AES-128 | biclique | single-key | - | 10/10 | 2^126.18 | 2^88.0 | 2^8.0 | - | 2011 | ✅ | eprint-2011-449 |
| AES-128 | impossible-differential | single-key | - | 7/10 | 2^110.0 | 2^106.0 | - | - | 2010 | 待核 | doi-10-1007-978-3-642-17401-8-20 |
| AES-128 | meet-in-the-middle | single-key | - | 7/10 | 2^99.0 | - | - | - | 2013 | 待核 | eprint-2012-477 |
| AES-192 | biclique | single-key | - | 12/12 | 2^189.74 | 2^80.0 | 2^8.0 | - | 2011 | ✅ | eprint-2011-449 |
| AES-192 | boomerang | related-key | - | 12/12 | 2^176.0 | - | - | - | 2009 | ✅ | eprint-2009-317 |
| AES-256 | biclique | single-key | - | 14/14 | 2^254.42 | 2^40.0 | 2^8.0 | - | 2011 | ✅ | eprint-2011-449 |
| AES-256 | boomerang | related-key | - | 14/14 | 2^99.5 | 2^99.5 | - | - | 2009 | ✅ | eprint-2009-317 |
| AES-128 | integral distinguisher | single-key | 3 | - | - | 2^8.0 | - | - | 1997 | ✅（平台复现） | daemen1997square |
| AES-128 | integral key recovery (Square) | single-key | 3 | 4/10 | 2^20.0（每集合基准；sets=3 为 3×2^20） | 2^8.0（每集合；sets=3 为 768 明文） | 2^8.0 | - | 1997 | ✅（平台复现） | daemen1997square |

> AES 两条 `integral` 记录来自 `kb/benchmarks/aes-integral.yaml`：3 轮积分区分器（1 活跃字节 → 16 输出字节平衡）与 4 轮 Square 密钥恢复（3 完整轮 + 末轮密钥猜测 + 反向密钥编排）。仅 4/10 轮 reduced-round，**不是完整 AES 破解**；biclique 10 轮 2^126.18 也不是实用破解。

## ascon

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Ascon-128 | cube | single-key | - | 7/12 | 2^103.9 | - | - | - | 2017 | 待核 | eprint-2017-160 |
| Ascon-128 | cube | single-key | - | 7/12 | 2^123.0 | 2^64.0 | 2^101.0 | - | 2021 | 待核 | eprint-2021-194 |
| Ascon-128a | conditional-cube | single-key | - | 7/12 | - | - | - | - | 2024 | ✅ | li2024ascon |
| Ascon-Hash256 | preimage | public-message | - | 4/12 | - | - | - | - | 2024 | ✅ | baek2024ascon |
| Ascon-p[12] | zero-sum | single-key | 12 | -/12 | 2^130.0 | - | - | - | 2015 | 待核 | eprint-2015-030 |

## camellia

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Camellia-128 | impossible-differential | single-key | - | 11/18 | 2^118.43 | - | - | - | 2014 | 待核 | doi-10-1007-s00145-016-9251-7 |

## chacha20

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| ChaCha20 | differential | single-key | - | 6/20 | 2^99.48 | - | - | - | 2023 | 待核 | doi-10-46586-tosc-v2023-i1-89-110 |
| ChaCha20 | differential-linear | single-key | - | 7/20 | 2^224.0 | 2^224.0 | - | - | 2021 | 待核 | eprint-2021-224 |
| ChaCha20 | differential-linear | single-key | 7 | -/20 | 2^166.89 | - | - | - | 2023 | 待核 | doi-10-46586-tosc-v2023-i2-189-223 |

## cham

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| CHAM-64/128 | differential | related-key | 56 | -/88 | - | - | - | - | 2019 | 待核 | doi-10-1007-978-3-030-40921-0-1 |
| CHAM-64/128 | differential-linear | single-key | 46 | -/88 | 2^62.16 | 2^62.16 | - | 2^-31.08 | 2024 | 待核 | doi-10-3390-electronics13163141 |

## clefia

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| CLEFIA-128 | impossible-differential | single-key | - | 13/18 | 2^112.9 | 2^109.5 | - | - | 2014 | 待核 | eprint-2014-699 |

## craft

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| CRAFT-128 | differential | related-key | - | 32/32 | 2^36.0 | 2^36.0 | - | - | 2019 | 待核 | eprint-2019-932 |
| CRAFT-128 | differential | single-key | - | 32/32 | 2^121 | - | 2^120 | - | 2026 | ✅ | craft2026full |
| CRAFT-128 | differential | single-key | - | 26/32 | - | - | - | - | 2025 | 待核 | doi-10-1007-978-981-95-5018-0-9 |

## des

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| DES | differential | single-key | - | 16/16 | 2^37.0 | 2^47.0 | - | - | 1992 | 待核 | doi-10-1007-3-540-48071-4-34 |
| DES | linear | single-key | - | 16/16 | 2^43.0 | 2^43.0 | - | - | 1994 | ✅ | doi-10-1007-3-540-48658-5-1 |
| DES | linear | single-key | - | 16/16 | 2^41.81 | 2^41.81 | - | - | 2018 | 待核 | doi-10-46586-tosc-v2018-i2-79-110 |

## gift

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| GIFT-128 | differential | single-key | - | 27/40 | 2^124.83 | 2^123.53 | 2^80.0 | 2^-121.83 | 2021 | ✅ | eprint-2020-1242 |
| GIFT-128 | linear | single-key | - | 24/40 | 2^124.45 | - | 2^105.0 | - | 2021 | ✅ | eprint-2021-661 |
| GIFT-64 | boomerang | single-key | 19 | -/28 | - | - | - | - | 2025 | 待核 | doi-10-46586-tosc-v2025-i3-693-728 |
| GIFT-64 | differential | related-key | - | 26/28 | - | - | - | 2^-58.0 | 2024 | 待核 | doi-10-1007-s10623-024-01527-2 |
| GIFT-64 | differential | related-key | - | 25/28 | - | - | - | - | 2025 | 待核 | doi-10-46586-tosc-v2025-i4-284-307 |
| GIFT-64 | differential | related-key | 19 | -/28 | - | - | - | 2^-56.83 | 2026 | ✅ | sun2026giftdiff |
| GIFT-64 | differential-linear | single-key | - | 18/28 | - | - | - | - | 2024 | 待核 | doi-10-62056-a6n5txol7 |
| GIFT-64 | linear | single-key | - | 19/28 | 2^127.11 | 2^62.96 | 2^60.0 | - | 2021 | ✅ | eprint-2021-1179 |
| GIFT-64 | rectangle | related-key | - | 26/28 | 2^110.06 | 2^63.78 | 2^64.36 | - | 2023 | ✅ | eprint-2023-1419 |

## grain-128

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Grain-128 | cube | single-key | - | 256/256 | 2^90.0 | - | - | - | 2011 | ✅ | src-an-experimentally-verified-attack-on-full-grain-128-using-dedicated-re |

## grain-128aead

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Grain-128AEAD | cube | single-key | - | 191/384 | 2^118.6 | 2^116.26 | - | - | 2021 | 待核 | eprint-2021-1225 |
| Grain-128AEAD | cube | single-key | - | 190/384 | 2^123.0 | - | - | - | 2020 | 待核 | eprint-2020-441 |

## hight

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| HIGHT-64/128 | biclique | single-key | - | 32/32 | 2^125.7 | 2^42.0 | - | - | 2018 | 待核 | doi-10-1002-dac-3382 |
| HIGHT-64/128 | impossible-differential | single-key | - | 27/32 | 2^114.35 | 2^61.6 | - | - | 2012 | 待核 | eprint-2011-616 |
| HIGHT-64/128 | integral | single-key | - | 29/32 | 2^126.07 | 2^64.0 | - | - | 2017 | 待核 | doi-10-1587-transfun-e102-a-1259 |

## lblock

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| LBlock-80 | impossible-differential | single-key | - | 23/32 | 2^75.36 | 2^59.0 | - | - | 2014 | 待核 | eprint-2014-699 |

## lea

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| LEA-128 | boomerang | single-key | 16 | -/24 | 2^117.2 | 2^117.2 | - | 2^-117.2 | 2020 | 待核 | doi-10-1587-transfun-2019eap1083 |
| LEA-128 | differential | single-key | - | 14/24 | 2^128.0 | - | - | - | 2016 | 待核 | eprint-2016-209 |

## md5

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| MD5 | collision | public-message | - | 64/64 | 2^39.0 | - | - | - | 2005 | ✅ | doi-10-1007-11426639-2 |
| MD5 | collision | public-message | - | 64/64 | 2^49.0 | - | - | - | 2009 | ✅ | eprint-2009-111 |
| MD5 | preimage | public-message | - | 64/64 | 2^123.4 | - | 2^45.0 | - | 2009 | 待核 | doi-10-1007-978-3-642-01001-9-8 |

## piccolo

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Piccolo-80 | biclique | single-key | - | 25/25 | 2^79.34 | 2^48.0 | - | - | 2013 | 待核 | doi-10-1080-00207160-2013-767445 |
| Piccolo-80 | meet-in-the-middle | single-key | - | 14/25 | 2^64.0 | 2^32.0 | 2^64.0 | - | 2015 | 待核 | doi-10-1007-978-3-319-29078-2-1 |

## present

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| PRESENT-128 | biclique | single-key | - | 31/31 | 2^127.32 | 2^44.0 | - | - | 2013 | ✅ | eprint-2012-591 |
| PRESENT-128 | differential-linear | single-key | - | 18/31 | 2^124 | 2^63.25 | 2^63.25 | - | 2026 | ✅ | sabaly2026dl |
| PRESENT-128 | linear | single-key | - | 30/31 | - | - | - | - | 2026 | 待核 | doi-10-46586-tosc-v2026-i1-318-344 |
| PRESENT-128 | linear | single-key | - | 28/31 | 2^125.2 | 2^63.5 | 2^84.6 | - | 2020 | ✅ | doi-10-1007-978-3-030-45721-1-9 |
| PRESENT-80 | biclique | single-key | - | 31/31 | 2^79.49 | 2^60.0 | - | - | 2013 | ✅ | eprint-2012-591 |
| PRESENT-80 | differential | single-key | - | 16/31 | 2^65 | 2^64 | - | 2^-62.0 | 2007 | ✅ | wang2007present |
| PRESENT-80 | differential-linear | single-key | - | 16/31 | 2^73.88 | 2^57.88 | 2^57.88 | - | 2026 | ✅ | sabaly2026dl |
| PRESENT-80 | impossible-differential | single-key | - | 8/31 | - | - | - | - | 2014 | ✅ | tezcan2014thesis |
| PRESENT-80 | improbable-differential | single-key | - | 13/31 | 2^62.62 | 2^63.86 | 2^24 | - | 2014 | ✅ | tezcan2014thesis |
| PRESENT-80 | integral | single-key | - | 10/31 | - | - | - | - | 2013 | ✅ | wu2013integral |
| PRESENT-80 | linear | single-key | - | 28/31 | 2^77.4 | 2^64.0 | 2^51.0 | - | 2020 | ✅ | doi-10-1007-978-3-030-45721-1-9 |
| PRESENT-80 | linear | single-key | - | 26/31 | 2^71.8 | 2^60.8 | 2^44.0 | - | 2020 | ✅ | doi-10-1007-978-3-030-45721-1-9 |
| PRESENT-80 | statistical-saturation | single-key | - | 24/31 | 2^57 | 2^57 | - | - | 2010 | ✅ | collard2010multitrail |
| PRESENT-80 | statistical-saturation | single-key | - | 15/31 | - | 2^35.6 | - | - | 2009 | ✅ | collard2009ssa |
| PRESENT-80 | truncated-differential | single-key | - | 26/31 | - | - | - | - | 2014 | ✅ | blondeau2014truncated |

## sha1

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| SHA-1 | collision | public-message | - | 80/80 | 2^63.1 | - | - | - | 2017 | ✅ | src-the-first-collision-for-full-sha-1 |

## sha256

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| SHA-256 | collision | public-message | - | 39/64 | 2^108.8 | - | - | - | 2026 | 待核 | eprint-2026-2867 |
| SHA-256 | collision | public-message | - | 38/64 | 2^54.8 | - | - | - | 2026 | ✅ | eprint-2026-2913 |
| SHA-256 | preimage | public-message | - | 45/64 | 2^255.5 | - | - | - | 2011 | 待核 | eprint-2011-286 |
| SHA-256 | preimage | public-message | - | 42/64 | 2^251.7 | - | 2^12.0 | - | 2009 | 待核 | eprint-2009-477 |

## sha3

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Keccak-256 | collision | quantum | - | 6/24 | 2^104.25 | - | - | - | 2022 | 待核 | eprint-2022-184 |
| SHA3-256 | collision | public-message | - | 5/24 | 2^45.0 | - | - | - | 2019 | ✅ | eprint-2019-147 |
| SHA3-256 | preimage | public-message | - | 4/24 | 2^218.0 | - | - | - | 2021 | ✅ | doi-10-46586-tosc-v2021-i1-217-238 |
| SHA3-384 | collision | public-message | - | 5/24 | - | - | - | - | 2026 | ✅ | eprint-2026-3041 |
| SHA3-512 | collision | public-message | - | 4/24 | 2^225.29 | - | - | - | 2024 | 待核 | eprint-2024-1136 |
| SHA3-512 | collision | public-message | - | 4/24 | - | - | - | - | 2026 | ✅ | eprint-2026-3041 |
| SHAKE128 | collision | public-message | - | 6/24 | 2^47.82 | - | - | - | 2026 | ✅ | eprint-2026-2107 |
| SHAKE256 | collision | public-message | - | 6/24 | - | - | - | - | 2026 | ✅ | eprint-2026-3041 |

## simon

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| SIMON128/128 | differential | single-key | - | 46/68 | 2^125.7 | 2^125.6 | 2^40.6 | - | 2013 | ✅ | biryukov2013simon |
| SIMON128/128 | linear | single-key | - | 49/68 | 2^120.0 | 2^127.6 | - | 2^-126.6 | 2018 | ✅ | chen2018linearhull |
| SIMON128/192 | linear | single-key | - | 51/69 | 2^184.0 | 2^127.6 | - | 2^-126.6 | 2018 | ✅ | chen2018linearhull |
| SIMON128/256 | linear | single-key | - | 53/72 | 2^248.01 | 2^127.6 | - | 2^-126.6 | 2018 | ✅ | chen2018linearhull |
| SIMON32/64 | integral | single-key | - | 24/32 | 2^63 | 2^32 | - | - | 2018 | ✅ | chu2018integral |
| SIMON32/64 | linear | single-key | - | 23/32 | 2^56.3 | 2^31.19 | - | 2^-30.19 | 2018 | ✅ | chen2018linearhull |
| SIMON32/64 | neural-differential | single-key | - | 16/32 | - | - | - | - | 2021 | ✅ | eprint-2021-719 |
| SIMON32/64 | rectangle | related-key | 25 | -/32 | - | - | - | - | 2023 | 待核 | doi-10-46586-tosc-v2023-i3-101-145 |
| SIMON48/72 | linear | single-key | - | 24/36 | 2^65.34 | 2^47.92 | - | 2^-42.28 | 2018 | ✅ | chen2018linearhull |
| SIMON48/96 | linear | single-key | - | 25/36 | 2^88.28 | 2^47.92 | - | 2^-44.92 | 2018 | ✅ | chen2018linearhull |
| SIMON64/128 | linear | single-key | - | 31/44 | 2^120.0 | 2^63.53 | - | 2^-60.72 | 2018 | ✅ | chen2018linearhull |
| SIMON64/96 | linear | single-key | - | 30/42 | 2^88.13 | 2^63.53 | - | 2^-60.72 | 2018 | ✅ | chen2018linearhull |
| SIMON96/144 | linear | single-key | - | 38/54 | 2^136.0 | 2^95.2 | - | 2^-94.2 | 2018 | ✅ | chen2018linearhull |
| SIMON96/96 | linear | single-key | - | 37/52 | 2^88.0 | 2^95.2 | - | 2^-94.2 | 2018 | ✅ | chen2018linearhull |

## skinny

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| SKINNY-128/128 | impossible-differential | single-key | - | 17/40 | 2^120.8 | - | - | - | 2017 | ✅ | doi-10-1049-iet-ifs-2016-0488 |
| SKINNY-128/128 | neural-integral | single-key | - | 15/40 | - | - | - | - | 2025 | ✅ | eprint-2025-852 |
| SKINNY-128/384 | neural-integral | single-key | - | 20/56 | - | - | - | - | 2025 | ✅ | eprint-2025-852 |
| SKINNY-128/384 | rectangle | related-tweakey | - | 32/56 | 2^357.37 | 2^125.2 | 2^125.2 | - | 2021 | ✅ | eprint-2021-856 |
| SKINNY-64/128 | differential | related-tweakey | - | 23/36 | - | - | - | - | 2017 | 待核 | doi-10-46586-tosc-v2017-i3-37-72 |
| SKINNY-64/128 | impossible-differential | related-tweakey | - | 23/36 | - | - | - | - | 2018 | 待核 | doi-10-46586-tosc-v2018-i3-124-162 |
| SKINNY-64/128 | rectangle | related-tweakey | - | 23/36 | - | - | - | - | 2021 | 待核 | doi-10-46586-tosc-v2021-i2-140-198 |
| SKINNY-64/128 | zero-correlation-linear | single-key | - | 18/36 | - | - | - | - | 2018 | 待核 | doi-10-46586-tosc-v2018-i3-124-162 |

## sm3

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| SM3-256 | boomerang | single-key | 37 | -/64 | 2^92.0 | - | - | - | 2013 | 待核 | doi-10-1007-978-3-642-39077-3-18 |
| SM3-256 | collision | public-message | - | 23/64 | 2^54.5 | - | - | - | 2026 | ✅ | eprint-2026-2700 |
| SM3-256 | preimage | public-message | - | 30/64 | 2^255.3 | - | - | - | 2018 | 待核 | doi-10-1007-s11432-016-9091-1 |

## sm4

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| SM4 | differential | single-key | - | 23/32 | 2^124.3 | 2^115.0 | - | - | 2010 | ✅ | eprint-2010-062 |
| SM4 | differential | single-key | - | 23/32 | - | - | - | - | 2025 | ✅ | li2025sm4diff |
| SM4 | impossible-differential | single-key | - | 16/32 | 2^96.07 | 2^117.06 | - | - | 2008 | ✅ | doi-10-1007-978-3-540-88625-9-10 |
| SM4 | integral | single-key | 12 | -/32 | - | - | - | - | 2018 | ✅ | eskandari2018integral |
| SM4 | linear | single-key | - | 25/32 | 2^125.95 | 2^124.32 | 2^114.18 | - | 2026 | ✅ | liu2026sm4linear |
| SM4 | linear | single-key | - | 24/32 | 2^122.6 | 2^122.6 | 2^85.0 | 2^-60.0 | 2017 | ✅ | doi-10-1155-2017-1461520 |
| SM4 | linear | single-key | - | 23/32 | 2^112.0 | 2^126.54 | 2^116.0 | 2^-62.27 | 2013 | ✅ | eprint-2013-626 |

## speck

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| SPECK128/128 | differential | single-key | - | 23/32 | 2^125.35 | 2^125.35 | - | - | 2016 | ✅ | eprint-2016-209 |
| SPECK128/192 | differential | single-key | - | 24/33 | 2^189.35 | 2^125.35 | 2^22 | - | 2016 | ✅ | ling2016automatic |
| SPECK128/256 | differential | single-key | - | 25/34 | 2^253.35 | 2^125.35 | 2^22 | - | 2016 | ✅ | ling2016automatic |
| SPECK32/64 | boomerang | single-key | 10 | -/22 | - | 2^29.15 | - | 2^-29.15 | 2023 | 待核 | doi-10-46586-tosc-v2023-i1-152-191 |
| SPECK32/64 | differential | single-key | - | 15/22 | 2^63.39 | 2^31.39 | 2^22 | - | 2018 | ✅ | lee2018sat |
| SPECK32/64 | differential | weak-key | 12 | -/22 | - | - | - | - | 2017 | 待核 | doi-10-46586-tosc-v2017-i3-24-36 |
| SPECK32/64 | neural-differential | single-key | - | 14/22 | - | - | - | - | 2024 | 待核 | doi-10-62056-ay11wa3y6 |
| SPECK32/64 | neural-differential | single-key | - | 13/22 | - | - | - | - | 2021 | ✅ | eprint-2021-719 |
| SPECK48/72 | differential | single-key | - | 16/22 | 2^71.8 | 2^47.8 | 2^22 | - | 2016 | ✅ | ling2016automatic |
| SPECK48/96 | differential | single-key | - | 17/23 | 2^95.8 | 2^47.8 | 2^22 | - | 2016 | ✅ | ling2016automatic |
| SPECK64/128 | differential | single-key | - | 20/27 | 2^125.56 | 2^61.56 | 2^22 | - | 2016 | ✅ | ling2016automatic |
| SPECK64/96 | differential | single-key | - | 19/26 | 2^93.56 | 2^61.56 | 2^22 | 2^-60.56 | 2016 | ✅ | ling2016automatic |
| SPECK96/144 | differential | single-key | - | 21/29 | 2^143.94 | 2^95.94 | 2^22 | - | 2016 | ✅ | ling2016automatic |
| SPECK96/96 | differential | single-key | - | 20/28 | 2^95.94 | 2^95.94 | 2^22 | - | 2016 | ✅ | ling2016automatic |

## trivium

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Trivium | cube | weak-key | - | 855/1152 | - | - | - | - | 2025 | ✅ | li2025trivium |
| Trivium | cube | weak-key | - | 852/1152 | - | - | - | - | 2025 | ✅ | eprint-2025-1330 |
| Trivium | cube | single-key | - | 845/1152 | 2^56 | - | - | - | 2025 | ✅ | li2025trivium |
| Trivium | cube | single-key | - | 842/1152 | 2^79.0 | - | - | - | 2020 | 待核 | eprint-2020-441 |
| Trivium | cube | single-key | - | 840/1152 | 2^55 | - | - | - | 2025 | ✅ | li2025trivium |
| Trivium | cube | single-key | - | 832/1152 | 2^77.0 | 2^72.0 | - | - | 2017 | 待核 | eprint-2017-306 |
| Trivium | cube | single-key | - | 767/1152 | 2^45.0 | - | - | - | 2008 | 待核 | eprint-2008-385 |

## twine

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| TWINE-80 | biclique | single-key | - | 36/36 | 2^79.1 | 2^60.0 | 2^8.0 | - | 2012 | 待核 | eprint-2012-422 |
| TWINE-80 | impossible-differential | single-key | - | 23/36 | 2^77.04 | 2^61.55 | - | - | 2012 | 待核 | doi-10-1007-978-3-642-35999-6-22 |

## warp

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| WARP | impossible-differential | single-key | - | 32/41 | 2^126.68 | 2^125.69 | - | - | 2024 | ✅ | doi-10-23919-cje-2022-00-132 |
| WARP | integral | single-key | - | 32/41 | - | - | - | - | 2022 | 待核 | doi-10-46586-tosc-v2022-i2-92-112 |
| WARP | rectangle | single-key | - | 26/41 | 2^115.9 | 2^120.6 | - | 2^-124.0 | 2022 | ✅ | doi-10-46586-tosc-v2022-i2-113-140 |

## zuc

| 变体 | 攻击 | 模型 | 区分器轮 | 攻破/总轮 | Time | Data | Memory | 概率/相关 log2 | 年份 | 核验 | 来源 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| ZUC-256 | differential | related-key | 31 | -/33 | 2^29.0 | 2^29.0 | - | - | 2021 | 待核 | eprint-2021-1104 |
| ZUC-256 | linear | single-key | 33 | -/33 | 2^236.0 | - | - | 2^-236.38 | 2019 | 待核 | eprint-2019-1352 |

## 核验状态

- 已核验（出处+指标）：**81/136**
- 待核/估计：**55**

| 密码 | 待核数 | 示例 |
| --- | ---: | --- |
| aes | 2 | AES-128/impossible-differential, AES-128/meet-in-the-middle |
| ascon | 3 | Ascon-128/cube, Ascon-128/cube, Ascon-p[12]/zero-sum |
| camellia | 1 | Camellia-128/impossible-differential |
| chacha20 | 3 | ChaCha20/differential, ChaCha20/differential-linear, ChaCha20/differential-linear |
| cham | 2 | CHAM-64/128/differential, CHAM-64/128/differential-linear |
| clefia | 1 | CLEFIA-128/impossible-differential |
| craft | 2 | CRAFT-128/differential, CRAFT-128/differential |
| des | 2 | DES/differential, DES/linear |
| gift | 4 | GIFT-64/boomerang, GIFT-64/differential, GIFT-64/differential |
| grain-128aead | 2 | Grain-128AEAD/cube, Grain-128AEAD/cube |
| hight | 3 | HIGHT-64/128/biclique, HIGHT-64/128/impossible-differential, HIGHT-64/128/integral |
| lblock | 1 | LBlock-80/impossible-differential |
| lea | 2 | LEA-128/boomerang, LEA-128/differential |
| md5 | 1 | MD5/preimage |
| piccolo | 2 | Piccolo-80/biclique, Piccolo-80/meet-in-the-middle |
| present | 1 | PRESENT-128/linear |
| sha256 | 3 | SHA-256/collision, SHA-256/preimage, SHA-256/preimage |
| sha3 | 2 | Keccak-256/collision, SHA3-512/collision |
| simon | 1 | SIMON32/64/rectangle |
| skinny | 4 | SKINNY-64/128/differential, SKINNY-64/128/impossible-differential, SKINNY-64/128/rectangle |
| sm3 | 2 | SM3-256/boomerang, SM3-256/preimage |
| speck | 3 | SPECK32/64/boomerang, SPECK32/64/differential, SPECK32/64/neural-differential |
| trivium | 3 | Trivium/cube, Trivium/cube, Trivium/cube |
| twine | 2 | TWINE-80/biclique, TWINE-80/impossible-differential |
| warp | 1 | WARP/integral |
| zuc | 2 | ZUC-256/differential, ZUC-256/linear |

## 2025–2026 最新结果摘录

- **craft CRAFT-128**：differential，32 轮，来源 `craft2026full`（2026）
- **craft CRAFT-128**：differential，26 轮，来源 `doi-10-1007-978-981-95-5018-0-9`（2025）
- **gift GIFT-64**：differential，25 轮，来源 `doi-10-46586-tosc-v2025-i4-284-307`（2025）
- **gift GIFT-64**：boomerang，19 轮，来源 `doi-10-46586-tosc-v2025-i3-693-728`（2025）
- **gift GIFT-64**：differential，19 轮，来源 `sun2026giftdiff`（2026）
- **present PRESENT-128**：linear，30 轮，来源 `doi-10-46586-tosc-v2026-i1-318-344`（2026）
- **present PRESENT-128**：differential-linear，18 轮，来源 `sabaly2026dl`（2026）
- **present PRESENT-80**：differential-linear，16 轮，来源 `sabaly2026dl`（2026）
- **sha256 SHA-256**：collision，39 轮，来源 `eprint-2026-2867`（2026）
- **sha256 SHA-256**：collision，38 轮，来源 `eprint-2026-2913`（2026）
- **sha3 SHAKE128**：collision，6 轮，来源 `eprint-2026-2107`（2026）
- **sha3 SHAKE256**：collision，6 轮，来源 `eprint-2026-3041`（2026）
- **sha3 SHA3-384**：collision，5 轮，来源 `eprint-2026-3041`（2026）
- **sha3 SHA3-512**：collision，4 轮，来源 `eprint-2026-3041`（2026）
- **skinny SKINNY-128/384**：neural-integral，20 轮，来源 `eprint-2025-852`（2025）
- **skinny SKINNY-128/128**：neural-integral，15 轮，来源 `eprint-2025-852`（2025）
- **sm3 SM3-256**：collision，23 轮，来源 `eprint-2026-2700`（2026）
- **sm4 SM4**：linear，25 轮，来源 `liu2026sm4linear`（2026）
- **sm4 SM4**：differential，23 轮，来源 `li2025sm4diff`（2025）
- **trivium Trivium**：cube，855 轮，来源 `li2025trivium`（2025）
- **trivium Trivium**：cube，852 轮，来源 `eprint-2025-1330`（2025）
- **trivium Trivium**：cube，845 轮，来源 `li2025trivium`（2025）
- **trivium Trivium**：cube，840 轮，来源 `li2025trivium`（2025）

## 待补录 / 风险

- 部分 CryptArena 记录的复杂度是从摘要提取的，可能缺失或单位不一致；`verified=false` 的条目不要直接写进论文结论。
- 区分器轮数与密钥恢复轮数必须分开；不能把“找到 20 轮特征”写成“攻破 20 轮密钥恢复”。
- 仍缺：SPECK64/96、SPECK128/192；SIMON 小参数版本的逐步差分表；SM4 专用 MitM；PRESENT boomerang/impossible boomerang 的轮数与概率。
- 概率/相关字段只填了原文明确给出的值；SIMON 线性壳、ZUC-256 线性区分器、积分平衡比特等仍需回原文补。
- ZUC-128 目前没有公开的实用约减轮密钥恢复记录；ZUC-256 的 31/33 轮结果是弱密钥模型。

