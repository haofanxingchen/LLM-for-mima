# 知识库字段完整性报告

> 生成时间：2026-12-20T13:44:00。这是维护视图，不是完整性证明。

## 1. 总览

| 指标 | 值 |
| --- | ---: |
| 算法 | 43 |
| 无已核验攻击的算法 | 0 |
| 无测试向量的算法 | 0 |
| 无组件的算法 | 0 |
| 无标准的算法 | 0 |
| 无实现能力的算法 | 0 |

## 2. 攻击记录字段

| 字段 | 已填 | 总数 | 覆盖率 |
| --- | ---: | ---: | ---: |
| source_slug | 214 | 214 | 100.0% |
| year | 214 | 214 | 100.0% |
| rounds | 214 | 214 | 100.0% |
| model | 214 | 214 | 100.0% |
| access_model | 214 | 214 | 100.0% |
| balanced_bits | 23 | 214 | 10.7% |
| time_log2 | 156 | 214 | 72.9% |
| data_log2 | 137 | 214 | 64.0% |
| memory_log2 | 67 | 214 | 31.3% |
| probability_log2 | 75 | 214 | 35.0% |
| verified | 168 | 214 | 78.5% |
| probability_log2（概率类攻击） | 75 | 79 | 94.9% |

> `probability_log2` 只对差分/线性/boomerang 等概率型攻击有意义；积分、立方、biclique、哈希碰撞/原像记录不要求该字段。零相关线性（相关性恒为 0）与神经差分（以准确率/优势衡量）也不在本表的概率分母内。

## 3. 文献与标准字段

| 对象 | 字段 | 已填 | 总数 |
| --- | --- | ---: | ---: |
| papers | year | 337 | 337 |
| papers | url | 323 | 337 |
| papers | abstract≥80 | 192 | 337 |
| standards | url | 45 | 45 |
| standards | verified | 45 | 45 |

## 4. 按算法

| 算法 | 变体 | 组件 | 向量 | 攻击 | 核验攻击 | 概率(类/预期) | 缺轮数 | 标准 | 方法 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| ascon | 3 | 2 | 5/5 | 6 | 3 | 0/0 | 0 | 1 | linear, differential, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear |
| grain-128aead | 1 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| aes | 3 | 3 | 4/4 | 33 | 30 | 3/7 | 0 | 4 | differential, linear, integral, key-recovery, fault-analysis, blackbox-campaign, method-transfer, retracing-boomerang, vector-verify, component-check, impossible-differential, boomerang, differential-linear |
| belt | 3 | 1 | 2/2 | 5 | 4 | 1/1 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| cham | 3 | 1 | 3/3 | 2 | 1 | 2/2 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| clefia | 3 | 2 | 3/3 | 1 | 1 | 0/0 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| craft | 1 | 3 | 2/2 | 3 | 1 | 2/2 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| camellia | 1 | 2 | 3/3 | 2 | 1 | 0/0 | 0 | 2 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| des | 1 | 1 | 2/2 | 3 | 1 | 2/2 | 0 | 3 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| gift | 2 | 1 | 3/3 | 11 | 7 | 9/9 | 0 | 1 | differential, differential-linear, boomerang, key-recovery, impossible-differential, linear, integral, integral, differential-hull, linear-hull, linear-hull, sample, impossible-differential, vector-verify, component-check |
| hight | 1 | 1 | 2/2 | 4 | 2 | 0/0 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| lblock | 1 | 2 | 2/2 | 1 | 1 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| lea | 3 | 1 | 3/3 | 3 | 2 | 2/2 | 0 | 2 | differential, linear, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| led | 2 | 1 | 2/2 | 1 | 1 | 1/1 | 0 | 1 | differential, impossible-differential, impossible-differential, linear, vector-verify, component-check, integral, boomerang, differential-linear, key-recovery |
| midori | 2 | 1 | 2/2 | 1 | 1 | 0/0 | 0 | 1 | differential, impossible-differential, impossible-differential, linear, vector-verify, component-check, integral, boomerang, differential-linear, key-recovery |
| present | 2 | 2 | 3/3 | 17 | 16 | 9/9 | 0 | 2 | differential, differential, differential, differential, differential-linear, boomerang, key-recovery, impossible-differential, linear, integral, integral, differential-hull, linear-hull, linear-hull, impossible-differential, vector-verify, component-check |
| prince | 1 | 1 | 3/3 | 1 | 1 | 0/0 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| piccolo | 2 | 2 | 2/2 | 3 | 1 | 1/1 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| rectangle | 2 | 1 | 2/2 | 2 | 2 | 1/1 | 0 | 1 | differential, linear, integral, differential-linear, boomerang, key-recovery, impossible-differential, impossible-differential, vector-verify, component-check |
| simon | 10 | 1 | 2/2 | 17 | 16 | 12/12 | 0 | 2 | differential, differential-hull, linear, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| skinny | 6 | 1 | 5/5 | 8 | 4 | 2/2 | 0 | 1 | differential, impossible-differential, linear, vector-verify, component-check, integral, boomerang, differential-linear, key-recovery |
| sm4 | 1 | 2 | 2/2 | 7 | 7 | 5/5 | 0 | 4 | differential, differential-hull, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| sparx | 3 | 1 | 3/3 | 2 | 2 | 1/1 | 0 | 1 | differential, linear, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| speck | 10 | 1 | 2/2 | 15 | 12 | 12/12 | 0 | 2 | differential, linear, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| tea | 1 | 1 | 5/5 | 1 | 1 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| twine | 2 | 3 | 2/2 | 2 | 1 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| warp | 1 | 3 | 2/2 | 6 | 5 | 2/2 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| xtea | 1 | 1 | 2/2 | 1 | 1 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| alzette | 1 | 1 | 2/2 | 1 | 1 | 1/1 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear |
| md5 | 1 | 1 | 2/2 | 4 | 3 | 0/0 | 0 | 1 | hash-differential, message-modification, vector-verify, component-check |
| photon | 1 | 3 | 2/2 | 3 | 3 | 0/0 | 0 | 1 | linear, differential, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear |
| sha1 | 1 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | message-modification, hash-differential, vector-verify, component-check |
| sha256 | 2 | 1 | 4/4 | 6 | 3 | 0/0 | 0 | 1 | message-modification, hash-differential, vector-verify, component-check |
| sha3 | 6 | 1 | 12/12 | 12 | 10 | 0/0 | 0 | 3 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear |
| sha512 | 3 | 1 | 6/6 | 3 | 3 | 1/1 | 0 | 1 | message-modification, hash-differential, vector-verify, component-check |
| sm3 | 1 | 1 | 3/3 | 3 | 1 | 1/1 | 0 | 3 | message-modification, hash-differential, vector-verify, component-check |
| gimli | 2 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear |
| xoodoo | 1 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear |
| chacha20 | 1 | 1 | 2/2 | 4 | 2 | 3/3 | 0 | 2 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| grain-128 | 1 | 1 | 2/2 | 1 | 1 | 0/0 | 0 | 2 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| salsa20 | 4 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| trivium | 1 | 1 | 2/2 | 7 | 4 | 0/0 | 0 | 1 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |
| zuc | 1 | 3 | 3/3 | 2 | 2 | 2/2 | 0 | 2 | differential, vector-verify, component-check, linear, integral, impossible-differential, boomerang, differential-linear, key-recovery |

## 5. 维护建议

- 先补 `no_verified_attack` 的算法的公开记录，再补 `probability_log2`/rounds。
- 新增攻击记录时必须有 `source_slug`；外部索引记录先保持 `verified: false`。
- 论文标题能匹配算法名的会进入图谱 `mentions` 边；全文抽取仍待扩展。
