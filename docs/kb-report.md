# 知识库字段完整性报告

> 生成时间：2026-12-12T23:58:54。这是维护视图，不是完整性证明。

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
| source_slug | 189 | 189 | 100.0% |
| year | 189 | 189 | 100.0% |
| rounds | 189 | 189 | 100.0% |
| model | 189 | 189 | 100.0% |
| access_model | 189 | 189 | 100.0% |
| balanced_bits | 22 | 189 | 11.6% |
| time_log2 | 132 | 189 | 69.8% |
| data_log2 | 112 | 189 | 59.3% |
| memory_log2 | 49 | 189 | 25.9% |
| probability_log2 | 75 | 189 | 39.7% |
| verified | 144 | 189 | 76.2% |
| probability_log2（概率类攻击） | 75 | 75 | 100.0% |

> `probability_log2` 只对差分/线性/boomerang 等概率型攻击有意义；积分、立方、biclique、哈希碰撞/原像记录不要求该字段。零相关线性（相关性恒为 0）与神经差分（以准确率/优势衡量）也不在本表的概率分母内。

## 3. 文献与标准字段

| 对象 | 字段 | 已填 | 总数 |
| --- | --- | ---: | ---: |
| papers | year | 302 | 302 |
| papers | url | 289 | 302 |
| papers | abstract≥80 | 158 | 302 |
| standards | url | 45 | 45 |
| standards | verified | 45 | 45 |

## 4. 按算法

| 算法 | 变体 | 组件 | 向量 | 攻击 | 核验攻击 | 概率(类/预期) | 缺轮数 | 标准 | 方法 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| ascon | 3 | 2 | 5/5 | 6 | 3 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| grain-128aead | 1 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| aes | 3 | 3 | 2/2 | 8 | 6 | 3/3 | 0 | 4 | differential, vector-verify, component-check |
| belt | 3 | 1 | 2/2 | 5 | 4 | 1/1 | 0 | 1 | differential, vector-verify, component-check |
| cham | 3 | 1 | 3/3 | 2 | 1 | 2/2 | 0 | 1 | differential, vector-verify, component-check |
| clefia | 3 | 2 | 3/3 | 1 | 1 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| craft | 1 | 3 | 2/2 | 3 | 1 | 2/2 | 0 | 1 | differential, vector-verify, component-check |
| camellia | 1 | 2 | 3/3 | 2 | 1 | 0/0 | 0 | 2 | differential, vector-verify, component-check |
| des | 1 | 1 | 2/2 | 3 | 1 | 2/2 | 0 | 3 | differential, vector-verify, component-check |
| gift | 2 | 1 | 3/3 | 11 | 7 | 9/9 | 0 | 1 | differential, differential-linear, boomerang, key-recovery, impossible-differential, linear, integral, integral, differential-hull, linear-hull, sample, vector-verify, component-check |
| hight | 1 | 1 | 2/2 | 4 | 2 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| lblock | 1 | 2 | 2/2 | 1 | 1 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check |
| lea | 3 | 1 | 3/3 | 3 | 2 | 2/2 | 0 | 2 | differential, vector-verify, component-check |
| led | 2 | 1 | 2/2 | 1 | 1 | 1/1 | 0 | 1 | differential, linear, vector-verify, component-check |
| midori | 2 | 1 | 2/2 | 1 | 1 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check |
| present | 2 | 2 | 3/3 | 17 | 16 | 9/9 | 0 | 2 | differential, differential, differential, differential, differential-linear, boomerang, key-recovery, impossible-differential, linear, integral, integral, differential-hull, linear-hull, vector-verify, component-check |
| prince | 1 | 1 | 3/3 | 1 | 1 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| piccolo | 2 | 2 | 2/2 | 3 | 1 | 1/1 | 0 | 1 | differential, vector-verify, component-check |
| rectangle | 2 | 1 | 2/2 | 2 | 2 | 1/1 | 0 | 1 | differential, linear, integral, differential-linear, boomerang, key-recovery, impossible-differential, vector-verify, component-check |
| simon | 10 | 1 | 2/2 | 17 | 16 | 12/12 | 0 | 2 | differential, differential-hull, vector-verify, component-check |
| skinny | 6 | 1 | 5/5 | 8 | 4 | 2/2 | 0 | 1 | differential, linear, vector-verify, component-check |
| sm4 | 1 | 2 | 2/2 | 7 | 7 | 5/5 | 0 | 4 | differential, differential-hull, vector-verify, component-check |
| sparx | 3 | 1 | 3/3 | 2 | 2 | 1/1 | 0 | 1 | differential, vector-verify, component-check |
| speck | 10 | 1 | 2/2 | 15 | 12 | 12/12 | 0 | 2 | differential, vector-verify, component-check |
| tea | 1 | 1 | 5/5 | 1 | 1 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| twine | 2 | 3 | 2/2 | 2 | 1 | 0/0 | 0 | 1 | differential, linear, vector-verify, component-check |
| warp | 1 | 3 | 2/2 | 6 | 5 | 2/2 | 0 | 1 | differential, linear, vector-verify, component-check |
| xtea | 1 | 1 | 2/2 | 1 | 1 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| alzette | 1 | 1 | 2/2 | 1 | 1 | 1/1 | 0 | 1 | differential, vector-verify, component-check |
| md5 | 1 | 1 | 2/2 | 4 | 3 | 0/0 | 0 | 1 | hash-differential, message-modification, vector-verify, component-check |
| photon | 1 | 3 | 2/2 | 3 | 3 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| sha1 | 1 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | message-modification, hash-differential, vector-verify, component-check |
| sha256 | 2 | 1 | 4/4 | 6 | 3 | 0/0 | 0 | 1 | message-modification, vector-verify, component-check |
| sha3 | 6 | 1 | 12/12 | 12 | 10 | 0/0 | 0 | 3 | differential, vector-verify, component-check |
| sha512 | 3 | 1 | 6/6 | 3 | 3 | 1/1 | 0 | 1 | message-modification, vector-verify, component-check |
| sm3 | 1 | 1 | 3/3 | 3 | 1 | 1/1 | 0 | 3 | message-modification, hash-differential, vector-verify, component-check |
| gimli | 2 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| xoodoo | 1 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| chacha20 | 1 | 1 | 2/2 | 4 | 2 | 3/3 | 0 | 2 | differential, vector-verify, component-check |
| grain-128 | 1 | 1 | 2/2 | 1 | 1 | 0/0 | 0 | 2 | differential, vector-verify, component-check |
| salsa20 | 4 | 1 | 2/2 | 2 | 2 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| trivium | 1 | 1 | 2/2 | 7 | 4 | 0/0 | 0 | 1 | differential, vector-verify, component-check |
| zuc | 1 | 3 | 3/3 | 2 | 2 | 2/2 | 0 | 2 | differential, vector-verify, component-check |

## 5. 维护建议

- 先补 `no_verified_attack` 的算法的公开记录，再补 `probability_log2`/rounds。
- 新增攻击记录时必须有 `source_slug`；外部索引记录先保持 `verified: false`。
- 论文标题能匹配算法名的会进入图谱 `mentions` 边；全文抽取仍待扩展。
