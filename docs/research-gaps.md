# 研究缺口雷达（Knowledge-Graph Gap Report）

> 生成时间：2026-12-11T16:37:52；算法数：42。
> 这是平台根据本地 KB/实验记录自动计算的“该补什么”，不是对文献完整性的证明。

## 1. 缺口分布

| 缺口 | 算法数 |
| --- | ---: |
| no_platform_experiment | 37 |
| no_capability | 37 |
| stale_literature | 26 |
| missing_probability | 18 |
| no_standard | 6 |
| platform_behind_benchmark | 5 |

## 2. 优先队列

| 算法 | 分数 | 已核验攻击 | 公开最佳（所有类型） | 平台最佳轮数 | 最近实验 | 主要缺口 | 建议 |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| chacha20 | 6 | 1/3 | 7 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| cham | 6 | 1/2 | 46 | - | - | no_platform_experiment, missing_probability, no_standard, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| craft | 6 | 1/3 | 32 | - | - | no_platform_experiment, missing_probability, no_standard, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| des | 6 | 1/3 | 16 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| grain-128aead | 6 | 2/2 | 191 | - | - | no_platform_experiment, no_standard, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| lblock | 6 | 1/1 | 23 | - | - | no_platform_experiment, no_standard, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| lea | 6 | 1/2 | 14 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| led | 6 | 1/1 | 40 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| piccolo | 6 | 1/3 | 15 | - | - | no_platform_experiment, missing_probability, no_standard, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sha512 | 6 | 2/2 | 48 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sparx | 6 | 1/1 | 16 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| zuc | 6 | 2/2 | 33 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| aes | 5 | 6/8 | 14 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| alzette | 5 | 1/1 | 4 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| camellia | 5 | 1/2 | 11 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| clefia | 5 | 1/1 | 13 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| gimli | 5 | 1/1 | 22 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| grain-128 | 5 | 1/1 | 256 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| hight | 5 | 1/3 | 27 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| md5 | 5 | 2/3 | 64 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| midori | 5 | 1/1 | 12 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| photon | 5 | 1/1 | 12 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| prince | 5 | 1/1 | 12 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| rectangle | 5 | 1/1 | 19 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sha1 | 5 | 1/1 | 80 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| skinny | 5 | 4/8 | 32 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sm3 | 5 | 1/3 | 23 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| tea | 5 | 1/1 | 17 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| twine | 5 | 1/2 | 36 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| warp | 5 | 2/3 | 32 | - | - | no_platform_experiment, no_standard, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| xoodoo | 5 | 1/1 | 6 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| xtea | 5 | 1/1 | 23 | - | - | no_platform_experiment, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| ascon | 4 | 2/5 | 7 | - | - | no_platform_experiment, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| salsa20 | 4 | 1/1 | 8 | - | - | no_platform_experiment, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sha256 | 4 | 1/4 | 38 | - | - | no_platform_experiment, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sha3 | 4 | 10/12 | 6 | - | - | no_platform_experiment, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| simon | 4 | 13/14 | 53 | 8 | 2026-12-09 | platform_behind_benchmark, missing_probability, stale_literature | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |
| trivium | 4 | 4/7 | 855 | - | - | no_platform_experiment, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| gift | 3 | 5/9 | 27 | 7 | 2026-12-09 | platform_behind_benchmark, missing_probability | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |
| present | 3 | 14/15 | 31 | 10 | 2026-12-10 | platform_behind_benchmark, missing_probability | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |
| sm4 | 3 | 7/7 | 25 | 5 | 2026-12-10 | platform_behind_benchmark, missing_probability | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |
| speck | 3 | 11/14 | 25 | 3 | 2026-12-08 | platform_behind_benchmark, missing_probability | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |

## 3. 使用方式

```powershell
symagent gaps --out docs/research-gaps.md
symagent context --cipher sm4 --method differential
```

缺口分数只用于排序：`no_verified_attack`(3)、`no_capability`/`no_platform_experiment`/`platform_behind_benchmark`(2)、其余(1)。不要把分数当成论文指标。
