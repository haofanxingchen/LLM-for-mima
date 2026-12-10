# 研究缺口雷达（Knowledge-Graph Gap Report）

> 生成时间：2026-12-10T23:10:08；算法数：42。
> 这是平台根据本地 KB/实验记录自动计算的“该补什么”，不是对文献完整性的证明。

## 1. 缺口分布

| 缺口 | 算法数 |
| --- | ---: |
| no_platform_experiment | 37 |
| no_capability | 37 |
| missing_probability | 29 |
| stale_literature | 29 |
| no_verified_attack | 24 |
| no_standard | 6 |
| platform_behind_benchmark | 5 |

## 2. 优先队列

| 算法 | 分数 | 已核验攻击 | 公开最佳（所有类型） | 平台最佳轮数 | 最近实验 | 主要缺口 | 建议 |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| grain-128aead | 10 | 0/2 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, no_standard, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| lblock | 10 | 0/1 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, no_standard, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| piccolo | 10 | 0/2 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, no_standard, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| camellia | 9 | 0/1 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| chacha20 | 9 | 0/3 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| cham | 9 | 0/2 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, no_standard, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| clefia | 9 | 0/1 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| hight | 9 | 0/3 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| lea | 9 | 0/2 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| twine | 9 | 0/2 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| zuc | 9 | 0/2 | - | - | - | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| alzette | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| gimli | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| led | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| midori | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| photon | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| prince | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| rectangle | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| salsa20 | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| sha512 | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| sparx | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| tea | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| xoodoo | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| xtea | 8 | 0/0 | - | - | - | no_verified_attack, no_platform_experiment, stale_literature, no_capability | 先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。 |
| aes | 6 | 5/7 | 14 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| craft | 6 | 1/3 | 32 | - | - | no_platform_experiment, missing_probability, no_standard, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| des | 6 | 1/3 | 16 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| grain-128 | 6 | 1/1 | 256 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| md5 | 6 | 2/3 | 64 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sha1 | 6 | 1/1 | 80 | - | - | no_platform_experiment, missing_probability, stale_literature, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| warp | 6 | 2/3 | 32 | - | - | no_platform_experiment, missing_probability, no_standard, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| ascon | 5 | 2/5 | 7 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sha256 | 5 | 1/4 | 38 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sha3 | 5 | 6/8 | 6 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| skinny | 5 | 4/8 | 32 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| sm3 | 5 | 1/3 | 23 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| trivium | 5 | 4/7 | 855 | - | - | no_platform_experiment, missing_probability, no_capability | 先实现该算法的搜索与独立复核，再接基准。 |
| simon | 4 | 13/14 | 53 | 8 | 2026-12-09 | platform_behind_benchmark, missing_probability, stale_literature | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |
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
