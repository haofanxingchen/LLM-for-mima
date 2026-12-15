# 研究缺口雷达（Knowledge-Graph Gap Report）

> 生成时间：2026-12-15T21:18:31；算法数：43。
> 这是平台根据本地 KB/实验记录自动计算的“该补什么”，不是对文献完整性的证明。

## 1. 缺口分布

| 缺口 | 算法数 |
| --- | ---: |
| method_gap | 40 |
| reduced_round_boundary | 25 |
| platform_behind_benchmark | 8 |

## 2. 优先队列

| 算法 | 分数 | 已核验攻击 | 公开最佳（所有类型） | 平台最佳轮数 | 最近实验 | 主要缺口 | 建议 |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| lea | 5 | 2/3 | 14 | 1 | 2026-12-15 | platform_behind_benchmark, method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| led | 5 | 1/1 | 40 | 1 | 2026-12-15 | platform_behind_benchmark, method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| sm4 | 5 | 7/7 | 25 | 1 | 2026-12-15 | platform_behind_benchmark, method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| speck | 5 | 12/15 | 25 | 1 | 2026-12-15 | platform_behind_benchmark, method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| warp | 5 | 5/6 | 41 | 1 | 2026-12-15 | platform_behind_benchmark, method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| alzette | 4 | 1/1 | 4 | 4 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| ascon | 4 | 3/6 | 7 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| belt | 4 | 4/5 | 8 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| camellia | 4 | 1/2 | 11 | 2 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| chacha20 | 4 | 2/4 | 7 | 1 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| cham | 4 | 1/2 | 46 | 12 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| clefia | 4 | 1/1 | 13 | 2 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| gimli | 4 | 2/2 | 24 | 4 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| grain-128 | 4 | 1/1 | 256 | 16 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| grain-128aead | 4 | 2/2 | 191 | 16 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| hight | 4 | 2/4 | 27 | 2 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| md5 | 4 | 3/4 | 64 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| photon | 4 | 3/3 | 12 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| prince | 4 | 1/1 | 12 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| salsa20 | 4 | 2/2 | 8 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| sha1 | 4 | 2/2 | 80 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| sha256 | 4 | 3/6 | 64 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| sha3 | 4 | 10/12 | 6 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| sha512 | 4 | 3/3 | 80 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| sm3 | 4 | 1/3 | 23 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| tea | 4 | 1/1 | 17 | 2 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| trivium | 4 | 4/7 | 855 | 70 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| xoodoo | 4 | 2/2 | 12 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| xtea | 4 | 1/1 | 23 | 1 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| zuc | 4 | 2/2 | 33 | 1 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| aes | 3 | 6/8 | 14 | 4 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| craft | 3 | 1/3 | 32 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| des | 3 | 1/3 | 16 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| lblock | 3 | 1/1 | 23 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| midori | 3 | 1/1 | 12 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| piccolo | 3 | 1/3 | 15 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| simon | 3 | 16/17 | 53 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| skinny | 3 | 4/8 | 32 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| sparx | 3 | 2/2 | 16 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| twine | 3 | 1/2 | 36 | 1 | 2026-12-15 | method_gap | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| gift | 2 | 7/11 | 27 | 1 | 2026-12-15 | platform_behind_benchmark | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |
| present | 2 | 16/17 | 31 | 1 | 2026-12-15 | platform_behind_benchmark | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |
| rectangle | 2 | 2/2 | 19 | 1 | 2026-12-15 | platform_behind_benchmark | 用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。 |

## 3. 使用方式

```powershell
symagent gaps --out docs/research-gaps.md
symagent context --cipher sm4 --method differential
```

缺口分数只用于排序：`no_verified_attack`(3)、`no_capability`/`no_platform_experiment`/`baseline_only`/`no_completed_model`/`platform_behind_benchmark`(2)、`method_gap`(1-3)、`reduced_round_boundary` 及其余(1)。不要把分数当成论文指标。
