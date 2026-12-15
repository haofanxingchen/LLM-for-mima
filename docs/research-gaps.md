# 研究缺口雷达（Knowledge-Graph Gap Report）

> 生成时间：2026-12-15T19:57:31；算法数：43。
> 这是平台根据本地 KB/实验记录自动计算的“该补什么”，不是对文献完整性的证明。

## 1. 缺口分布

| 缺口 | 算法数 |
| --- | ---: |
| method_gap | 40 |
| baseline_only | 35 |
| reduced_round_boundary | 16 |

## 2. 优先队列

| 算法 | 分数 | 已核验攻击 | 公开最佳（所有类型） | 平台最佳轮数 | 最近实验 | 主要缺口 | 建议 |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| alzette | 6 | 1/1 | 4 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| belt | 6 | 4/5 | 8 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| grain-128aead | 6 | 2/2 | 191 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| hight | 6 | 2/4 | 27 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| salsa20 | 6 | 2/2 | 8 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| sha3 | 6 | 10/12 | 6 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| xoodoo | 6 | 2/2 | 12 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| xtea | 6 | 1/1 | 23 | - | 2026-12-12 | method_gap, baseline_only, reduced_round_boundary | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| aes | 5 | 6/8 | 14 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| ascon | 5 | 3/6 | 7 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| cham | 5 | 1/2 | 46 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| craft | 5 | 1/3 | 32 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| des | 5 | 1/3 | 16 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| lblock | 5 | 1/1 | 23 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| lea | 5 | 2/3 | 14 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| led | 5 | 1/1 | 40 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| md5 | 5 | 3/4 | 64 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| midori | 5 | 1/1 | 12 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| photon | 5 | 3/3 | 12 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| piccolo | 5 | 1/3 | 15 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| prince | 5 | 1/1 | 12 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| sha1 | 5 | 2/2 | 80 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| sha256 | 5 | 3/6 | 64 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| sha512 | 5 | 3/3 | 80 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| simon | 5 | 16/17 | 53 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| skinny | 5 | 4/8 | 32 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| sm3 | 5 | 1/3 | 23 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| sm4 | 5 | 7/7 | 25 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| sparx | 5 | 2/2 | 16 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| speck | 5 | 12/15 | 25 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| twine | 5 | 1/2 | 36 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| warp | 5 | 5/6 | 41 | - | 2026-12-12 | method_gap, baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| camellia | 4 | 1/2 | 11 | 2 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| chacha20 | 4 | 2/4 | 7 | 1 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| clefia | 4 | 1/1 | 13 | 2 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| gimli | 4 | 2/2 | 24 | 4 | 2026-12-15 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| grain-128 | 4 | 1/1 | 256 | 16 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| tea | 4 | 1/1 | 17 | 2 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| trivium | 4 | 4/7 | 855 | 70 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| zuc | 4 | 2/2 | 33 | 1 | 2026-12-12 | method_gap, reduced_round_boundary | 按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。 |
| gift | 2 | 7/11 | 27 | - | 2026-12-12 | baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| present | 2 | 16/17 | 31 | - | 2026-12-12 | baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |
| rectangle | 2 | 2/2 | 19 | - | 2026-12-12 | baseline_only | 补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。 |

## 3. 使用方式

```powershell
symagent gaps --out docs/research-gaps.md
symagent context --cipher sm4 --method differential
```

缺口分数只用于排序：`no_verified_attack`(3)、`no_capability`/`no_platform_experiment`/`baseline_only`/`no_completed_model`/`platform_behind_benchmark`(2)、`method_gap`(1-3)、`reduced_round_boundary` 及其余(1)。不要把分数当成论文指标。
