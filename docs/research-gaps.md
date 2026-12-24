# 研究缺口雷达（Knowledge-Graph Gap Report）

> 生成时间：2026-12-24T17:52:16；算法数：43。
> 这是平台根据本地 KB/实验记录自动计算的“该补什么”，不是对文献完整性的证明。

## 1. 缺口分布

| 缺口 | 算法数 |
| --- | ---: |
| reduced_round_boundary | 43 |
| missing_probability | 1 |

## 2. 优先队列

| 算法 | 分数 | 已核验攻击 | 公开最佳（所有类型） | 平台最佳轮数 | 最近实验 | 主要缺口 | 建议 |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| aes | 2 | 30/33 | 14 | 10 | 2026-12-24 | missing_probability, reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| alzette | 1 | 1/1 | 4 | 4 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| ascon | 1 | 3/6 | 7 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| belt | 1 | 4/5 | 8 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| camellia | 1 | 1/2 | 11 | 2 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| chacha20 | 1 | 2/4 | 7 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| cham | 1 | 1/2 | 46 | 12 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| clefia | 1 | 1/1 | 13 | 2 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| craft | 1 | 1/3 | 32 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| des | 1 | 1/3 | 16 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| gift | 1 | 7/11 | 27 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| gimli | 1 | 2/2 | 24 | 4 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| grain-128 | 1 | 1/1 | 256 | 16 | 2026-12-12 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| grain-128aead | 1 | 2/2 | 191 | 16 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| hight | 1 | 2/4 | 27 | 2 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| lblock | 1 | 1/1 | 23 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| lea | 1 | 2/3 | 14 | 6 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| led | 1 | 1/1 | 40 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| md5 | 1 | 3/4 | 64 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| midori | 1 | 1/1 | 12 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| photon | 1 | 3/3 | 12 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| piccolo | 1 | 1/3 | 15 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| present | 1 | 16/17 | 31 | 4 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| prince | 1 | 1/1 | 12 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| rectangle | 1 | 2/2 | 19 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| salsa20 | 1 | 2/2 | 8 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| sha1 | 1 | 2/2 | 80 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| sha256 | 1 | 3/6 | 64 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| sha3 | 1 | 10/12 | 6 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| sha512 | 1 | 3/3 | 80 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| simon | 1 | 16/17 | 53 | 8 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| skinny | 1 | 4/8 | 32 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| sm3 | 1 | 1/3 | 23 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| sm4 | 1 | 7/7 | 25 | 4 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| sparx | 1 | 2/2 | 16 | 6 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| speck | 1 | 12/15 | 25 | 6 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| tea | 1 | 1/1 | 17 | 2 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| trivium | 1 | 4/7 | 855 | 70 | 2026-12-12 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| twine | 1 | 1/2 | 36 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| warp | 1 | 5/6 | 41 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| xoodoo | 1 | 2/2 | 12 | 1 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| xtea | 1 | 1/1 | 23 | 3 | 2026-12-15 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |
| zuc | 1 | 2/2 | 33 | 1 | 2026-12-12 | reduced_round_boundary | 边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。 |

## 3. 使用方式

```powershell
symagent gaps --out docs/research-gaps.md
symagent context --cipher sm4 --method differential
```

缺口分数只用于排序：`no_verified_attack`(3)、`no_capability`/`no_platform_experiment`/`baseline_only`/`no_completed_model`/`platform_behind_benchmark`(2)、`method_gap`(1-3)、`reduced_round_boundary` 及其余(1)。不要把分数当成论文指标。
