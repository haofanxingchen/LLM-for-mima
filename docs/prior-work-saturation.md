# 为什么 PHOTON / Ascon / Gimli / Xoodoo 不做“新积分区分器”

> 目的：把“这些方向已被做到接近/达到全轮”的判断写成可核查的文献依据，避免以后误以为没人做过。  
> 日期：2026-12-12

## PHOTON

- **P288**：ElSheikh–Youssef, ACISP 2021 / ePrint 2021/643，首次给出 5 轮积分区分器，数据 `2^280`，全部 288 个输出位平衡；只有 distinguisher，没有 key recovery。
- **4 比特 S 盒变体（P100/P144/P196/P256）**：Wang–Grassi–Rechberger, CT-RSA 2018 / DOI `10.1007/978-3-319-76953-0-15`，用 inside-out + subspace trail 给出 **full 12-round zero-sum partitions**；其中 P144 的 12 轮 zero-sum 数据约 `2^127`。
- 因此：
  - P288 的 6 轮低数据积分没有空间（代数次数已到 287 量级）；
  - 4 比特变体的全轮 zero-sum 已经存在，6 轮 zero-sum 不是新结果。

## Ascon

- 设计者/既有分析：full 12-round zero-sum distinguisher，复杂度约 `2^130`（ePrint 2015/030 及 Ascon 提交文档）。
- 2025 年 Ascon 积分/密钥恢复工作把积分区分器推到 13 轮（超过 12 轮全轮），但这是 **round-extended** 分析，不是对 12 轮 Ascon 的新攻击。
- 因此：12 轮以内已被 zero-sum 覆盖；13 轮不是有意义的“更长攻击”。

## Gimli

- Flórez-Gutiérrez 等，J. Cryptology 2021 / DOI `10.1007/s00145-021-09413-z`：
  - full **24-round** distinguisher，复杂度 `2^64`；
  - 23 轮实际可验证 distinguisher；
  - 改进碰撞。
- 因此：15 轮 integral 即使存在，也被 24 轮 distinguisher 覆盖，不能作为新结果。

## Xoodoo

- Liu–Isobe–Meier–Yang, ePrint 2020/346：practical **12-round zero-sum distinguisher**（全轮）。
- 后续 2023/2024 SymSum 工作进一步覆盖全轮。
- 因此：6/7 轮积分或条件立方不能写成新的全轮区分器。

## 结论

这四个目标都不适合作为“新积分区分器”的论文卖点。  
如果论文需要一个“平台发现的新事实”，更合适的是：

- Bel-T-256 的 2 轮积分复现 + 3 轮 BDP/经验负结果；
- WARP 的 mpt 认证下界 vs 多密钥经验集合的 cube-dependent 差距；
- 或者换一个没有被全轮 zero-sum 覆盖的目标。

## KB 对应条目

- `kb/literature/photon.yaml`：`eprint-2021-643`、`doi-10-1007-978-3-319-76953-0-15`、`doi-10-1049-iet-ifs-2018-5283`
- `kb/literature/saturated-permutations.yaml`：`doi-10-1007-s00145-021-09413-z`、`eprint-2020-346`
- `kb/benchmarks/collected.yaml`：PHOTON P288 5 轮 integral、P144 12 轮 zero-sum、Gimli 24 轮 distinguisher、Xoodoo 12 轮 zero-sum
