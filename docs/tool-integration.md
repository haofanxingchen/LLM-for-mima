# 外部代码/工具接入清单（2026-12-11）

> 目标：把“论文里的工具”变成可执行的平台能力，而不是只登记 GitHub 链接。
> 状态：`registered` = 已入 `kb/code/templates.yaml`；`smoke-tested` = 已在本机跑通最小示例；`integrated` = 已接入 `src/symagent/analysis/` 或 CLI。

## 1. 本轮新增

| 工具 | 用途 | 仓库 | 状态 | 备注 |
| --- | --- | --- | --- | --- |
| mpt | monomial prediction 积分区分器，SAT/CP/MILP 三种编码 | https://github.com/hadipourh/mpt | smoke-tested | 2026-12-11：5 轮 smoke test #104；21 轮核心区分器 #105；10 轮平台交叉验证 #106（64 位一致）；10–12 轮扫描 #107（10 轮完全一致，11–12 轮 mpt 是平台 64-key 经验集合的严格子集；第二个独立 64-key seed 复现同样的多出 3 位）；报告见 `data/reports/warp-mpt-crosscheck-sweep-20261211.md` |
| MILP Division Property | Xiang 等 MILP division-property 搜索 | https://github.com/xiangzejun/MILP_Division_Property | registered | 覆盖 SIMON/SIMECK/PRESENT 等 |
| Fast MILP Division Property | lazy-constraint 快速 division-property 模型 | https://github.com/FastMILPDivisionProperty/FastMILPDivision | registered | 对应 ToSC 2022 Fast MILP 论文 |
| XoodooSat | Xoodoo 3/4 轮 differential trail core SAT 搜索 | https://github.com/HuinaLi/XoodooSat | registered | 对应 AlgSAT ePrint 2022/1641 |
| XKCP | Keccak/Xoodoo/Xoodyak 参考实现与测试向量 | https://github.com/XKCP/XKCP | registered | 可用于 Xoodoo 第二组向量与独立交叉验证 |

## 2. 原有重点工具

| 工具 | 用途 | 状态 |
| --- | --- | --- |
| CryptoSMT | SAT/SMT 差分/线性/原像搜索 | registered |
| CLAASP | 自动生成 SAT/SMT/MILP/CP 模型 | registered（GPLv3，SageMath 依赖） |
| sboxU | S 盒 DDT/LAT/等价性 | registered |
| S-box Analyzer | S 盒差分/线性/DL/回旋镖/积分分析 | registered |
| Boomerang Search | 回旋镖/矩形区分器搜索 | registered |
| zero | integral/impossible/zero-correlation 统一搜索 | registered |
| Automated MitM | 自动 MitM 攻击与复杂度 | registered |
| MILP-SPECK | ARX MILP 差分/线性建模 | registered |

## 3. 平台内已可执行

| 能力 | 实现 | 说明 |
| --- | --- | --- |
| PRESENT 差分 | SAT / CP-SAT / MILP / SMT | 多后端交叉验证 |
| PRESENT 线性 | CP-SAT + LAT/pLayer 复核 | 1–5 轮最优 |
| GIFT 差分/线性 | CP-SAT + DDT/LAT/PermBits 复核 | 1–7 轮基线 |
| SIMON 差分 | active-AND CP-SAT | 8 轮 weight=18 |
| SM4 差分 | DDT + 线性层 CP-SAT | 4 轮 weight=6 |
| WARP 积分 | 平台 WARP 实现 + 外部 mpt | 10 轮 64 位精确匹配；21 轮 26 位已入库 `balanced_bits` |
| SPECK 差分 | 精确模加 carry-DP + beam search | ARX 基线 |

## 4. 下一步

1. `mpt` 已完成 5 轮 smoke test（#104）、21 轮核心区分器（#105）、10 轮交叉验证（#106）和 10–12 轮扫描（#107）；下一步优先证明 11/12 轮多出的 3 个经验候选位，而不是盲目增加轮数；
2. 或选 `XoodooSat` 做 smoke test（需先解决 Windows 文件名中的 `#`/`<` checkout 问题，或用 `git -c core.protectNTFS=false checkout`）；
3. 把 smoke test 结果写入 `data/reports/` 与 `experiments`，形成可复现证据；
4. 若工具输出与平台已有结果不一致，优先检查轮函数/位序约定，而不是直接修改 KB 数值；
5. 接入后再把状态从 `registered` 改为 `smoke-tested`/`integrated`，并在 `docs/handover.md` 记录依赖与运行命令。
