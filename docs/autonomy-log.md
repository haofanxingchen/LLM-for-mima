# 自主探索循环日志

- time: `2026-12-09T16:15:06`
- since: `2025-01-01`
- hypotheses: 8
- pilots_run: 0
- fallback_run: False

| 状态 | 分数 | 假设 | 风险 | 结果 |
| --- | ---: | --- | --- | --- |
| proxy_only | 9.0 | Hash linear/correlation trail → SPECK | - | - |
| piloted | 9.0 | Linear trail clustering → GIFT-64 | - | linear_hull best=2^-5.0 lower=2^-10.0 |
| proxy_only | 9.0 | Rebound attack from hash compression → PRESENT | - | - |
| proxy_only | 9.0 | Rebound attack from hash compression → GIFT-64 | - | - |
| needs_model | 9.0 | Rebound attack from hash compression → SM4 | - | - |
| proxy_only | 9.0 | Meet-in-the-middle preimage → SPECK | - | - |
| needs_model | 9.0 | Meet-in-the-middle preimage → SIMON | - | - |
| proxy_only | 9.0 | Rotational cryptanalysis from hash → SPECK | - | - |

## LLM 规划

- 推荐：Rebound attack from hash compression → SM4
- 类型：needs_model
- 理由：所有候选分数相同，但只有 SM4 方向是 needs_model 且 proxy=false，没有现成代理模型可复用；其余方向均为 proxy_only，不能作为 executable 直接产出可复核结果。SM4 的轮函数结构明确，1-3 天内可搭建最小 rebound 区分器模型并跑通小规模验证，风险可控。
- 实验：`构建 SM4 压缩函数 rebound 攻击的最小模型：输入为 SM4 压缩函数状态（128-bit），输出为满足 rebound 条件的差分路径及概率估计；在缩减轮数（如 8-12 轮）上验证路径存在性，并统计满足条件的差分对数量。`
- 建模：`SM4 压缩函数 rebound 差分路径搜索模型：输入为 SM4 轮函数参数（S 盒、线性变换）及目标轮数，输出为 inbound/outbound 差分路径及概率；需要 SM4 轮函数引擎和差分路径搜索器（如基于 MILP 或自定义回溯），最小 pilot 为 8 轮 SM4 压缩函数的 rebound 路径搜索与验证。`
- 风险：medium
