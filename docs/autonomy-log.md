# 自主探索循环日志

- time: `2026-12-09T20:36:53`
- since: `2025-01-01`
- hypotheses: 5
- pilots_run: 0
- fallback_run: True

| 状态 | 分数 | 假设 | 风险 | 结果 |
| --- | ---: | --- | --- | --- |
| proxy_only | 9.0 | Hash linear/correlation trail → SPECK | - | - |
| piloted | 9.0 | Linear trail clustering → GIFT-64 | - | linear_hull best=2^-5.0 lower=2^-10.0 |
| proxy_only | 9.0 | Rebound attack from hash compression → PRESENT | - | - |
| proxy_only | 9.0 | Rebound attack from hash compression → GIFT-64 | - | - |
| needs_model | 9.0 | Rebound attack from hash compression → SM4 | - | - |

## fallback

- spec: `{'kind': 'research', 'cipher': 'present', 'method': 'linear', 'max_rounds': 6, 'engine': 'cpsat', 'timeout': 60}`
- result: `present-linear-20261209t123558` status=completed best=5 value=-8.0

## LLM 规划

- plan: `plan-20261209203653-speck-线性相关传播模型-hash-线性逼近迁移-最小-pilot` (id=8)
- 推荐：SPECK 线性相关传播模型（hash 线性逼近迁移）最小 pilot
- 类型：needs_model
- 理由：四个候选中唯一有非 proxy 直接 pilot 的路径不存在；SPECK 候选的 proxy 只验证了 ARX 差分搜索，不能当作线性迁移的可执行证据。但 SPECK 是 ARX 结构，线性相关传播需要先建立 ARX 线性掩码/相关度传播模型，这是 1-3 天内可完成的最小建模工作，且平台已有 arx-dp-beam 引擎可复用其搜索框架。相比 PRESENT/GIFT 的 rebound 迁移（需要 inbound/outbound 拆分模型，建模量更大），SPECK 线性模型更接近平台现有能力。
- 实验：`构建 SPECK 线性相关传播模型：输入为轮数 r 与初始/末尾线性掩码约束（或自由搜索），输出为 r 轮线性壳的相关系数平方 log2 估计及对应掩码轨迹。模型需实现模加法的线性掩码相关度传播（基于 carry 的线性逼近），并与平台 arx-dp-beam 的搜索接口对接。最小 pilot：在 SPECK32/64 上搜索 3-5 轮线性壳，报告最佳相关系数 log2，并与已知文献值（需查文献确认）做 sanity check。`
- 建模：`SPECK 线性相关传播模型（ARX 模加法线性掩码相关度传播 + 壳搜索），输入：轮数、掩码约束；输出：相关系数平方 log2 与掩码轨迹；引擎：arx-dp-beam（需扩展支持线性模式）；最小 pilot：SPECK32/64 3-5 轮线性壳搜索并与文献 sanity check。`
- 风险：medium
