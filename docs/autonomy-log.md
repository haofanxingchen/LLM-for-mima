# 自主探索循环日志

- time: `2026-12-09T15:21:33`
- since: `2025-01-01`
- hypotheses: 8
- pilots_run: 0
- fallback_run: True

| 状态 | 分数 | 假设 | 风险 | 结果 |
| --- | ---: | --- | --- | --- |
| proxy_only | 10.0 | Rebound attack from hash compression → PRESENT | low | - |
| proxy_only | 10.0 | Rebound attack from hash compression → GIFT-64 | low | - |
| needs_model | 10.0 | Rebound attack from hash compression → SM4 | low | - |
| proxy_only | 10.0 | Meet-in-the-middle preimage → SPECK | low | - |
| proxy_only | 10.0 | Rotational cryptanalysis from hash → SPECK | low | - |
| proxy_only | 9.0 | Hash linear/correlation trail → SPECK | high | - |
| piloted | 9.0 | Linear trail clustering → GIFT-64 | medium | linear_hull best=2^-5.0 lower=2^-10.0 |
| needs_model | 9.0 | Meet-in-the-middle preimage → SIMON | medium | - |

## fallback

- spec: `{'kind': 'research', 'cipher': 'gift', 'method': 'differential', 'max_rounds': 6, 'engine': 'cpsat', 'timeout': 120}`
- result: `gift-differential-20261209t071941` status=completed best=6 value=-22.415037
