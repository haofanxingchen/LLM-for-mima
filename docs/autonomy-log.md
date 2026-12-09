# 自主探索循环日志

- time: `2026-12-09T16:55:28`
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

- plan: `plan-20261209165528-meet-in-the-middle-preimage-model-for-simon` (id=3)
- 推荐：Meet-in-the-middle preimage model for SIMON
- 类型：needs_model
- 理由：All candidates with has_pilot=true are proxy_only, so no executable direction is allowed. Among needs_model candidates, SIMON has the simplest, most regular round structure (AND, XOR, rotations) and a well-defined block/key schedule, making a minimal MITM preimage model the most tractable to implement and validate within 1-3 days. SPECK MITM is proxy_only and PRESENT 5-round baseline is excluded.
- 实验：`Build a MITM preimage model for reduced-round SIMON (e.g., 32/64 or 48/96) targeting a fixed hash mode (e.g., Davies-Meyer). Define neutral bytes/words, forward and backward chunks, and a matching condition on an intermediate state. Validate the model by reproducing known reduced-round MITM preimage complexities from literature (if any) or by exhaustive search on a toy variant (e.g., SIMON 16/32). Then run the model on a small parameter set to produce a verifiable complexity estimate.`
- 建模：`SIMON MITM preimage model: input = reduced-round SIMON instance (block/key size, round count, hash mode), output = MITM complexity estimate and matching procedure; requires a SAT/SMT or custom search engine for neutral word selection and chunk decomposition; minimal pilot = toy SIMON 16/32 exhaustive validation of the MITM matching logic.`
- 风险：medium
