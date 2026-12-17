---
name: zero-import-verification
description: Independently verify a result from the original challenge specification before looking at team proposals; submit the first review with concrete evidence.
roles: zero_import, lead
allowed-tools: read_file, write_file, run_python, submit_review, finish
tags: [blind-review, independent-verification, zero-import]
---

# Zero-import independent verification

## Before first submission
- Read only the original specification/task statement and your own `workers/<name>/` directory.
- Do not read team results, shared drafts, research memory conclusions, or other workers' files.
- Write your own minimal checker/solver from the specification; do not import team artifacts.
- Validate against a known-answer test or small exhaustive case first.

## First submission
- Call `submit_review` once with the exact witness/result and a short checkable reasoning (equations, test vector, solver status, input hash).
- If you disagree with the team's result, keep the disagreement explicit and provide a reproducible counterexample or infeasibility proof.
- `UNKNOWN`/timeout proves nothing; `SAT` requires a checked assignment; `UNSAT` requires the exact model/parameters.

## After first submission
- Only after your first review is recorded may you compare with the shared proposal or a verifier's receipt.
- Report discrepancies with evidence; never silently adopt another agent's answer.
