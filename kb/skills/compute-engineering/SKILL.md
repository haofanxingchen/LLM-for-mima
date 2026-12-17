---
name: compute-engineering
description: Co-adapt cryptanalytic algorithms to Python/C++/SAT/Z3/CP-SAT and sandbox/async compute envelopes with KAT, debug-first and honest end-to-end cost accounting.
roles: researcher, coordinator, lead
allowed-tools: read_file, write_file, run_python, submit_compute_job, get_compute_job, list_compute_jobs, cancel_compute_job, run_experiment, verify_evidence, post_board, finish
tags: [engineering, KAT, SAT, CP-SAT, performance, async-compute]
---

# Compute engineering playbook

## 1. Correctness gate first
- Never optimize an unverified prototype. Check endianness, word width, padding, round indexing, constants and final feed-forward against official test vectors.
- Run a small sanity instance before a large search; keep a reusable verified reference in your own/shared workspace.

## 2. Adapt the algorithm to the execution envelope
- Precompute invariant tables/DDT/LAT/carry transitions once; order rejection filters cheapest-first; prefer incremental updates.
- Pure Boolean CNF → `pysat`; mixed integer/CP models → OR-Tools CP-SAT; SMT/bit-vector → Z3; tight ARX loops → compiled C/C++ if available, otherwise bounded Python/CP-SAT.
- Respect sandbox limits: explicit timeouts, output caps, memory awareness, no secrets in environment.
- Heavy jobs: submit via `submit_compute_job`, poll `get_compute_job`/`list_compute_jobs` or wait with a bounded timeout; cancel superseded jobs.

## 3. Honest complexity accounting
- Report source path, command/arguments, compiler/solver backend, KAT status, empirical rate or solver conflicts, peak memory estimate, wall time and full end-to-end cost (including preprocessing and verification).
- Never quote only an inner loop; never silently change rounds/constants/legality; never claim `SAT`/`UNSAT`, probability or optimality without recorded tool output and independent verification.
