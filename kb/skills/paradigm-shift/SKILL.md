---
name: paradigm-shift
description: In clean-room isolation, separate the frozen target specification from unspoken modeling assumptions, invert one restriction and design a cheap discriminating probe.
roles: clean_room, coordinator, lead
allowed-tools: read_live_memory, write_live_memory, memory_status, read_file, write_file, run_python, post_board, read_board, finish
tags: [clean-room, assumption-inversion, redteam]
---

# Paradigm-shift playbook

1. Read only `PRIMITIVES.md`, `GRAVEYARD.md`, `ASSUMPTIONS.md`, the task statement and your own worker directory.
2. Split the problem into:
   - **Hard specification**: primitive, round/step count, legality conditions, target complexity bar.
   - **Soft inherited choices**: fixed symmetry/difference position, single-block vs multi-block, fixed local masks, pure black-box vs hybrid encoding, fixed cancellation point, etc.
3. For each line in `GRAVEYARD.md`, ask which exact extra assumption caused the obstruction and whether the target specification actually mandates it.
4. Invert at least one shared assumption in `ASSUMPTIONS.md`; propose a concrete, cheap, falsifiable probe with exact parameters, expected runtime, pass threshold and falsification condition.
5. If code execution fails due to clean-room limits, write the ready-to-run probe and exact instructions in your own directory and post a `redteam` update for a standard researcher/coordinator.
6. Never weaken the target specification, never fabricate experiment numbers, never bypass zero-import verification.
