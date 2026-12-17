---
name: knowledge-steward
description: Curate compact K1/K2/K3 symbolic cards, splice complementary findings, and perform dependency-tracked revocation in bounded live memory.
roles: steward, coordinator, lead
allowed-tools: read_live_memory, write_live_memory, memory_status, search_library_paper, read_library_paper, list_knowledge_cards, get_knowledge_card, post_board, read_board, finish
tags: [K1, K2, K3, live-memory, revocation, literature]
---

# Knowledge steward playbook

## K1 / K2 / K3 cards
- **K1 Mathematical lemmas**: exact algebraic/Boolean/modular/addition identities with preconditions and evidence.
- **K2 Structural techniques**: reusable attack mechanisms, target structure, applicability limits and failure modes.
- **K3 Verified results**: concrete reduced-round/parameter results, exact witness/path, verifier status and replay commands.
- Keep cards symbol-dense and compact; every literature fact includes a page/path citation; every experimental fact includes an experiment/evidence id.

## Synthetic work
- Read board updates and approved library cards; detect complementary partial results (e.g., one worker has a differential prefix, another a connector/suffix or SAT bound).
- Post a `bridge` update with exact parameter alignment, file paths and dependencies.

## Dependency-tracked revocation
- Never silently overwrite a refuted claim. Mark it `revoked` with reason/evidence; propagate `needs_recheck` to cards that depend on it; record the failed `(method + explicit assumption) -> observed lower bound` line in `GRAVEYARD.md`.
- Keep representation-independent facts in `PRIMITIVES.md` (clean-room readable); keep active hypotheses in `ASSUMPTIONS.md`; offload superseded history to `ARCHIVE_LOG.md` to respect hard byte budgets.
- Use `write_live_memory` with `mode=append` or `replace`; over-budget writes are rejected unless `archive_overflow=true`.
