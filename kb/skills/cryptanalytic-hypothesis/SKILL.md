---
name: cryptanalytic-hypothesis
description: Turn a cryptanalytic idea into a testable hypothesis with KAT first, explicit model boundary, independent verification and claim contract checks.
roles: lead, coordinator, researcher
allowed-tools: get_research_context, get_method_card, search_kb, run_experiment, check_claim_contract, verify_evidence, post_board, finish
tags: [hypothesis, KAT, verification, boundary]
---

# Cryptanalytic hypothesis playbook

1. Load the target context (`get_research_context`, `get_method_card`) and check prior research memory before proposing anything.
2. State the hypothesis in one sentence: cipher/variant, round count, attack family, model boundary (characteristic vs hull lower bound vs empirical vs component).
3. **KAT first**: verify the reference implementation/test vector before trusting any solver model. A model that disagrees with the cipher specification is a bug, not a result.
4. Run the smallest bounded experiment (`run_experiment` / existing deterministic engine) before scaling rounds or search space.
5. Require independent replay (`verify_evidence`) and contract check (`check_claim_contract`); distinguish `feasible` from `optimal`, and single trail from linear/differential hull.
6. Record failures and negative results with the exact configuration; do not repeat a failed configuration without changing one explicit assumption.
7. Post a concise board update with evidence paths and limitations; only `lead` publishes final claims.
