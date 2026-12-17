---
name: aes-cryptanalysis
description: AES research playbook with honest round boundaries - KAT/wide-trail lower bounds, runnable 4-round Square integral key recovery, full-AES literature status and next-model roadmap.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, get_method_card, search_kb, get_capabilities, aes_attack, run_experiment, search_differential, verify_evidence, check_claim_contract, context_read, context_find, post_board, finish
tags: [AES, Square, integral, wide-trail, key-recovery, reduced-round]
---

# AES cryptanalysis playbook

## Non-negotiable boundary
- **Full 10-round AES-128 is not practically broken.** Do not claim "破解 AES" from reduced-round experiments.
- Known full-round literature: biclique on AES-128 reaches 10/10 rounds with time 2^126.18, data 2^88, memory 2^8 (Bogdanov-Khovratovich-Rechberger, ePrint 2011/449) — only a marginal speed-up over 2^128 brute force; AES-192/256 related-key boomerang attacks (ePrint 2009/317) require related keys and are not single-key breaks.
- Always state the exact model boundary: `rounds_x/10`, final-round convention (last round omits MixColumns), active bytes, data/time model.

## Step 1: verify the reference
- Call `get_cipher(slug="aes")`, inspect `test_vectors` (FIPS-197 Appendix C.1/C.2/C.3) and component S-box properties.
- Wide-trail active-byte bound (`aes_active.py`) is a **lower bound on active S-boxes**, not a characteristic probability. Do not write it as a differential/linear probability trail.

## Step 2: runnable attack (4-round reduced AES-128)
Use `aes_attack(mode="attack", rounds=4, sets=3)` (or CLI `symagent aes-attack --rounds 4`) or `run_experiment(cipher="aes", method="integral", max_rounds=4)`:
- 3 full AES rounds with one active input byte (256 chosen plaintexts per set) give 16 balanced output bytes (XOR sum 0).
- Add the standard final round (SubBytes, ShiftRows, AddRoundKey; no MixColumns): guess each of the 16 last-round key bytes, InvSubBytes, and intersect balance filters over independent sets.
- Invert the AES-128 key schedule to recover the master key; require `verified=true` (re-encryption + key-schedule consistency).
- Complexity model: data = 256*sets chosen plaintexts; time ~ 16*256*256*sets balance checks; `sets=3` is default for a unique key.
- This covers **4 of 10 rounds** only. Report it as "4-round reduced AES-128 Square/integral key recovery", never as full AES.

## Step 3: distinguisher check
- `aes_attack(mode="distinguish", rounds=3)` checks the classic 3-full-round integral property: 1 active input byte -> all 16 output bytes balanced.
- For rounds 1..3 with the standard final round, the byte-wise balance filter is degenerate (wrong key guesses can also pass); do not present that as a key-recovery attack.

## Step 4: beyond 4 rounds (needs new models)
- 5+ rounds need larger-data integral/partial-sum extensions, impossible-differential, meet-in-the-middle or conditional-linear models. Build a minimal verified model first and record its boundary; do not reuse the 4-round filter.
- Check `get_research_context(cipher="aes", method="integral")` and KB benchmark records before claiming novelty; `eprint-2026-1563` records a 4-round conditional linear key-recovery result (time/data 2^115.28, memory 2^61).
- When recording claims, run `check_claim_contract`, attach evidence, and keep failures/negative results with exact parameters.
