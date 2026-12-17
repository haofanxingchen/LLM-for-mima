---
name: aes-cryptanalysis
description: AES research playbook with honest round boundaries - KAT/wide-trail lower bounds, runnable 4-round Square integral key recovery, 10-round fault-model DFA, black-box 10-round negative campaign, full-AES literature status and next-model roadmap.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, get_method_card, search_kb, get_capabilities, aes_attack, run_experiment, search_differential, verify_evidence, check_claim_contract, context_read, context_find, post_board, finish
tags: [AES, Square, integral, wide-trail, key-recovery, reduced-round]
---

# AES cryptanalysis playbook

## Non-negotiable boundary
- **Full 10-round AES-128 is not practically broken.** Do not claim "破解 AES" from reduced-round experiments.
- Known full-round literature: biclique on AES-128 reaches 10/10 rounds with time 2^126.18, data 2^88, memory 2^8 (Bogdanov-Khovratovich-Rechberger, ePrint 2011/449); Tao-Wu (ACISP 2015) improve this to time 2^126.01 / data 2^72, and the full-codebook biclique class reaches 2^125.56 time (ePrint 2014/932). This is only a marginal 1.8-2.4 bit speed-up over 2^128 brute force, not practical. AES-192/256 related-key boomerang attacks (ePrint 2009/317) require related keys and are not single-key breaks.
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

## Step 3.5: 10-round fault-model key recovery (restricted model only)
- `aes_attack(mode="fault", rounds=10, faults_per_byte=5)` / `symagent aes-attack --mode fault --rounds 10` runs a **single-bit fault DFA** at the input to the final round SubBytes layer: 80 faulty ciphertexts recover the full 10-round AES-128 last-round key and master key, verified by re-encryption, key-schedule consistency and fault replay.
- This is a **fault-injection model result**, NOT a black-box break of standard AES-128. Always state the fault model, injection location, and that no-fault black-box AES-128 remains unbroken. Do not let `fault-model` results be recorded as generic black-box key-recovery without an explicit boundary.

## Step 3.6: black-box 10-round method-combination campaign (negative result)
- `aes_attack(mode="campaign", rounds=10, record=true)` / `symagent aes-attack --mode campaign --rounds 10 --record` runs the single-key black-box 10-round AES-128 audit: enumerates 8 method combinations (integral+partial sums/FFT, mixture differential, boomerang, impossible polytopic, DS-MITM, biclique, local inversion, algebraic/SAT), runs a 10-round integral probe, a 10-round wide-trail CP-SAT probe, and small-scale local-inversion cycle experiments.
- Result is a **negative result**: `status=no_practical_blackbox_break`, `practical_blackbox_break=false`, `blackbox_key_recovered=false`; no key is recovered. The contract is `blackbox-campaign` (12th class); it rejects positive "black-box AES break" overclaims.
- Audit of arXiv:2608.22904 ("Black Box Cryptanalysis of AES128"): partial-key experiments leave 48-64 key bits known; with n=128 unknown bits, random-map cycle search expects ~2^64 sequential AES calls, a start point is cyclic with probability ~2^-63.67, and "fast powering" of squared map code still costs 2^k leaf black-box calls. Do NOT present it as a validated full AES break.
- Fault-model DFA, related-key, white-box/side-channel/neural and ciphertext-only distribution attacks are listed as excluded models and must never be counted as black-box 10-round AES breaks.

## Step 3.7: cross-cipher method-transfer lab (negative result)
- `aes_attack(mode="transfer", rounds=10, record=true)` / `symagent aes-attack --mode transfer --rounds 10 --record` runs the cross-cipher transfer lab: cube/higher-order differential (3-round control all-zero, 10-round random cubes no zero sum), yoyo game (4-full-round variant exact, 5/10 fail), subspace trail (exact 2-round D0->C0->M0, next round rank 64 > 32 collapse), value-MITM byte dependency (all 16 master-key bytes needed after round 2; no disjoint value split), and bounded SAT (1-round naive CNF sat ~3.8s, 10-round CNF 8s timeout).
- Result is again a **negative result** (`status=no_practical_blackbox_break`, no key recovered). Contract `method-transfer` (13th class) blocks extrapolating 3/4/2-round probes or SAT timeouts into a 10-round break. Do not present hash free-start collision/rebound results (e.g. ePrint 2026/2959) as standard single-key AES key recovery.

## Step 3.8: 5-round retracing boomerang / yoyo full key recovery (public baseline)
- `aes_attack(mode="retracing", rounds=5, record=true)` / `symagent aes-attack --mode retracing --rounds 5 --record` runs the public 5-round AES-128 retracing-boomerang/yoyo attack (Dunkelman-Keller-Ronen-Shamir, EUROCRYPT 2020 / J. Cryptol. 2024, ePrint 2019/1154). It recovers the full 16-byte master key by four column rotations with yoyo/mixture swaps, friend pairs, DDT row, and MITM filtering, then verifies by 5-round re-encryption.
- Complexity: adaptive chosen plaintext/ciphertext (ACC) model, data 2^15, time 2^16.5, memory 2^9. **Boundary: 5/10 rounds only; public baseline reproduction, not stronger than public, NOT a 10-round/full AES break.** Contract `reduced-round-key-recovery` (14th class) enforces the boundary.
- Real DB: experiment #134 / replay #135, contract check #125 pass, benchmark verdict within_benchmark; see `docs/aes-5-round-retracing-boomerang.md`.

## Step 3.9: 6-10 round extension audit (negative)
- Stripping one outer round of 6-round AES to reuse the 5-round retracing attack requires the complete 16-byte final round key K6 (128-bit guess); with the true K6 supplied the attack recovers the inner master key, but without K6 the naive extension costs at least 2^128 guesses and is not practical. Wide-trail single-trail boomerang/retracing bounds for 6-10 rounds are 2^162-2^312 (coarse, not tight for truncated/mixture variants). See `analysis/aes_round_extension.py` and `docs/aes-method-transfer-lab.md` (experiments #136/#137, contract #129 pass).

## Step 3.10: structural distinguisher and key-schedule bridge audit (negative)
- `analysis/aes_structure_search.py` (method-transfer probe `structure_search`): verifies the classic 4-round impossible-differential structure (single active byte -> 4 active after round 1 -> all 16 active after round 2; zero diagonal hits on sampled 4-round pairs) and scans all 11 AES-128 round keys (1408 bits) for linear/affine relations over 1410 random keys. Linear rank 448 / affine rank 449 = 128 master-key bits + 10x32 SubWord temp bits; the 960 linear relations are exactly the known word-XOR schedule identities (e.g. w5 = w1 xor w4), with no extra hidden global linear/affine bridge. Nonlinear S-box/biclique bridges are not ruled out; this is structural audit only, not 10-round key recovery. Experiments #138/#139, contract #133 pass.

## Step 3.11: S-box quadratic relations / algebraic equation scale audit (negative for XL)
- `analysis/aes_algebraic_structure.py` (method-transfer probe `algebraic_structure`): AES S-box coordinate degree 7; 0 linear relations; 137 quadratic monomials, rank 98, 39 quadratic relations. 10-round key schedule (40 S-boxes) + cipher (160 S-boxes) = 200 S-boxes -> ~7800 quadratic equations; conservative 1600-bit degree<=2 linearization has ~1.28M monomials (ratio ~0.006), far from overdefined for simple XL/linearization. Nonlinear S-box relations exist but do not give a practical 10-round key-recovery path. Experiments #140/#141, contract #137 pass.

## Step 3.12: key-schedule sparse differential activity search / DDT-valid trail
- `aes_structure_search.key_schedule_differential_probe` (CP-SAT byte activity relaxation): for a nonzero master-key difference, the minimum number of active SubWord S-boxes over the 10-round AES-128 key schedule is **4** of 40 (status optimal). The relaxation permits XOR-cancellation artifacts in its returned activity pattern; use the exact probe below for a realizable trail.
- `aes_structure_search.key_schedule_differential_exact_probe` (probe `structure_search` -> `key_schedule_differential_exact`): exact byte-XOR bit model (no cancellation relaxation) also gives 4 active SubWord S-boxes. Adding AES S-box DDT constraints yields a DDT-valid trail with master-key difference `00a7241600a700160000001600000016` and 4 active SubWord S-boxes: (r1,j2) 0x16->0x24, (r3,j0) 0xa7->0x3f, (r4,j3) 0x3f->0x16, (r7,j0) 0xa7->0x3f, all DDT count 4. DDT-product trail weight = (4/256)^4 = 2^-24, optimal under the 4-active lower bound and AES S-box differential uniformity 4; concrete base key `ea26c4ffd62ef1f4e55d6eed8a07a986` verifies all 11 round-key differences of K and K xor dK. This requires key-difference freedom (related-key/chosen-key analysis), is NOT a standard single-key black-box bridge or a 10-round key recovery. Experiments #144/#145, contract #145 pass (activity search #142/#143, contract #141 pass).
- `aes_structure_search.related_key_cipher_differential_probe` (probe `structure_search` -> `related_key_cipher_differential`): fixes the DDT trail's round-key differences and runs an exact byte-XOR bit-level activity relaxation of full 10-round AES-128 cipher propagation (initial state difference free; S-box output difference free nonzero; MixColumns bit terms verified against xtime/gf_mul3). A 4s CP-SAT bound gives a feasible 66-active-S-box solution and a proven dual lower bound of 35 active cipher S-boxes, so any single compatible related-key differential trail has DP <=2^-210 and data >=2^210 (combining key-schedule weight 2^-24 gives <=2^-234), far above 2^128. This is a related-key single-trail negative bound only; it does not rule out boomerang/clustering/other key differences and is not a standard single-key black-box 10-round key recovery. Experiments #146/#147, contract #149 pass.

## Step 4: beyond 4 rounds (latest literature, checked 2026-12)
- **Do not chase a 5-round classical integral distinguisher**: IET Information Security 2025 (Zeng-Tian) proves no integral distinguisher exists for 5-round AES and higher under independent round keys; the 4-round bound is tight.
- 5+ rounds need other models: low-data Polytopic Sieving (ePrint 2026/1865: 4-round 3 CP at 2^40 time; 5-round 10 CP at 2^61.7-2^62 time), mixture differential (5-round 2^21.5 data/time/memory baseline, Bar-On et al. CRYPTO 2018; 6-round AES-128 2^22.88 data / 2^70.74 time, DCC 2026), partial sums + FFT (6-round 2^33 CP / 2^46.4 additions, EUROCRYPT 2024), boomerang (6-round 2^57 data / 2^61 time / 2^33 memory, ePrint 2024/977), DS-MitM + cross-ratio (7-round AES-128 online 2^92.4 enc, data 2^97, memory 2^92, ePrint 2026/1549).
- AES-192/256 low-data results exist: impossible polytopic (ePrint 2026/1963) gives 7-round AES-192 with 2^16 CP and 8-round AES-256 with 2^24 CP; mixture differential gives 7-round AES-192/256 with 2^23.25 CP / 2^137.36 time (DCC 2026). These are literature/planning entries unless a verified local implementation exists.
- 7-round secret-key distinguishers (ePrint 2026/1039 data 2^125.6; ePrint 2026/980 data/time/memory 2^126.2) are **distinguishers, not key recovery**; the Nasr-Carlini Mobius-bridge report (2026-07-28, preprint, not peer-reviewed) claims 7-round AES-128 time 2^89.3-2^91.4 but still requires 2^105 CP and has not been peer-reviewed—treat as unverified.
- Implementation-specific results (DNN-based AES ePrint 2026/1919, neural realizations ePrint 2026/734, white-box WBSLT ePrint 2026/2729) do NOT threaten standard Boolean AES; keep them out of standard AES claims.
- Use `aes_attack(mode="plan", rounds=N)` to inspect the latest literature landscape and boundary; distinguish `literature_best_known` from platform-reproduced results.
- 9–10 round black-box benchmarks: `aes_attack(mode="plan", rounds=9/10)` shows 9-round AES-192/256 MITM (2^121/187.5/185; 2^120/203/203) and 10-round AES-256 MITM (Lu-Zhou DCC 2024: 2^105 data / 2^189 memory / 2^253.2 time) plus 10-round AES-128 biclique (original 2^126.18; Tao-Wu 2015 2^126.01 time / 2^72 data; full-codebook biclique class 2^125.56 time). These are literature cost plans only, not locally reproduced.
- Check `get_research_context(cipher="aes", method="integral")` and KB benchmark records before claiming novelty; `eprint-2026-1563` records a 4-round conditional linear key-recovery result (time/data 2^115.28, memory 2^61).
- When recording claims, run `check_claim_contract`, attach evidence, and keep failures/negative results with exact parameters.
