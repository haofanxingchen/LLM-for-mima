---
name: symagent-platform-bug-audit
description: Blind-verified audit catalog of 4 real defects discovered in SymAgent's reference cipher and trail analyzer modules (griffin.py, xoodoo_trail.py, alzette_trail.py, warp_trail.py), with exact root causes, verification recipes, and remediation guidelines.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, search_kb, run_experiment, verify_evidence, context_read, finish
tags: [platform-audit, bug-report, griffin, xoodoo, alzette, warp, verification, anti-self-deception]
---

# SymAgent Platform Code Defect Audit Playbook (4 Blind-Verified Bugs)

## Non-negotiable boundary
- **NONE of these 4 defects represents a cryptographic break of the corresponding published standard cipher.** Every defect is strictly a software/parameterization bug in SymAgent's local implementation or trail analyzer (`src/symagent/`).
- Researchers using SymAgent MUST check this catalog before trusting `verified=True` outputs from built-in trail analyzers or citing collisions on `griffin.py`.

## Summary Table of Blind-Verified Platform Bugs
| Bug # | Target File & Symbol | VD ID | Blind Review | `first_draft_sha256` (prefix) | Root Cause & Verified Impact |
|---|---|---|---|---|---|
| **Bug #1** | `src/symagent/ciphers/griffin.py` (`ALPHA2, BETA2`) | `VD-007` | `#7` | `fce0f95b3ddd` | Uses `ALPHA2=3, BETA2=2` with discriminant $\Delta_2 = 3^2 - 4\cdot 2 = 1$ (a square in EVERY $\mathbb{F}_p$!). Makes Horst quadratic $q_2(l_2) = (l_2+1)(l_2+2)$ reducible, breaks `_horst_inv` with `ValueError`, and creates an $O(1)$ full 12-round 3-way sponge collision on `griffin.py`. (Also note `griffin._horst` uses $l_i = y_0 + (i-1)y_1 + s_{i-1}$ vs CRYPTO 2023's $(i-1)y_0 + y_1 + s_{i-1}$.) |
| **Bug #2** | `src/symagent/analysis/xoodoo_trail.py::linear()` | `VD-012` | `#13` | `ae2366a6ddad` | Computes `rho_east(rho_west(theta(x)))` instead of true inter-$\chi$ linear propagation `rho_west(theta(rho_east(x)))` (`100%` mismatch across all bit positions), yielding false 2-round minimum differential weight `6` instead of the true Daemen et al. bound `8`. |
| **Bug #3** | `src/symagent/analysis/alzette_trail.py` (`_candidates`, `search`, `verify_trail`) | `VD-037` | `#51` | `8d2ac7857477` | Hardcodes rotation pair `(31, 24)` across all 4 Alzette rounds instead of the true 4-round schedule `[(31,24), (17,17), (0,31), (24,16)]`. Both `search()` and `verify_trail()` share the bug, returning `verified=True` on trails that fail true Alzette on `3/4` rounds (`[2, 3, 4]`). |
| **Bug #4** | `src/symagent/analysis/warp_trail.py::search_linear()` (`_search`, `verify_trail`) | `VD-074` | `#81` | `905d73f513e7` | Reuses the **differential** Feistel rule (`temp[2j+1] = cells[2j+1] ^ dout`) for `method="linear"`. In a true linear Feistel round, odd-branch masks MUST remain invariant and S-box input masks XOR into even branches. Returns `verified=True` claiming `cor = 0.0625` at 5 rounds while violating WARP's linear Feistel rule in 7–9 places and measuring pure noise (`max|cor| = 0.0040`) on `WarpCipher`. |

## One-Click Verification of All 4 Platform Bugs
Each bug is independently reproduced against unmodified `src/symagent/` in under 2 seconds by the campaign reproducibility suite:
```powershell
d:\毕设相关\symagent\.venv\Scripts\python.exe d:\毕设相关\symagent\workspace\campaign_12h\repro\repro_griffin.py
d:\毕设相关\symagent\.venv\Scripts\python.exe d:\毕设相关\symagent\workspace\campaign_12h\repro\repro_xoodyak.py
d:\毕设相关\symagent\.venv\Scripts\python.exe d:\毕设相关\symagent\workspace\campaign_12h\repro\repro_sparkle.py
d:\毕设相关\symagent\.venv\Scripts\python.exe d:\毕设相关\symagent\workspace\campaign_12h\repro\repro_warp.py
```

## Remediation Status (PATCHED & VERIFIED 2026-12-27)
All 4 verified defects have been patched in `src/symagent/` and locked with regression tests in `tests/test_platform_bug_fixes.py` (7/7 PASS):
1. **`griffin.py`**: Updated `ALPHA2=1, BETA2=2` ($\Delta_2 = -7$, $\left(\frac{-7}{p}\right) = -1$) with startup Legendre assertions and refreshed reference bijection vectors in `kb/ciphers/griffin.yaml` & `symagent.sqlite3`.
2. **`xoodoo_trail.py`**: Reordered `linear()` to `rho_east` → `theta` → `rho_west`; verified 2-round minimum differential weight `== 8`.
3. **`alzette_trail.py`**: Parameterized `_candidates()`, `search()`, and `verify_trail()` with `ROTS = ((31, 24), (17, 17), (0, 31), (24, 16))`.
4. **`warp_trail.py`**: Separated `method == "linear"` Feistel constraints (`odd` mask invariant, `din = cells[2j] ^ temp[2j]`, `dout = cells[2j+1]`) and verified 5-round linear correlation empirically on `WarpCipher`.
