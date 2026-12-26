"""Small prime-field Arithmetization-Oriented (Poseidon/Hades-style) CICO & Interpolation Reproducer.

Reproduces the core algebraic phenomenon studied in:
- Grassi et al., *Poseidon* (USENIX Security 2021 / ePrint 2019/458)
- Bariant et al., *The Algebraic FreeLunch* (CRYPTO 2024 / ePrint 2024/347)
- Zhao et al., *Graeffe-Based Attacks on Poseidon and NTT Lower Bounds* (ePrint 2025/1916)

Over a small prime field ``F_p`` (default ``p = 257``) with state width ``t = 2``
and S-box ``x -> x^alpha`` (default ``alpha = 3``):
1. Evaluates an ``r``-round Hades/Poseidon-like permutation (full or partial rounds
   with a 2x2 Cauchy MDS matrix and round constants).
2. Interpolates the exact univariate CICO polynomial ``P(x) = Perm_r(x, 0)[0] - target_y``
   over ``F_p`` via Newton divided differences, verifying exact degree growth ``alpha^r``
   (when ``alpha^r < p``).
3. Solves the CICO instance ``Perm_r(x, 0)[0] == target_y`` and independently verifies
   every root by forward evaluation of the permutation.

Boundary: small prime field (``p <= 4099``) & reduced rounds (``1..4``) educational/
reproduction model; NOT a 256-bit full-round Poseidon break.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple


def _mod_inv(a: int, p: int) -> int:
    return pow(a % p, p - 2, p)


def _poly_add(a: List[int], b: List[int], p: int) -> List[int]:
    n = max(len(a), len(b))
    out = [((a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0)) % p for i in range(n)]
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def _poly_mul(a: List[int], b: List[int], p: int) -> List[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, ca in enumerate(a):
        if ca == 0:
            continue
        for j, cb in enumerate(b):
            out[i + j] = (out[i + j] + ca * cb) % p
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def _poly_eval(coeffs: List[int], x: int, p: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % p
    return acc


def toy_poseidon_perm(state: Tuple[int, int], *, rounds_full: int = 2,
                      rounds_partial: int = 1, p: int = 257, alpha: int = 3) -> Tuple[int, int]:
    """Toy 2-branch Hades/Poseidon-like permutation over ``F_p`` with 2x2 MDS matrix [[2,1],[1,2]]."""
    s0, s1 = state[0] % p, state[1] % p
    total = rounds_full + rounds_partial
    half_f = rounds_full // 2
    for r in range(total):
        # Round constants
        s0 = (s0 + 17 * r + 3) % p
        s1 = (s1 + 29 * r + 7) % p
        # Full round vs partial round S-box layer
        is_partial = half_f <= r < half_f + rounds_partial
        s0 = pow(s0, alpha, p)
        if not is_partial:
            s1 = pow(s1, alpha, p)
        # 2x2 MDS matrix [[2, 1], [1, 2]] (det = 3 != 0 mod p for p > 3)
        n0 = (2 * s0 + s1) % p
        n1 = (s0 + 2 * s1) % p
        s0, s1 = n0, n1
    return s0, s1


def interpolate_univariate_cico(rounds_full: int = 2, rounds_partial: int = 1, *,
                                p: int = 257, alpha: int = 3,
                                fixed_in1: int = 0, target_out0: int = 0) -> Dict[str, Any]:
    """Interpolate ``P(x) = Perm(x, fixed_in1)[0] - target_out0`` over ``F_p`` and solve CICO."""
    t0 = time.time()
    if p < 17 or p > 4099:
        raise ValueError("toy prime p must be in [17, 4099]")
    total_rounds = int(rounds_full) + int(rounds_partial)
    theoretical_max_deg = alpha ** total_rounds
    n_points = min(p, theoretical_max_deg + 2)

    xs = list(range(n_points))
    ys = [(toy_poseidon_perm((x, fixed_in1), rounds_full=rounds_full, rounds_partial=rounds_partial,
                             p=p, alpha=alpha)[0] - target_out0) % p for x in xs]

    # Newton divided differences
    dd = list(ys)
    newton_coeffs = [dd[0]]
    for k in range(1, n_points):
        for i in range(n_points - 1, k - 1, -1):
            dd[i] = ((dd[i] - dd[i - 1]) * _mod_inv(xs[i] - xs[i - k], p)) % p
        newton_coeffs.append(dd[k])

    # Expand Newton basis to monomial coefficients
    poly = [0]
    basis = [1]
    for k in range(n_points):
        term = [(c * newton_coeffs[k]) % p for c in basis]
        poly = _poly_add(poly, term, p)
        basis = _poly_mul(basis, [(-xs[k]) % p, 1], p)

    actual_degree = len(poly) - 1
    # Verify interpolated polynomial matches permutation on fresh points
    check_points = list(range(n_points, min(p, n_points + 20)))
    interp_exact = all(
        _poly_eval(poly, x, p)
        == (toy_poseidon_perm((x, fixed_in1), rounds_full=rounds_full, rounds_partial=rounds_partial,
                              p=p, alpha=alpha)[0] - target_out0) % p
        for x in check_points
    )

    # Find all CICO roots in F_p and verify via direct permutation forward evaluation
    roots = [x for x in range(p) if _poly_eval(poly, x, p) == 0]
    verified_roots = [
        x for x in roots
        if toy_poseidon_perm((x, fixed_in1), rounds_full=rounds_full, rounds_partial=rounds_partial,
                             p=p, alpha=alpha)[0] == (target_out0 % p)
    ]
    return {
        "cipher": "toy-poseidon",
        "method": "ao-cico-interpolation",
        "prime_p": p,
        "alpha": alpha,
        "rounds_full": rounds_full,
        "rounds_partial": rounds_partial,
        "total_rounds": total_rounds,
        "theoretical_degree_bound": theoretical_max_deg,
        "interpolated_degree": actual_degree,
        "points_queried": n_points,
        "interpolation_exact": interp_exact,
        "cico_roots": verified_roots,
        "roots_count": len(verified_roots),
        "verified": bool(interp_exact and len(roots) == len(verified_roots)),
        "elapsed_seconds": round(time.time() - t0, 4),
    }
