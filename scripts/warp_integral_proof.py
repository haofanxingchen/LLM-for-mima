"""SAT proof helper: is a WARP cube sum key-independent?

The script builds a CNF/XOR model of ``rounds`` WARP rounds for all 2^k
assignments of the selected active nibbles, with a *symbolic* 128-bit key.
It then asks whether the XOR sum of one output bit over the cube can be 1
for some key.  UNSAT is a proof that the bit is key-independent; SAT gives
a concrete counterexample key.

Example:
    python scripts/warp_integral_proof.py --rounds 5 --active 30 31 --bit 0
    python scripts/warp_integral_proof.py --rounds 11 --active 30 31 --bit 24
"""

from __future__ import annotations

import argparse
import itertools
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pysat.solvers import CryptoMinisat  # noqa: E402

from symagent.ciphers.warp import PERM, RC0, RC1, SBOX  # noqa: E402


class Encoder:
    def __init__(self) -> None:
        self.solver = CryptoMinisat()
        self.next_var = 1
        self.true = self.new_var()
        self.false = self.new_var()
        self.solver.add_clause([self.true])
        self.solver.add_clause([-self.false])

    def new_var(self) -> int:
        var = self.next_var
        self.next_var += 1
        return var

    def add_xor(self, lits: list[int], rhs: bool = False) -> None:
        self.solver.add_xor_clause(lits, rhs)

    def sbox(self, inputs: list[int]) -> list[int]:
        outputs = [self.new_var() for _ in range(4)]
        for value in range(16):
            in_bits = [(value >> (3 - i)) & 1 for i in range(4)]
            out_value = SBOX[value]
            out_bits = [(out_value >> (3 - i)) & 1 for i in range(4)]
            # Exclude this exact input assignment unless the output matches.
            for j in range(4):
                clause = []
                for i in range(4):
                    clause.append(-inputs[i] if in_bits[i] else inputs[i])
                clause.append(outputs[j] if out_bits[j] else -outputs[j])
                self.solver.add_clause(clause)
        return outputs

    def const_bit(self, bit: int) -> int:
        return self.true if bit else self.false

    def add_const_xor(self, literal: int, constant: int) -> int:
        if constant == 0:
            return literal
        out = self.new_var()
        self.add_xor([literal, out], True)
        return out


def _nibble_bits(state: list[int], nibble: int) -> list[int]:
    return state[4 * nibble: 4 * nibble + 4]


def _set_nibble(state: list[int], nibble: int, bits: list[int]) -> None:
    state[4 * nibble: 4 * nibble + 4] = bits


def build(rounds: int, active: list[int], output_bit: int, add_sum: bool = True,
          cube_limit: int | None = None) -> tuple[Encoder, list[int]]:
    enc = Encoder()
    key = [enc.new_var() for _ in range(128)]
    cube_size = 4 * len(active)
    outputs: list[int] = []

    for cube_index, cube_value in enumerate(itertools.product(range(16), repeat=len(active))):
        if cube_limit is not None and cube_index >= cube_limit:
            break
        state = [enc.false for _ in range(128)]
        for nibble, value in zip(active, cube_value):
            bits = []
            for i in range(4):
                bit = (value >> (3 - i)) & 1
                var = enc.new_var()
                enc.solver.add_clause([var] if bit else [-var])
                bits.append(var)
            _set_nibble(state, nibble, bits)

        for round_no in range(rounds):
            base = (round_no % 2) * 16
            for i in range(16):
                inp = _nibble_bits(state, 2 * i)
                out = enc.sbox(inp)
                odd = _nibble_bits(state, 2 * i + 1)
                key_bits = key[4 * (base + i): 4 * (base + i) + 4]
                new_odd = []
                for b in range(4):
                    new_bit = enc.new_var()
                    enc.add_xor([odd[b], out[b], key_bits[b], new_bit], False)
                    new_odd.append(new_bit)
                _set_nibble(state, 2 * i + 1, new_odd)
            # constants on nibbles 1 and 3
            for nibble, constants in ((1, RC0[round_no]), (3, RC1[round_no])):
                bits = _nibble_bits(state, nibble)
                for b in range(4):
                    constant = (constants >> (3 - b)) & 1
                    bits[b] = enc.add_const_xor(bits[b], constant)
                _set_nibble(state, nibble, bits)
            # nibble permutation
            old = state[:]
            for i in range(32):
                _set_nibble(state, PERM[i], _nibble_bits(old, i))

        outputs.append(state[output_bit])

    if add_sum:
        enc.add_xor(outputs, True)
    return enc, key


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, required=True)
    parser.add_argument("--active", type=int, nargs="+", required=True)
    parser.add_argument("--bit", type=int, required=True)
    args = parser.parse_args()

    start = time.time()
    enc, key = build(args.rounds, args.active, args.bit)
    build_seconds = time.time() - start
    print(f"vars={enc.next_var - 1} build={build_seconds:.2f}s")
    solve_start = time.time()
    result = enc.solver.solve()
    solve_seconds = time.time() - solve_start
    print(f"result={'SAT' if result else 'UNSAT'} solve={solve_seconds:.2f}s")
    if result:
        model = enc.solver.get_model()
        key_bits = [1 if model[v - 1] > 0 else 0 for v in key]
        key_hex = "".join(str(b) for b in key_bits)
        print("counterexample key bits:", key_hex)
        print("counterexample key bytes:", hex(int(key_hex, 2))[2:].zfill(32))
    return 0 if not result else 2


if __name__ == "__main__":
    raise SystemExit(main())
