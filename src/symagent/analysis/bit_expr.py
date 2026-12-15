"""BONC-inspired bit-expression frontend.

The frontend symbolically executes the pure-Python reference round functions
of SIMON, SPECK, LEA and SPARX with ``SymWord`` bit-vector values.  The result
is a hash-consed bit-expression DAG that can be

* evaluated exactly on concrete input words and checked against the reference
  implementation (``reference_check``), and
* compiled automatically into a CP-SAT linear-characteristic model
  (``search_linear``): XOR/rotation become linear-mask wire constraints,
  modular addition uses the exact carry automaton, and AND gates use the
  exact one-bit Walsh relation.

This is a lightweight pure-Python counterpart to BONC's LLVM/KLEE bit
expression extraction.  It currently targets ARX/bitwise round functions
without table S-boxes; SM4's 8-bit S-box LAT model is built separately in
``sm4_linear.py``.  Masks ignore fixed key/round constants (which only affect
the sign, not the magnitude, of a single-key characteristic).
"""

from __future__ import annotations

import hashlib
import json
import random
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .arx_linear import LinearTrail, _int_from_bits


class BitCircuitBuilder:
    """Hash-consed word-level bit-expression DAG."""

    def __init__(self, width: int):
        self.width = int(width)
        self.mask = (1 << self.width) - 1
        self.nodes: List[Dict[str, Any]] = []
        self._table: Dict[Tuple[Any, ...], int] = {}
        self._depth: Optional[List[int]] = None

    def _add(self, key: Tuple[Any, ...], node: Dict[str, Any]) -> int:
        existing = self._table.get(key)
        if existing is not None:
            return existing
        idx = len(self.nodes)
        node["id"] = idx
        node["width"] = self.width
        self.nodes.append(node)
        self._table[key] = idx
        return idx

    def var(self, name: str) -> "SymWord":
        idx = self._add(("var", name), {"op": "var", "name": name})
        return SymWord(self, idx)

    def const(self, value: int) -> "SymWord":
        value &= self.mask
        idx = self._add(("const", value), {"op": "const", "value": value})
        return SymWord(self, idx)

    def node(self, op: str, *args: int, **extra: Any) -> int:
        if op == "xor":
            a, b = args
            if a == b:
                return self.const(0).node
        if op == "and":
            a, b = args
            if a == b:
                return a
        key = (op,) + args + tuple(sorted(extra.items()))
        node = {"op": op, "args": list(args)}
        node.update(extra)
        return self._add(key, node)

    def op_of(self, node_id: int) -> Optional[str]:
        node = self.nodes[node_id]
        if node["op"] == "const":
            value = node["value"]
            if value == 0:
                return "zero"
            if value == self.mask:
                return "ones"
            return "const"
        return node["op"]

    def const_value(self, node_id: int) -> Optional[int]:
        node = self.nodes[node_id]
        if node["op"] == "const":
            return int(node["value"])
        return None

    def depth(self) -> List[int]:
        if self._depth is not None:
            return self._depth
        depths = [0] * len(self.nodes)
        for i, node in enumerate(self.nodes):
            args = node.get("args", [])
            depths[i] = 1 + max((depths[a] for a in args), default=-1) if args else 0
        self._depth = depths
        return depths


class SymWord:
    """Symbolic fixed-width unsigned bit-vector supporting Python int ops."""

    __slots__ = ("builder", "node")

    def __init__(self, builder: BitCircuitBuilder, node: int):
        self.builder = builder
        self.node = int(node)

    def _sym(self, other: Any) -> "SymWord":
        if isinstance(other, SymWord):
            if other.builder is not self.builder:
                raise ValueError("cannot mix bit expressions from different circuits")
            return other
        if isinstance(other, int):
            return self.builder.const(other)
        return NotImplemented

    def _is_const(self) -> Optional[int]:
        return self.builder.const_value(self.node)

    def _const_or(self, value: int) -> Optional["SymWord"]:
        return self.builder.const(value) if self._is_const() is not None else None

    def __xor__(self, other: Any) -> "SymWord":
        other = self._sym(other)
        if other is NotImplemented:
            return NotImplemented
        a = self._is_const()
        b = other._is_const()
        if a is not None and b is not None:
            return self.builder.const(a ^ b)
        if a is not None and a == 0:
            return other
        if b is not None and b == 0:
            return self
        return SymWord(self.builder, self.builder.node("xor", self.node, other.node))

    __rxor__ = __xor__

    def __and__(self, other: Any) -> "SymWord":
        other = self._sym(other)
        if other is NotImplemented:
            return NotImplemented
        a = self._is_const()
        b = other._is_const()
        if a is not None and b is not None:
            return self.builder.const(a & b)
        if a is not None:
            if a == 0:
                return self.builder.const(0)
            if a == self.builder.mask:
                return other
        if b is not None:
            if b == 0:
                return self.builder.const(0)
            if b == self.builder.mask:
                return self
        return SymWord(self.builder, self.builder.node("and", self.node, other.node))

    __rand__ = __and__

    def __or__(self, other: Any) -> "SymWord":
        other = self._sym(other)
        if other is NotImplemented:
            return NotImplemented
        # Detect rotate idioms: (x << n) | (x >> (w-n)) and mirrored forms.
        for left, right in ((self, other), (other, self)):
            if self.builder is not other.builder:
                continue
            ln = self.builder.nodes[left.node]
            rn = self.builder.nodes[right.node]
            if ln["op"] == "shl" and rn["op"] == "shr" and ln["args"][0] == rn["args"][0]:
                amount = ln.get("extra_amount")
                if amount is not None and int(amount) + int(rn["extra_amount"]) == self.builder.width:
                    base = SymWord(self.builder, int(ln["args"][0]))
                    return base.rotl(int(amount))
            if ln["op"] == "shr" and rn["op"] == "shl" and ln["args"][0] == rn["args"][0]:
                amount = ln.get("extra_amount")
                if amount is not None and int(amount) + int(rn["extra_amount"]) == self.builder.width:
                    base = SymWord(self.builder, int(ln["args"][0]))
                    return base.rotr(int(amount))
        a = self._is_const()
        b = other._is_const()
        if a is not None and b is not None:
            return self.builder.const(a | b)
        return SymWord(self.builder, self.builder.node("or", self.node, other.node))

    __ror__ = __or__

    def _shift(self, amount: Any, op: str) -> "SymWord":
        amount = int(amount)
        w = self.builder.width
        if amount == 0:
            return self
        a = self._is_const()
        if a is not None:
            if op == "shl":
                return self.builder.const(a << amount)
            return self.builder.const(a >> amount)
        if amount >= w:
            return self.builder.const(0)
        return SymWord(self.builder, self.builder.node(op, self.node, extra_amount=amount))

    def __lshift__(self, amount: Any) -> "SymWord":
        return self._shift(amount, "shl")

    def __rshift__(self, amount: Any) -> "SymWord":
        return self._shift(amount, "shr")

    def _rot(self, amount: Any, op: str) -> "SymWord":
        amount = int(amount) % self.builder.width
        if amount == 0:
            return self
        a = self._is_const()
        if a is not None:
            w = self.builder.width
            if op == "rotl":
                return self.builder.const(((a << amount) | (a >> (w - amount))) & self.builder.mask)
            return self.builder.const(((a >> amount) | (a << (w - amount))) & self.builder.mask)
        return SymWord(self.builder, self.builder.node(op, self.node, extra_amount=amount))

    def rotl(self, amount: Any) -> "SymWord":
        return self._rot(amount, "rotl")

    def rotr(self, amount: Any) -> "SymWord":
        return self._rot(amount, "rotr")

    def __add__(self, other: Any) -> "SymWord":
        other = self._sym(other)
        if other is NotImplemented:
            return NotImplemented
        a = self._is_const()
        b = other._is_const()
        if a is not None and b is not None:
            return self.builder.const(a + b)
        if a is not None and a == 0:
            return other
        if b is not None and b == 0:
            return self
        return SymWord(self.builder, self.builder.node("add", self.node, other.node))

    __radd__ = __add__

    def __sub__(self, other: Any) -> "SymWord":
        other = self._sym(other)
        if other is NotImplemented:
            return NotImplemented
        a = self._is_const()
        b = other._is_const()
        if a is not None and b is not None:
            return self.builder.const(a - b)
        if b is not None and b == 0:
            return self
        return SymWord(self.builder, self.builder.node("sub", self.node, other.node))

    def __rsub__(self, other: Any) -> "SymWord":
        other = self._sym(other)
        if other is NotImplemented:
            return NotImplemented
        return other.__sub__(self)

    def __invert__(self) -> "SymWord":
        a = self._is_const()
        if a is not None:
            return self.builder.const(~a)
        return SymWord(self.builder, self.builder.node("not", self.node))

    def __bool__(self) -> bool:
        raise TypeError("symbolic bit expression cannot be used as a Python bool")

    def __repr__(self) -> str:
        a = self._is_const()
        if a is not None:
            return f"SymWord(const=0x{a:x}, w={self.builder.width})"
        return f"SymWord(node={self.node}, op={self.builder.nodes[self.node]['op']}, w={self.builder.width})"


class BitCircuit:
    """Extracted bit-expression DAG plus reference-equivalence helpers."""

    def __init__(
        self,
        cipher: str,
        rounds: int,
        width: int,
        inputs: Sequence[SymWord],
        outputs: Sequence[SymWord],
        *,
        variant: str = "",
        reference_fn: Optional[Any] = None,
        pack_fn: Optional[Any] = None,
        unpack_fn: Optional[Any] = None,
        boundary: str = "",
        gate_adds: bool = False,
    ):
        self.cipher = cipher
        self.rounds = int(rounds)
        self.width = int(width)
        self.builder = inputs[0].builder
        self.inputs = list(inputs)
        self.outputs = list(outputs)
        self.variant = variant
        self.reference_fn = reference_fn
        self.pack_fn = pack_fn
        self.unpack_fn = unpack_fn
        self.boundary = boundary
        self.gate_adds = bool(gate_adds)

    def reachable_nodes(self) -> List[int]:
        """Nodes reachable from the circuit outputs, in creation order."""
        seen = set()
        stack = [o.node for o in self.outputs]
        while stack:
            nid = stack.pop()
            if nid in seen:
                continue
            seen.add(nid)
            for arg in self.builder.nodes[nid].get("args", []):
                if arg not in seen:
                    stack.append(arg)
        return sorted(seen)

    def stats(self) -> Dict[str, Any]:
        reachable = self.reachable_nodes()
        ops: Dict[str, int] = {}
        for nid in reachable:
            node = self.builder.nodes[nid]
            op = node["op"]
            ops[op] = ops.get(op, 0) + 1
        depths = self.builder.depth()
        max_depth = max((depths[i] for i in reachable), default=0)
        output_depth = max((depths[o.node] for o in self.outputs), default=0)
        payload = [
            (
                self.builder.nodes[i]["op"],
                self.builder.nodes[i].get("args"),
                self.builder.nodes[i].get("value"),
                self.builder.nodes[i].get("extra_amount"),
                self.builder.nodes[i].get("name"),
            )
            for i in reachable
        ]
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        return {
            "cipher": self.cipher,
            "rounds": self.rounds,
            "width": self.width,
            "variant": self.variant,
            "nodes": len(reachable),
            "ops": ops,
            "depth": max_depth,
            "output_depth": output_depth,
            "inputs": len(self.inputs),
            "outputs": len(self.outputs),
            "hash": digest,
        }

    def evaluate(self, values: Sequence[int]) -> List[int]:
        """Evaluate the DAG exactly over concrete word inputs."""
        if len(values) != len(self.inputs):
            raise ValueError(f"expected {len(self.inputs)} inputs, got {len(values)}")
        w = self.width
        mask = (1 << w) - 1
        memo: Dict[int, int] = {}
        input_nodes = {inp.node: int(v) & mask for inp, v in zip(self.inputs, values)}
        for idx, node in enumerate(self.builder.nodes):
            op = node["op"]
            if op == "var":
                if idx in input_nodes:
                    val = input_nodes[idx]
                else:
                    raise ValueError(f"unbound variable node {idx} ({node.get('name')})")
            elif op == "const":
                val = int(node["value"])
            elif op == "xor":
                a, b = node["args"]
                val = memo[a] ^ memo[b]
            elif op == "and":
                a, b = node["args"]
                val = memo[a] & memo[b]
            elif op == "or":
                a, b = node["args"]
                val = memo[a] | memo[b]
            elif op == "not":
                val = (~memo[node["args"][0]]) & mask
            elif op == "add":
                a, b = node["args"]
                val = (memo[a] + memo[b]) & mask
            elif op == "sub":
                a, b = node["args"]
                val = (memo[a] - memo[b]) & mask
            elif op == "shl":
                a = node["args"][0]
                val = (memo[a] << int(node["extra_amount"])) & mask
            elif op == "shr":
                a = node["args"][0]
                val = (memo[a] >> int(node["extra_amount"])) & mask
            elif op == "rotl":
                a = node["args"][0]
                n = int(node["extra_amount"])
                val = ((memo[a] << n) | (memo[a] >> (w - n))) & mask
            elif op == "rotr":
                a = node["args"][0]
                n = int(node["extra_amount"])
                val = ((memo[a] >> n) | (memo[a] << (w - n))) & mask
            else:
                raise ValueError(f"unknown bit-expression op {op!r}")
            memo[idx] = val & mask
        return [memo[o.node] for o in self.outputs]

    def reference_check(self, samples: int = 8, seed: int = 0) -> Dict[str, Any]:
        """Compare exact DAG evaluation with the reference cipher output."""
        if self.reference_fn is None or self.pack_fn is None or self.unpack_fn is None:
            return {"ok": None, "message": "no reference encryption hook for this circuit"}
        rng = random.Random(seed)
        mask = (1 << self.width) - 1
        checked = 0
        for _ in range(max(1, int(samples))):
            words = [rng.getrandbits(self.width) for _ in self.inputs]
            block = self.pack_fn(words)
            expect = self.unpack_fn(self.reference_fn(block))
            got = self.evaluate(words)
            if [int(v) & mask for v in got] != [int(v) & mask for v in expect]:
                return {
                    "ok": False,
                    "checked": checked + 1,
                    "message": "bit-expression circuit disagrees with reference implementation",
                    "input_words": [f"{v:x}" for v in words],
                    "expected": [f"{v:x}" for v in expect],
                    "got": [f"{v:x}" for v in got],
                }
            checked += 1
        return {"ok": True, "checked": checked, "message": "exact DAG evaluation matches reference encryption"}


# ---------------------------------------------------------------------------
# Reference symbolic tracers
# ---------------------------------------------------------------------------

def _trace_simon(rounds: int, word_bits: int = 16, **_: Any) -> BitCircuit:
    from ..ciphers import simon as simon_mod

    w = int(word_bits)
    m = 3 if w == 48 else 4
    if (w, m) not in simon_mod.SIMON_PARAMS:
        raise ValueError("SIMON bit-expression frontend supports word_bits in {16,24,32,48,64}")
    total_rounds = simon_mod.SIMON_PARAMS[(w, m)][0]
    rounds = max(1, min(int(rounds), total_rounds))
    key_bytes = m * (w // 8)
    cipher = simon_mod.SimonCipher(bytes(key_bytes), word_bits=w, rounds=rounds)
    builder = BitCircuitBuilder(w)
    x = builder.var("x")
    y = builder.var("y")
    inputs = [x, y]
    for i in range(rounds):
        f = cipher._f(x)
        x, y = (y ^ f ^ int(cipher.round_keys[i])), x
    b = w // 8
    variant = f"SIMON{2 * w}/{m * w}"

    def pack(words: Sequence[int]) -> bytes:
        return int(words[0]).to_bytes(b, "big") + int(words[1]).to_bytes(b, "big")

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[:b], "big"), int.from_bytes(block[b:], "big")]

    def ref(block: bytes) -> bytes:
        return cipher.encrypt_block(block)

    return BitCircuit(
        "simon", rounds, w, inputs, [x, y],
        variant=variant, reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=f"first N of {total_rounds} {variant} rounds (word_bits={w}); characteristic linear circuit",
    )


def _trace_lea(rounds: int, **_: Any) -> BitCircuit:
    from ..ciphers import lea as lea_mod

    rounds = max(1, min(int(rounds), 24))
    cipher = lea_mod.LeaCipher(bytes(16))
    cipher.rounds = rounds
    builder = BitCircuitBuilder(32)
    xs = [builder.var(f"x{i}") for i in range(4)]
    ys = cipher._encrypt_words(xs)

    def pack(words: Sequence[int]) -> bytes:
        return b"".join(int(v).to_bytes(4, "little") for v in words)

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[i:i + 4], "little") for i in range(0, 16, 4)]

    def ref(block: bytes) -> bytes:
        return cipher.encrypt_block(block)

    return BitCircuit(
        "lea", rounds, 32, xs, ys, variant="LEA-128",
        reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=f"first N of 24 LEA-128 rounds; characteristic linear circuit",
    )


def _trace_speck(rounds: int, word_bits: int = 32, **_: Any) -> BitCircuit:
    from ..ciphers import speck as speck_mod

    w = int(word_bits)
    if w not in (16, 32):
        raise ValueError("SPECK bit-expression frontend supports word_bits 16 or 32")
    total = speck_mod.SPECK_ROUNDS[(w, 4)]
    rounds = max(1, min(int(rounds), total))
    cipher = speck_mod.SpeckCipher(bytes(4 * (w // 8)), word_bits=w, rounds=rounds)
    builder = BitCircuitBuilder(w)
    x = builder.var("x")
    y = builder.var("y")
    inputs = [x, y]
    for i in range(rounds):
        x = ((cipher._ror(x, cipher.alpha) + y) & cipher.mask) ^ int(cipher.round_keys[i])
        y = cipher._rol(y, cipher.beta) ^ x
    b = w // 8
    variant = f"SPECK{2 * w}/{4 * w}"

    def pack(words: Sequence[int]) -> bytes:
        return int(words[0]).to_bytes(b, "big") + int(words[1]).to_bytes(b, "big")

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[:b], "big"), int.from_bytes(block[b:], "big")]

    def ref(block: bytes) -> bytes:
        return cipher.encrypt_block(block)

    return BitCircuit(
        "speck", rounds, w, inputs, [x, y],
        variant=variant, reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=f"first N of {total} {variant} rounds; characteristic linear circuit",
    )


def _trace_sparx(rounds: int, words: int = 4, **_: Any) -> BitCircuit:
    from ..ciphers import sparx as sparx_mod

    words = int(words)
    if words not in (4, 8):
        raise ValueError("SPARX bit-expression frontend supports words=4 (64/128) or 8 (128/128)")
    variant = "SPARX-64/128" if words == 4 else "SPARX-128/128"
    branches = words // 2
    rps = 3 if words == 4 else 4
    full_steps = 8
    rounds = max(1, min(int(rounds), full_steps * rps))
    key_bytes = 16
    cipher = sparx_mod.SparxCipher(bytes(key_bytes), variant=variant)
    builder = BitCircuitBuilder(16)
    state = [builder.var(f"x{i}") for i in range(words)]
    inputs = list(state)
    # Trace only complete steps for reference equivalence; partial ARX layers
    # are still represented (without the final linear layer).
    steps_complete = rounds // rps
    traced_rounds = rounds
    for r in range(traced_rounds):
        step = r // rps
        round_no = r % rps
        new_state = list(state)
        for b in range(branches):
            key = cipher.subkeys[branches * step + b]
            left = state[2 * b] ^ int(key[2 * round_no])
            right = state[2 * b + 1] ^ int(key[2 * round_no + 1])
            left_new, right_new = sparx_mod._a(left, right)
            new_state[2 * b] = left_new
            new_state[2 * b + 1] = right_new
        state = new_state
        if (r + 1) % rps == 0:
            if words == 4:
                sparx_mod._l2(state)
            else:
                sparx_mod._l4(state)
    ref = None
    pack = unpack = None
    if traced_rounds % rps == 0:
        # Final whitening XOR (constants only; ignored by linear-mask model).
        final_key = cipher.subkeys[branches * steps_complete]
        state = list(state)
        for b in range(branches):
            state[2 * b] = state[2 * b] ^ int(final_key[2 * b])
            state[2 * b + 1] = state[2 * b + 1] ^ int(final_key[2 * b + 1])

        ref_cipher = sparx_mod.SparxCipher(bytes(key_bytes), variant=variant)
        ref_cipher.steps = steps_complete

        def pack(words_in: Sequence[int]) -> bytes:
            return b"".join(int(v).to_bytes(2, "big") for v in words_in)

        def unpack(block: bytes) -> List[int]:
            return [int.from_bytes(block[i:i + 2], "big") for i in range(0, len(block), 2)]

        def ref(block: bytes) -> bytes:
            return ref_cipher.encrypt_block(block)

    return BitCircuit(
        "sparx", traced_rounds, 16, inputs, state,
        variant=variant, reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=(
            f"first N of {full_steps * rps} ARX rounds ({variant}, {rps} ARX rounds per step); "
            "characteristic linear circuit"
        ),
    )


def _trace_tea(rounds: int, **_: Any) -> BitCircuit:
    from ..ciphers import tea as tea_mod

    cycles = max(1, min(int(rounds), 32))
    cipher = tea_mod.TeaCipher(bytes(16))
    builder = BitCircuitBuilder(32)
    v0 = builder.var("v0")
    v1 = builder.var("v1")
    y0, y1 = cipher._encrypt_words(v0, v1, cycles=cycles)

    def pack(words: Sequence[int]) -> bytes:
        return b"".join(int(v).to_bytes(4, "big") for v in words)

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[:4], "big"), int.from_bytes(block[4:], "big")]

    def ref(block: bytes) -> bytes:
        a = int.from_bytes(block[:4], "big")
        b = int.from_bytes(block[4:], "big")
        a, b = cipher._encrypt_words(a, b, cycles=cycles)
        return a.to_bytes(4, "big") + b.to_bytes(4, "big")

    return BitCircuit(
        "tea", cycles, 32, [v0, v1], [y0, y1], variant="TEA",
        reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=(
            "first N of 32 TEA cycles (2N Feistel half-rounds); characteristic linear circuit "
            "(constant/binary additions lowered to Kogge-Stone XOR/AND/shift gates)"
        ),
        gate_adds=True,
    )


def _trace_xtea(rounds: int, **_: Any) -> BitCircuit:
    from ..ciphers import xtea as xtea_mod

    cycles = max(1, min(int(rounds), 32))
    cipher = xtea_mod.XteaCipher(bytes(16))
    builder = BitCircuitBuilder(32)
    v0 = builder.var("v0")
    v1 = builder.var("v1")
    y0, y1 = cipher._encrypt_words(v0, v1, cycles=cycles)

    def pack(words: Sequence[int]) -> bytes:
        return b"".join(int(v).to_bytes(4, "big") for v in words)

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[:4], "big"), int.from_bytes(block[4:], "big")]

    def ref(block: bytes) -> bytes:
        a = int.from_bytes(block[:4], "big")
        b = int.from_bytes(block[4:], "big")
        a, b = cipher._encrypt_words(a, b, cycles=cycles)
        return a.to_bytes(4, "big") + b.to_bytes(4, "big")

    return BitCircuit(
        "xtea", cycles, 32, [v0, v1], [y0, y1], variant="XTEA",
        reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=f"first N of 32 XTEA cycles (2N Feistel half-rounds); characteristic linear circuit",
    )


def _trace_stream_qr(cipher: str, rounds: int = 1, **_: Any) -> BitCircuit:
    from ..ciphers import stream as stream_mod

    kind = cipher.lower()
    qr = (stream_mod.chacha20_quarter_round if kind == "chacha20"
          else stream_mod.salsa20_quarter_round)
    builder = BitCircuitBuilder(32)
    ws = [builder.var(f"w{i}") for i in range(4)]
    outs = list(qr(*ws))

    def pack(words: Sequence[int]) -> bytes:
        return b"".join(int(v).to_bytes(4, "little") for v in words)

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[i:i + 4], "little") for i in range(0, 16, 4)]

    def ref(block: bytes) -> bytes:
        words = unpack(block)
        res = qr(*words)
        return pack(res)

    return BitCircuit(
        kind, 1, 32, ws, outs, variant=f"{kind}-quarter-round",
        reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary="one quarter-round (component); characteristic linear circuit; not the full stream cipher",
    )


def _trace_cham(rounds: int, **_: Any) -> BitCircuit:
    from ..ciphers import cham as cham_mod

    rounds = max(1, min(int(rounds), 80))
    cipher = cham_mod.ChamCipher(bytes(16))
    builder = BitCircuitBuilder(32)
    xs = [builder.var(f"x{i}") for i in range(4)]
    ys = cham_mod._encrypt_words(xs, cipher.round_keys, rounds, cipher.w)

    def pack(words: Sequence[int]) -> bytes:
        return b"".join(int(v).to_bytes(4, "little") for v in words)

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[i:i + 4], "little") for i in range(0, 16, 4)]

    def ref(block: bytes) -> bytes:
        words = unpack(block)
        res = cham_mod._encrypt_words(words, cipher.round_keys, rounds, cipher.w)
        return pack(res)

    return BitCircuit(
        "cham", rounds, 32, xs, ys, variant="CHAM-128/128",
        reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=f"first N of 80 CHAM-128/128 rounds; characteristic linear circuit",
    )


def _trace_gimli(rounds: int, **_: Any) -> BitCircuit:
    from ..ciphers import gimli as gimli_mod

    rounds = max(1, min(int(rounds), 24))
    builder = BitCircuitBuilder(32)
    words = [builder.var(f"w{i}") for i in range(12)]
    outs = gimli_mod._permutation_words(words, rounds)

    def pack(values: Sequence[int]) -> bytes:
        return b"".join(int(v).to_bytes(4, "little") for v in values)

    def unpack(block: bytes) -> List[int]:
        return [int.from_bytes(block[i:i + 4], "little") for i in range(0, 48, 4)]

    def ref(block: bytes) -> bytes:
        res = gimli_mod._permutation_words(unpack(block), rounds)
        return pack(res)

    return BitCircuit(
        "gimli", rounds, 32, words, outs, variant="Gimli",
        reference_fn=ref, pack_fn=pack, unpack_fn=unpack,
        boundary=f"first N of 24 Gimli permutation rounds; characteristic linear circuit",
    )


def extract_circuit(cipher: str, rounds: int, **kwargs: Any) -> BitCircuit:
    cipher = cipher.lower()
    if cipher == "simon":
        return _trace_simon(rounds, **kwargs)
    if cipher == "lea":
        return _trace_lea(rounds, **kwargs)
    if cipher == "speck":
        return _trace_speck(rounds, **kwargs)
    if cipher == "sparx":
        return _trace_sparx(rounds, **kwargs)
    if cipher == "tea":
        return _trace_tea(rounds, **kwargs)
    if cipher == "xtea":
        return _trace_xtea(rounds, **kwargs)
    if cipher in ("chacha20", "salsa20"):
        return _trace_stream_qr(cipher, rounds, **kwargs)
    if cipher == "cham":
        return _trace_cham(rounds, **kwargs)
    if cipher == "gimli":
        return _trace_gimli(rounds, **kwargs)
    raise ValueError(
        "bit-expression frontend supports simon, speck, lea, sparx, tea, xtea, "
        f"chacha20, salsa20, cham, gimli; not {cipher!r}"
    )


# ---------------------------------------------------------------------------
# Automatic CP-SAT linear-model compilation
# ---------------------------------------------------------------------------

def _emit_add_const_circuit(trail: LinearTrail, x_wire, constant: int,
                            mask: int, prefix: str):
    """Bitwise Kogge-Stone circuit for z = x + constant (XOR/AND/shift only)."""
    value = int(constant) & mask
    if value == 0:
        return x_wire
    g = trail.and_const(x_wire, value, f"{prefix}_g0")
    p = x_wire  # x XOR constant is mask-identical to x (constant sign ignored)
    p0 = p
    width = trail.bits
    d = 1
    while d < width:
        g_shift = trail.shift(g, d, f"{prefix}_gs{d}", "shl")
        g_term = trail.and_linear(p, g_shift, f"{prefix}_gtand{d}")
        g_new = trail.xor(g, g_term, f"{prefix}_gx{d}")
        p_shift = trail.shift(p, d, f"{prefix}_ps{d}", "shl")
        p_new = trail.and_linear(p, p_shift, f"{prefix}_pand{d}")
        g, p = g_new, p_new
        d <<= 1
    carry = trail.shift(g, 1, f"{prefix}_carry", "shl")
    return trail.xor(p0, carry, f"{prefix}_sum")


def _emit_add_circuit(trail: LinearTrail, left, right, prefix: str):
    """Bitwise Kogge-Stone adder circuit using XOR/AND/shift gates only."""
    width = trail.bits
    g = trail.and_linear(left, right, f"{prefix}_g0")
    p0 = trail.xor(left, right, f"{prefix}_p0")
    p = p0
    d = 1
    while d < width:
        g_shift = trail.shift(g, d, f"{prefix}_gs{d}", "shl")
        g_term = trail.and_linear(p, g_shift, f"{prefix}_gtand{d}")
        g_new = trail.xor(g, g_term, f"{prefix}_gx{d}")
        p_shift = trail.shift(p, d, f"{prefix}_ps{d}", "shl")
        p_new = trail.and_linear(p, p_shift, f"{prefix}_pand{d}")
        g, p = g_new, p_new
        d <<= 1
    carry = trail.shift(g, 1, f"{prefix}_carry", "shl")
    return trail.xor(p0, carry, f"{prefix}_sum")


def compile_linear_model(circuit: BitCircuit, timeout: float = 120.0,
                         workers: int = 8) -> Dict[str, Any]:
    """Compile a BitCircuit into LinearTrail CP-SAT model and solve it."""
    width = circuit.width
    builder = circuit.builder
    trail = LinearTrail(width)
    node_map: Dict[int, Any] = {}
    input_wires = []

    def is_const(mapped: Any) -> bool:
        return isinstance(mapped, tuple) and len(mapped) == 2 and mapped[0] == "const"

    reachable = set(circuit.reachable_nodes())
    for node in builder.nodes:
        nid = node["id"]
        if nid not in reachable:
            continue
        op = node["op"]
        if op == "var":
            wire = trail.new_input(str(node.get("name") or f"v{nid}"))
            node_map[nid] = wire
            input_wires.append(wire)
        elif op == "const":
            node_map[nid] = ("const", int(node["value"]))
        elif op == "xor":
            a, b = node["args"]
            ma, mb = node_map[a], node_map[b]
            ca, cb = is_const(ma), is_const(mb)
            if ca and cb:
                node_map[nid] = ("const", (ma[1] ^ mb[1]) & builder.mask)
            elif ca:
                node_map[nid] = mb
            elif cb:
                node_map[nid] = ma
            else:
                node_map[nid] = trail.xor(ma, mb, f"xor{nid}")
        elif op == "rotl" or op == "rotr":
            a = node["args"][0]
            amount = int(node["extra_amount"])
            ma = node_map[a]
            if is_const(ma):
                v = ma[1]
                w = width
                if op == "rotl":
                    v = ((v << amount) | (v >> (w - amount))) & builder.mask
                else:
                    v = ((v >> amount) | (v << (w - amount))) & builder.mask
                node_map[nid] = ("const", v)
            else:
                node_map[nid] = trail.rot(
                    ma, amount, f"rot{nid}", "rol" if op == "rotl" else "ror"
                )
        elif op == "and":
            a, b = node["args"]
            ma, mb = node_map[a], node_map[b]
            ca, cb = is_const(ma), is_const(mb)
            if ca and cb:
                node_map[nid] = ("const", ma[1] & mb[1])
            elif ca and ma[1] == builder.mask:
                node_map[nid] = mb
            elif cb and mb[1] == builder.mask:
                node_map[nid] = ma
            elif (ca and ma[1] == 0) or (cb and mb[1] == 0):
                node_map[nid] = ("const", 0)
            elif ca or cb:
                raise NotImplementedError("bit-expression linear compiler: AND with non-trivial constant")
            else:
                node_map[nid] = trail.and_linear(ma, mb, f"and{nid}")
        elif op == "add":
            a, b = node["args"]
            ma, mb = node_map[a], node_map[b]
            if is_const(ma) and is_const(mb):
                node_map[nid] = ("const", (ma[1] + mb[1]) & builder.mask)
            elif is_const(ma) or is_const(mb):
                const_val = ma[1] if is_const(ma) else mb[1]
                other = mb if is_const(ma) else ma
                if const_val == 0:
                    node_map[nid] = other
                else:
                    node_map[nid] = _emit_add_const_circuit(
                        trail, other, const_val, builder.mask, f"addc{nid}"
                    )
            elif getattr(circuit, "gate_adds", False):
                node_map[nid] = _emit_add_circuit(trail, ma, mb, f"add{nid}")
            else:
                node_map[nid] = trail.add(ma, mb, f"add{nid}")
        elif op == "shl" or op == "shr":
            a = node["args"][0]
            amount = int(node["extra_amount"])
            ma = node_map[a]
            if is_const(ma):
                v = ma[1]
                if op == "shl":
                    v = (v << amount) & builder.mask
                else:
                    v = v >> amount
                node_map[nid] = ("const", v)
            elif amount <= 0:
                node_map[nid] = ma
            elif amount >= width:
                node_map[nid] = ("const", 0)
            else:
                node_map[nid] = trail.shift(
                    ma, amount, f"sh{nid}", "shl" if op == "shl" else "shr"
                )
        elif op == "or":
            a, b = node["args"]
            ma, mb = node_map[a], node_map[b]
            ca, cb = is_const(ma), is_const(mb)
            if ca and cb:
                node_map[nid] = ("const", ma[1] | mb[1])
            elif ca and ma[1] == 0:
                node_map[nid] = mb
            elif cb and mb[1] == 0:
                node_map[nid] = ma
            elif ca and ma[1] == builder.mask:
                node_map[nid] = ("const", builder.mask)
            elif cb and mb[1] == builder.mask:
                node_map[nid] = ("const", builder.mask)
            elif ca or cb:
                raise NotImplementedError("bit-expression linear compiler: OR with non-trivial constant")
            else:
                # z = x | y = x ^ y ^ (x & y)
                x_y = trail.xor(ma, mb, f"or{nid}_xor")
                x_and_y = trail.and_linear(ma, mb, f"or{nid}_and")
                node_map[nid] = trail.xor(x_y, x_and_y, f"or{nid}_out")
        elif op == "not":
            a = node["args"][0]
            ma = node_map[a]
            if is_const(ma):
                node_map[nid] = ("const", (~ma[1]) & builder.mask)
            else:
                node_map[nid] = ma
        else:
            raise NotImplementedError(f"bit-expression linear compiler: unsupported op {op!r}")
    out_masks = []
    for idx, out in enumerate(circuit.outputs):
        mapped = node_map[out.node]
        if is_const(mapped):
            raise ValueError("constant output cannot define a linear trail endpoint")
        out_masks.append(trail.terminal(mapped, f"out{idx}"))
    trail.finalize(input_wires, out_masks)
    status, solver = trail.solve(timeout=timeout, workers=workers)
    if status not in ("optimal", "feasible"):
        return {
            "status": status,
            "ok": False,
            "message": "no linear trail found",
            "seconds": 0.0,
        }
    verif = trail.verify_extracted(solver)
    input_masks = [_int_from_bits(solver, w.mask) for w in input_wires]
    output_masks = [_int_from_bits(solver, m) for m in out_masks]
    width_hex = (width + 3) // 4
    gates = []
    for row in verif.get("additions", []):
        gates.append({
            "type": "add",
            "label": row["label"],
            "a_mask": row["a_mask"],
            "b_mask": row["b_mask"],
            "c_mask": row["c_mask"],
            "correlation_log2": row["correlation_log2"],
        })
    for row in verif.get("and_gates", []):
        gates.append({
            "type": "and",
            "label": row["label"],
            "a_mask": row["a_mask"],
            "b_mask": row["b_mask"],
            "c_mask": row["c_mask"],
            "active": row["active"],
            "weight": row["active"],
        })
    add_count = len(verif.get("additions", []))
    return {
        "status": status,
        "ok": True,
        "verified": bool(verif.get("ok")),
        "correlation_log2": verif.get("correlation_log2"),
        "correlation_sign": verif.get("correlation_sign"),
        "input_mask": "".join(f"{m:0{width_hex}x}" for m in input_masks),
        "output_mask": "".join(f"{m:0{width_hex}x}" for m in output_masks),
        "active": len(gates),
        "add_gates": add_count,
        "and_gates": len(verif.get("and_gates", [])),
        "wire_count": len(trail.wires),
        "trail": gates,
        "verification": {
            "ok": bool(verif.get("ok")),
            "correlation_log2": verif.get("correlation_log2"),
            "correlation_sign": verif.get("correlation_sign"),
            "probability_log2": verif.get("correlation_log2"),
            "add_gates": add_count,
            "and_gates": len(verif.get("and_gates", [])),
            "wire_count": len(trail.wires),
            "note": "generic wire-use replay; key/round-constant parity ignored in masks",
        },
    }


def search_linear(cipher: str, rounds: int, timeout: float = 120.0,
                  workers: int = 8, **kwargs: Any) -> Dict[str, Any]:
    t0 = time.time()
    circuit = extract_circuit(cipher, rounds, **kwargs)
    stats = circuit.stats()
    ref_check = circuit.reference_check(samples=int(kwargs.get("reference_samples", 4)))
    compiled = compile_linear_model(circuit, timeout=timeout, workers=workers)
    elapsed = round(time.time() - t0, 3)
    data = {
        "cipher": circuit.cipher,
        "method": "linear",
        "engine": "bit-expr",
        "kind": "linear-characteristic",
        "rounds": circuit.rounds,
        "objective": "weight",
        "status": compiled.get("status", "error"),
        "correlation_log2": compiled.get("correlation_log2"),
        "probability_log2": compiled.get("correlation_log2"),
        "input_mask": compiled.get("input_mask", ""),
        "output_mask": compiled.get("output_mask", ""),
        "active": compiled.get("active", 0),
        "active_sboxes": compiled.get("active", 0),
        "trail": compiled.get("trail", []),
        "verified": bool(compiled.get("verified")),
        "verification": compiled.get("verification", {"ok": False}),
        "seconds": elapsed,
        "solve_seconds": elapsed,
        "model_boundary": circuit.boundary,
        "circuit": stats,
        "reference_equivalence": ref_check,
        "message": "bit-expression frontend: reference code -> symbolic DAG -> CP-SAT linear model",
    }
    if not data["verified"]:
        detail = compiled.get("verification")
        if not isinstance(detail, dict):
            detail = {}
        detail = dict(detail)
        detail["ok"] = False
        detail.setdefault("reason", compiled.get("message", data["status"]))
        data["verification"] = detail
    return data
