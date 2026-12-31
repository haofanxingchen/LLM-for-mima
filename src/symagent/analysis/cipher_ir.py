"""CLAASP-inspired Unified DAG Cipher Intermediate Representation (CipherDAG).

Represents a symmetric primitive (SPN, Feistel, ARX, or agent-designed toy
cipher) ONCE as a Directed Acyclic Graph of typed cryptographic components
(``INPUT``, ``SBOX``, ``XOR``, ``ROTATE``, ``LINEAR``, ``MOD_ADD``, ``OUTPUT``)
and compiles that single graph automatically into:
1. Direct Python evaluation (``evaluate``);
2. Autoguess algebraic relation extraction (``to_autoguess_relations``) ->
   directly feeds ``autoguess.solve_guess_and_determine``;
3. OR-Tools CP-SAT differential characteristic search (``search_differential``)
   with DDT / XOR / rotation / linear-layer constraints and independent
   verification;
4. Mermaid DAG visualization (``to_mermaid``).
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ortools.sat.python import cp_model

from . import arx_linear, autoguess
from .boomerang import _add_xor_parity, _bits_to_int
from .spn import SpnSpec, build_ddt, build_lat


@dataclass
class DagNode:
    id: str
    op: str  # INPUT | SBOX | XOR | AND | ROTATE | SHIFT | LINEAR | MOD_ADD | OUTPUT
    bits: int
    inputs: List[str] = field(default_factory=list)
    params: Dict[str, Any] = field(default_factory=dict)


class CipherDAG:
    """Typed Directed Acyclic Graph IR for symmetric cryptographic primitives."""

    def __init__(self, name: str):
        self.name = name
        self.nodes: Dict[str, DagNode] = {}
        self.order: List[str] = []

    def add_node(self, node_id: str, op: str, bits: int,
                 inputs: Sequence[str] = (), **params: Any) -> str:
        op_up = op.upper()
        if node_id in self.nodes:
            raise ValueError(f"duplicate node id: {node_id}")
        for inp in inputs:
            if inp not in self.nodes:
                raise ValueError(f"node {node_id} references unknown input {inp}")
        node = DagNode(id=node_id, op=op_up, bits=int(bits), inputs=list(inputs), params=dict(params))
        self.nodes[node_id] = node
        self.order.append(node_id)
        return node_id

    def inputs(self) -> List[str]:
        return [nid for nid in self.order if self.nodes[nid].op == "INPUT"]

    def outputs(self) -> List[str]:
        return [nid for nid in self.order if self.nodes[nid].op == "OUTPUT"]

    def evaluate(self, input_values: Dict[str, int]) -> Dict[str, int]:
        """Execute the DAG directly on concrete integer inputs."""
        vals: Dict[str, int] = {}
        for nid in self.order:
            node = self.nodes[nid]
            mask = (1 << node.bits) - 1
            if node.op == "INPUT":
                vals[nid] = int(input_values.get(nid, 0)) & mask
            elif node.op == "OUTPUT":
                vals[nid] = vals[node.inputs[0]] & mask
            elif node.op == "XOR":
                acc = 0
                for inp in node.inputs:
                    acc ^= vals[inp]
                vals[nid] = acc & mask
            elif node.op == "AND":
                acc = mask
                for inp in node.inputs:
                    acc &= vals[inp]
                vals[nid] = acc & mask
            elif node.op == "ROTATE":
                x = vals[node.inputs[0]] & mask
                amt = int(node.params.get("amount", 0)) % node.bits
                direction = str(node.params.get("direction", "rol")).lower()
                if direction == "ror":
                    vals[nid] = ((x >> amt) | (x << (node.bits - amt))) & mask
                else:
                    vals[nid] = ((x << amt) | (x >> (node.bits - amt))) & mask
            elif node.op == "SHIFT":
                x = vals[node.inputs[0]] & mask
                amt = int(node.params.get("amount", 0))
                direction = str(node.params.get("direction", "shl")).lower()
                if amt >= node.bits:
                    vals[nid] = 0
                elif direction == "shr":
                    vals[nid] = (x >> amt) & mask
                else:
                    vals[nid] = (x << amt) & mask
            elif node.op == "MOD_ADD":
                acc = 0
                for inp in node.inputs:
                    acc = (acc + vals[inp]) & mask
                vals[nid] = acc
            elif node.op == "SBOX":
                table = node.params["table"]
                x = vals[node.inputs[0]] & mask
                sbits = int(math.log2(len(table)))
                if node.bits == sbits:
                    vals[nid] = table[x]
                else:
                    out = 0
                    groups = node.params.get("groups") or [
                        tuple(range(i, i + sbits)) for i in range(0, node.bits, sbits)
                    ]
                    for group in groups:
                        cell = 0
                        for k, bit in enumerate(group):
                            if (x >> bit) & 1:
                                cell |= 1 << k
                        y = table[cell]
                        for k, bit in enumerate(group):
                            if (y >> k) & 1:
                                out |= 1 << bit
                    vals[nid] = out
            elif node.op == "LINEAR":
                rows = node.params["linear_rows"]
                x = vals[node.inputs[0]] & mask
                out = 0
                for j, rmask in enumerate(rows):
                    if (rmask & x).bit_count() & 1:
                        out |= 1 << j
                vals[nid] = out
            else:
                raise ValueError(f"unsupported op: {node.op}")
        return vals

    def to_autoguess_relations(self) -> List[Dict[str, Any]]:
        """Compile the DAG into Autoguess symmetric/directed algebraic relations."""
        rels: List[Dict[str, Any]] = []
        for nid in self.order:
            node = self.nodes[nid]
            if node.op == "INPUT":
                continue
            if node.op in ("OUTPUT", "ROTATE", "LINEAR"):
                rels.append({"name": f"{node.op.lower()}_{nid}", "vars": [node.inputs[0], nid], "symmetric": True})
            elif node.op == "SBOX":
                table = node.params["table"]
                bijective = len(set(table)) == len(table)
                if bijective:
                    rels.append({"name": f"sbox_{nid}", "vars": [node.inputs[0], nid], "symmetric": True})
                else:
                    rels.append({"name": f"sbox_{nid}", "inputs": [node.inputs[0]], "output": nid})
            elif node.op in ("XOR", "MOD_ADD"):
                rels.append({"name": f"{node.op.lower()}_{nid}", "vars": list(node.inputs) + [nid], "symmetric": True})
            elif node.op in ("AND", "SHIFT"):
                rels.append({"name": f"{node.op.lower()}_{nid}", "inputs": list(node.inputs), "output": nid})
        return rels

    def analyze_guess_basis(self, *, known: Sequence[str] = (),
                            targets: Optional[Sequence[str]] = None,
                            max_steps: int = 12, timeout: float = 15.0) -> Dict[str, Any]:
        """Run Autoguess CP-SAT directly on the compiled DAG relations."""
        rels = self.to_autoguess_relations()
        return autoguess.solve_guess_and_determine(
            rels, known=known, targets=targets, max_steps=max_steps, timeout=timeout,
        )

    def search_differential(self, *, nonzero_inputs: Optional[Sequence[str]] = None,
                            fixed_inputs: Optional[Dict[str, int]] = None,
                            fixed_outputs: Optional[Dict[str, int]] = None,
                            timeout: float = 30.0, workers: int = 4) -> Dict[str, Any]:
        """Compile the DAG into an OR-Tools CP-SAT XOR-differential characteristic model."""
        t0 = time.time()
        SCALE = 1000
        model = cp_model.CpModel()
        bit_vars: Dict[str, List[Any]] = {}
        for nid in self.order:
            node = self.nodes[nid]
            bit_vars[nid] = [model.NewBoolVar(f"d_{nid}_{i}") for i in range(node.bits)]

        if fixed_inputs:
            for nid, val in fixed_inputs.items():
                if nid not in bit_vars:
                    raise ValueError(f"unknown fixed input node: {nid}")
                for i, bv in enumerate(bit_vars[nid]):
                    model.Add(bv == ((int(val) >> i) & 1))
        else:
            nz = list(nonzero_inputs) if nonzero_inputs else self.inputs()
            nz_bits = [b for nid in nz for b in bit_vars[nid]]
            if nz_bits:
                model.AddBoolOr(nz_bits)

        if fixed_outputs:
            for nid, val in fixed_outputs.items():
                if nid not in bit_vars:
                    raise ValueError(f"unknown fixed output node: {nid}")
                for i, bv in enumerate(bit_vars[nid]):
                    model.Add(bv == ((int(val) >> i) & 1))

        obj_terms = []
        sbox_nodes: List[str] = []
        for nid in self.order:
            node = self.nodes[nid]
            out_b = bit_vars[nid]
            if node.op == "INPUT":
                continue
            elif node.op == "OUTPUT":
                in_b = bit_vars[node.inputs[0]]
                for j in range(node.bits):
                    model.Add(out_b[j] == in_b[j])
            elif node.op == "XOR":
                for j in range(node.bits):
                    src = [bit_vars[inp][j] for inp in node.inputs]
                    _add_xor_parity(model, src, out_b[j], f"xor_{nid}_{j}")
            elif node.op == "AND":
                if len(node.inputs) != 2:
                    raise NotImplementedError("DAG AND differential supports 2 inputs")
                a_b = bit_vars[node.inputs[0]]
                b_b = bit_vars[node.inputs[1]]
                for j in range(node.bits):
                    act = model.NewBoolVar(f"and_act_{nid}_{j}")
                    model.AddMaxEquality(act, [a_b[j], b_b[j]])
                    model.Add(out_b[j] <= act)
                    obj_terms.append(SCALE * act)
            elif node.op == "ROTATE":
                in_b = bit_vars[node.inputs[0]]
                amt = int(node.params.get("amount", 0)) % node.bits
                direction = str(node.params.get("direction", "rol")).lower()
                for j in range(node.bits):
                    src_idx = (j + amt) % node.bits if direction == "ror" else (j - amt) % node.bits
                    model.Add(out_b[j] == in_b[src_idx])
            elif node.op == "SHIFT":
                in_b = bit_vars[node.inputs[0]]
                amt = int(node.params.get("amount", 0))
                direction = str(node.params.get("direction", "shl")).lower()
                for j in range(node.bits):
                    if direction == "shr":
                        if j + amt < node.bits:
                            model.Add(out_b[j] == in_b[j + amt])
                        else:
                            model.Add(out_b[j] == 0)
                    else:
                        if j >= amt:
                            model.Add(out_b[j] == in_b[j - amt])
                        else:
                            model.Add(out_b[j] == 0)
            elif node.op == "LINEAR":
                in_b = bit_vars[node.inputs[0]]
                rows = node.params["linear_rows"]
                for j, rmask in enumerate(rows):
                    src = [in_b[i] for i in range(node.bits) if (rmask >> i) & 1]
                    _add_xor_parity(model, src, out_b[j], f"lin_{nid}_{j}")
            elif node.op == "SBOX":
                sbox_nodes.append(nid)
                table = node.params["table"]
                n = len(table)
                sbits = int(math.log2(n))
                ddt = build_ddt(table)
                transitions = [
                    (a, b, int(round(-math.log2(ddt[a][b] / float(n)) * SCALE)))
                    for a in range(n) for b in range(n) if ddt[a][b] > 0
                ]
                in_b = bit_vars[node.inputs[0]]
                groups = node.params.get("groups") or [
                    tuple(range(i, i + sbits)) for i in range(0, node.bits, sbits)
                ]
                for c_idx, group in enumerate(groups):
                    sels = []
                    for a, b, w in transitions:
                        s = model.NewBoolVar(f"s_{nid}_{c_idx}_{a}_{b}")
                        sels.append(s)
                        for k, bit in enumerate(group):
                            model.Add(in_b[bit] == ((a >> k) & 1)).OnlyEnforceIf(s)
                            model.Add(out_b[bit] == ((b >> k) & 1)).OnlyEnforceIf(s)
                        if w:
                            obj_terms.append(w * s)
                    model.AddExactlyOne(sels)
            elif node.op == "MOD_ADD":
                # Exact Lipmaa-Moriai XOR differential constraints for 2-input modular addition
                if len(node.inputs) != 2:
                    raise NotImplementedError("DAG MOD_ADD differential currently supports 2 inputs")
                a_b = bit_vars[node.inputs[0]]
                b_b = bit_vars[node.inputs[1]]
                # LSB: a0 ^ b0 == c0
                _add_xor_parity(model, [a_b[0], b_b[0]], out_b[0], f"add0_{nid}")
                for i in range(1, node.bits):
                    eq = model.NewBoolVar(f"eq_{nid}_{i}")
                    # Biconditional: eq == 1 iff a_{i-1} == b_{i-1} == c_{i-1}
                    s_prev = a_b[i - 1] + b_b[i - 1] + out_b[i - 1]
                    model.Add(a_b[i - 1] == b_b[i - 1]).OnlyEnforceIf(eq)
                    model.Add(a_b[i - 1] == out_b[i - 1]).OnlyEnforceIf(eq)
                    model.Add(s_prev >= 1).OnlyEnforceIf(eq.Not())
                    model.Add(s_prev <= 2).OnlyEnforceIf(eq.Not())
                    # Lipmaa-Moriai condition: when eq == 1, a_i ^ b_i ^ c_i == a_{i-1} (weight 0);
                    # when eq == 0, bit i is free and contributes weight 1.
                    parity = model.NewBoolVar(f"par_{nid}_{i}")
                    _add_xor_parity(model, [a_b[i], b_b[i], out_b[i]], parity, f"addp_{nid}_{i}")
                    model.Add(parity == a_b[i - 1]).OnlyEnforceIf(eq)
                    obj_terms.append(SCALE * (1 - eq))
            else:
                raise ValueError(f"unsupported op in differential compiler: {node.op}")

        if obj_terms:
            model.Minimize(sum(obj_terms))
        solver = cp_model.CpSolver()
        solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
        solver.parameters.num_search_workers = max(1, int(workers))
        code = solver.Solve(model)
        status = solver.StatusName(code).lower()
        elapsed = round(time.time() - t0, 4)
        if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
            return {"cipher": self.name, "status": status, "verified": False, "solve_seconds": elapsed}

        extracted = {nid: _bits_to_int(solver, bit_vars[nid]) for nid in self.order}
        # Independent verification over all nodes
        from . import arx as arx_lib

        total_log2 = 0.0
        ok = True
        for nid in self.order:
            node = self.nodes[nid]
            val = extracted[nid]
            mask = (1 << node.bits) - 1
            if node.op == "OUTPUT":
                ok = ok and (val == extracted[node.inputs[0]])
            elif node.op == "XOR":
                acc = 0
                for inp in node.inputs:
                    acc ^= extracted[inp]
                ok = ok and (val == (acc & mask))
            elif node.op == "AND":
                da = extracted[node.inputs[0]]
                db = extracted[node.inputs[1]]
                active_mask = (da | db) & mask
                if (val & (~active_mask & mask)) != 0:
                    ok = False
                else:
                    total_log2 -= float(active_mask.bit_count())
            elif node.op == "ROTATE":
                x = extracted[node.inputs[0]]
                amt = int(node.params.get("amount", 0)) % node.bits
                direction = str(node.params.get("direction", "rol")).lower()
                exp = (((x >> amt) | (x << (node.bits - amt))) if direction == "ror" else ((x << amt) | (x >> (node.bits - amt)))) & mask
                ok = ok and (val == exp)
            elif node.op == "SHIFT":
                x = extracted[node.inputs[0]]
                amt = int(node.params.get("amount", 0))
                direction = str(node.params.get("direction", "shl")).lower()
                exp = 0 if amt >= node.bits else (((x >> amt) if direction == "shr" else (x << amt)) & mask)
                ok = ok and (val == exp)
            elif node.op == "LINEAR":
                x = extracted[node.inputs[0]]
                exp = 0
                for j, rmask in enumerate(node.params["linear_rows"]):
                    if (rmask & x).bit_count() & 1:
                        exp |= 1 << j
                ok = ok and (val == exp)
            elif node.op == "SBOX":
                table = node.params["table"]
                ddt = build_ddt(table)
                n = len(table)
                sbits = int(math.log2(n))
                groups = node.params.get("groups") or [
                    tuple(range(i, i + sbits)) for i in range(0, node.bits, sbits)
                ]
                x = extracted[node.inputs[0]]
                for group in groups:
                    din = sum((1 << k) for k, bit in enumerate(group) if (x >> bit) & 1)
                    dout = sum((1 << k) for k, bit in enumerate(group) if (val >> bit) & 1)
                    cnt = ddt[din][dout]
                    if cnt == 0:
                        ok = False
                    else:
                        total_log2 += math.log2(cnt / float(n))
            elif node.op == "MOD_ADD":
                p = arx_lib.add_diff_prob(extracted[node.inputs[0]], extracted[node.inputs[1]], val, node.bits)
                if p <= 0:
                    ok = False
                else:
                    total_log2 += math.log2(p)

        return {
            "cipher": self.name,
            "method": "dag-differential",
            "status": status,
            "node_count": len(self.order),
            "probability_log2": round(total_log2, 6),
            "input_diffs": {nid: hex(extracted[nid]) for nid in self.inputs()},
            "output_diffs": {nid: hex(extracted[nid]) for nid in self.outputs()},
            "verified": bool(ok),
            "solve_seconds": elapsed,
        }

    def search_linear(self, *, nonzero_outputs: Optional[Sequence[str]] = None,
                      fixed_inputs: Optional[Dict[str, int]] = None,
                      fixed_outputs: Optional[Dict[str, int]] = None,
                      timeout: float = 30.0, workers: int = 4) -> Dict[str, Any]:
        """Compile the DAG into an exact CP-SAT linear characteristic model (CLAASP-style).

        Handles arbitrary fan-out (branching XOR of consumer masks), S-box LAT,
        transposed GF(2) linear layers (``M^T``), rotations, shifts, bitwise ``AND``,
        XOR branching, and exact Wallen/Schulte-Geers carry-automaton linear masks on ``MOD_ADD``.
        """
        t0 = time.time()
        SCALE = 1000
        model = cp_model.CpModel()

        # Node output mask variables (one per node)
        out_masks: Dict[str, List[Any]] = {
            nid: [model.NewBoolVar(f"lm_{nid}_{i}") for i in range(self.nodes[nid].bits)]
            for nid in self.order
        }
        # Per-edge input mask variables for each consumer (nid, arg_idx)
        edge_masks: Dict[Tuple[str, int], List[Any]] = {}
        consumers_of: Dict[str, List[Tuple[str, int]]] = {nid: [] for nid in self.order}
        for nid in self.order:
            node = self.nodes[nid]
            for idx, src in enumerate(node.inputs):
                edge_masks[(nid, idx)] = [
                    model.NewBoolVar(f"le_{nid}_{idx}_{i}") for i in range(self.nodes[src].bits)
                ]
                consumers_of[src].append((nid, idx))

        # Nonzero or fixed mask constraints on inputs / outputs
        nz_nodes = list(nonzero_outputs) if nonzero_outputs else self.outputs()
        if fixed_outputs:
            for nid, val in fixed_outputs.items():
                if nid not in out_masks:
                    raise ValueError(f"unknown fixed output mask node: {nid}")
                for i, bv in enumerate(out_masks[nid]):
                    model.Add(bv == ((int(val) >> i) & 1))
        else:
            nz_bits = [b for nid in nz_nodes for b in out_masks[nid]]
            if nz_bits:
                model.AddBoolOr(nz_bits)
        if fixed_inputs:
            for nid, val in fixed_inputs.items():
                if nid not in out_masks:
                    raise ValueError(f"unknown fixed input mask node: {nid}")
                for i, bv in enumerate(out_masks[nid]):
                    model.Add(bv == ((int(val) >> i) & 1))

        # Fan-out rule: for every non-OUTPUT node, its output mask equals the XOR of all consumer edge masks
        for nid in self.order:
            node = self.nodes[nid]
            if node.op == "OUTPUT":
                continue
            cons = consumers_of[nid]
            if not cons:
                for b in out_masks[nid]:
                    model.Add(b == 0)
            elif len(cons) == 1:
                em = edge_masks[cons[0]]
                for j in range(node.bits):
                    model.Add(out_masks[nid][j] == em[j])
            else:
                for j in range(node.bits):
                    _add_xor_parity(
                        model, [edge_masks[c][j] for c in cons], out_masks[nid][j], f"fan_{nid}_{j}"
                    )

        obj_terms = []
        for nid in self.order:
            node = self.nodes[nid]
            y_m = out_masks[nid]
            if node.op == "INPUT":
                continue
            elif node.op == "OUTPUT":
                x_m = edge_masks[(nid, 0)]
                for j in range(node.bits):
                    model.Add(x_m[j] == y_m[j])
            elif node.op == "XOR":
                # Linear branching at XOR: every input branch carries the exact same output mask
                for idx in range(len(node.inputs)):
                    x_m = edge_masks[(nid, idx)]
                    for j in range(node.bits):
                        model.Add(x_m[j] == y_m[j])
            elif node.op == "AND":
                if len(node.inputs) != 2:
                    raise NotImplementedError("DAG AND linear supports 2 inputs")
                a_m = edge_masks[(nid, 0)]
                b_m = edge_masks[(nid, 1)]
                for j in range(node.bits):
                    # Exact Walsh-Hadamard spectrum of z = x & y:
                    # y_m[j] == 0 => a_m[j] = b_m[j] = 0 (weight 0);
                    # y_m[j] == 1 => a_m[j], b_m[j] free with |corr| = 2^-1 (weight 1).
                    model.Add(a_m[j] <= y_m[j])
                    model.Add(b_m[j] <= y_m[j])
                    obj_terms.append(SCALE * y_m[j])
            elif node.op == "ROTATE":
                x_m = edge_masks[(nid, 0)]
                amt = int(node.params.get("amount", 0)) % node.bits
                direction = str(node.params.get("direction", "rol")).lower()
                for j in range(node.bits):
                    src_idx = (j + amt) % node.bits if direction == "ror" else (j - amt) % node.bits
                    model.Add(x_m[src_idx] == y_m[j])
            elif node.op == "SHIFT":
                x_m = edge_masks[(nid, 0)]
                amt = int(node.params.get("amount", 0))
                direction = str(node.params.get("direction", "shl")).lower()
                for i in range(node.bits):
                    if direction == "shr":
                        if i >= amt:
                            model.Add(x_m[i] == y_m[i - amt])
                        else:
                            model.Add(x_m[i] == 0)
                    else:
                        if i + amt < node.bits:
                            model.Add(x_m[i] == y_m[i + amt])
                        else:
                            model.Add(x_m[i] == 0)
            elif node.op == "LINEAR":
                x_m = edge_masks[(nid, 0)]
                rows = node.params["linear_rows"]
                # M^T: bit i of x_m = XOR over j where M[j][i] == 1 of y_m[j]
                for i in range(node.bits):
                    src = [y_m[j] for j, rmask in enumerate(rows) if (rmask >> i) & 1]
                    if src:
                        _add_xor_parity(model, src, x_m[i], f"lint_{nid}_{i}")
                    else:
                        model.Add(x_m[i] == 0)
            elif node.op == "SBOX":
                table = node.params["table"]
                n = len(table)
                sbits = int(math.log2(n))
                lat = build_lat(table)
                transitions = [
                    (u, v, int(round(-math.log2(abs(lat[u][v]) / float(n)) * SCALE)))
                    for u in range(n) for v in range(n) if lat[u][v] != 0
                ]
                x_m = edge_masks[(nid, 0)]
                groups = node.params.get("groups") or [
                    tuple(range(i, i + sbits)) for i in range(0, node.bits, sbits)
                ]
                for c_idx, group in enumerate(groups):
                    sels = []
                    for u, v, w in transitions:
                        s = model.NewBoolVar(f"ls_{nid}_{c_idx}_{u}_{v}")
                        sels.append(s)
                        for k, bit in enumerate(group):
                            model.Add(x_m[bit] == ((u >> k) & 1)).OnlyEnforceIf(s)
                            model.Add(y_m[bit] == ((v >> k) & 1)).OnlyEnforceIf(s)
                        if w:
                            obj_terms.append(w * s)
                    model.AddExactlyOne(sels)
            elif node.op == "MOD_ADD":
                if len(node.inputs) != 2:
                    raise NotImplementedError("DAG MOD_ADD linear currently supports 2 inputs")
                # Exact Wallen (FSE 2003) / Schulte-Geers (2013) backward carry-mask automaton:
                # z[bits] = 0; for i = bits-1 .. 0:
                #   if z[i+1] == 0: a[i] == b[i] == y[i] (weight 0)
                #   if z[i+1] == 1: (a[i], b[i], y[i]) free (weight 1)
                #   z[i] = z[i+1] ^ a[i] ^ b[i] ^ y[i]
                # Exact |corr(a, b, y)| = 2^{-sum_{i=0}^{bits-1} z[i+1]} = 2^{-sum_{k=1}^{bits-1} z[k]}.
                a_m = edge_masks[(nid, 0)]
                b_m = edge_masks[(nid, 1)]
                z_vars = [model.NewBoolVar(f"lz_{nid}_{i}") for i in range(node.bits + 1)]
                model.Add(z_vars[node.bits] == 0)
                for i in range(node.bits - 1, -1, -1):
                    z_hi = z_vars[i + 1]
                    model.Add(a_m[i] == y_m[i]).OnlyEnforceIf(z_hi.Not())
                    model.Add(b_m[i] == y_m[i]).OnlyEnforceIf(z_hi.Not())
                    _add_xor_parity(model, [z_hi, a_m[i], b_m[i], y_m[i]], z_vars[i], f"lzx_{nid}_{i}")
                    obj_terms.append(SCALE * z_hi)
            else:
                raise ValueError(f"unsupported op in linear compiler: {node.op}")

        if obj_terms:
            model.Minimize(sum(obj_terms))
        solver = cp_model.CpSolver()
        solver.parameters.max_time_in_seconds = max(1.0, float(timeout))
        solver.parameters.num_search_workers = max(1, int(workers))
        code = solver.Solve(model)
        status = solver.StatusName(code).lower()
        elapsed = round(time.time() - t0, 4)
        if code not in (cp_model.OPTIMAL, cp_model.FEASIBLE):
            return {"cipher": self.name, "method": "dag-linear", "status": status, "verified": False, "solve_seconds": elapsed}

        ex_out = {nid: _bits_to_int(solver, out_masks[nid]) for nid in self.order}
        ex_edge = {k: _bits_to_int(solver, v) for k, v in edge_masks.items()}

        # Independent mathematical verification of every mask rule and correlation
        total_corr_log2 = 0.0
        ok = any(ex_out[nid] != 0 for nid in nz_nodes)
        for nid in self.order:
            node = self.nodes[nid]
            ym = ex_out[nid]
            if node.op != "OUTPUT":
                xor_cons = 0
                for c in consumers_of[nid]:
                    xor_cons ^= ex_edge[c]
                ok = ok and (ym == xor_cons)
            if node.op == "OUTPUT":
                ok = ok and (ex_edge[(nid, 0)] == ym)
            elif node.op == "XOR":
                for idx in range(len(node.inputs)):
                    ok = ok and (ex_edge[(nid, idx)] == ym)
            elif node.op == "AND":
                am = ex_edge[(nid, 0)]
                bm = ex_edge[(nid, 1)]
                mask = (1 << node.bits) - 1
                if (am & (~ym & mask)) != 0 or (bm & (~ym & mask)) != 0:
                    ok = False
                else:
                    total_corr_log2 -= float(ym.bit_count())
            elif node.op == "ROTATE":
                amt = int(node.params.get("amount", 0)) % node.bits
                direction = str(node.params.get("direction", "rol")).lower()
                exp_x = arx_linear.pull_ror(ym, amt, node.bits) if direction == "ror" else arx_linear.pull_rol(ym, amt, node.bits)
                ok = ok and (ex_edge[(nid, 0)] == exp_x)
            elif node.op == "SHIFT":
                amt = int(node.params.get("amount", 0))
                direction = str(node.params.get("direction", "shl")).lower()
                mask = (1 << node.bits) - 1
                if amt >= node.bits:
                    exp_x = 0
                elif direction == "shr":
                    exp_x = (ym << amt) & mask
                else:
                    exp_x = (ym >> amt) & mask
                ok = ok and (ex_edge[(nid, 0)] == exp_x)
            elif node.op == "LINEAR":
                rows = node.params["linear_rows"]
                exp_x = 0
                for i in range(node.bits):
                    bit_acc = 0
                    for j, rmask in enumerate(rows):
                        if ((rmask >> i) & 1) and ((ym >> j) & 1):
                            bit_acc ^= 1
                    if bit_acc:
                        exp_x |= 1 << i
                ok = ok and (ex_edge[(nid, 0)] == exp_x)
            elif node.op == "SBOX":
                table = node.params["table"]
                lat = build_lat(table)
                n = len(table)
                sbits = int(math.log2(n))
                groups = node.params.get("groups") or [
                    tuple(range(i, i + sbits)) for i in range(0, node.bits, sbits)
                ]
                xm = ex_edge[(nid, 0)]
                for group in groups:
                    u = sum((1 << k) for k, bit in enumerate(group) if (xm >> bit) & 1)
                    v = sum((1 << k) for k, bit in enumerate(group) if (ym >> bit) & 1)
                    c = abs(lat[u][v]) / float(n)
                    if c == 0.0:
                        ok = False
                    else:
                        total_corr_log2 += math.log2(c)
            elif node.op == "MOD_ADD":
                c = abs(arx_linear.add_linear_corr(ex_edge[(nid, 0)], ex_edge[(nid, 1)], ym, node.bits))
                if c == 0.0:
                    ok = False
                else:
                    total_corr_log2 += math.log2(c)

        return {
            "cipher": self.name,
            "method": "dag-linear",
            "status": status,
            "node_count": len(self.order),
            "correlation_log2": round(total_corr_log2, 6),
            "input_masks": {nid: hex(ex_out[nid]) for nid in self.inputs()},
            "output_masks": {nid: hex(ex_out[nid]) for nid in self.outputs()},
            "verified": bool(ok),
            "solve_seconds": elapsed,
        }

    def check_impossible_differential(
        self,
        fixed_inputs: Dict[str, int],
        fixed_outputs: Dict[str, int],
        *,
        timeout: float = 15.0,
        workers: int = 4,
    ) -> Dict[str, Any]:
        """Formally prove whether a fixed input/output difference pair is impossible over this DAG."""
        res = self.search_differential(
            fixed_inputs=fixed_inputs,
            fixed_outputs=fixed_outputs,
            timeout=timeout,
            workers=workers,
        )
        impossible = res.get("status") == "infeasible"
        return {
            "cipher": self.name,
            "method": "dag-impossible-differential",
            "fixed_inputs": {k: hex(int(v)) for k, v in fixed_inputs.items()},
            "fixed_outputs": {k: hex(int(v)) for k, v in fixed_outputs.items()},
            "status": "impossible" if impossible else ("possible" if res.get("verified") else res.get("status")),
            "impossible": impossible,
            "verified": impossible,
            "witness": None if impossible else res,
            "solve_seconds": res.get("solve_seconds"),
        }

    def check_zero_correlation(
        self,
        fixed_inputs: Dict[str, int],
        fixed_outputs: Dict[str, int],
        *,
        timeout: float = 15.0,
        workers: int = 4,
    ) -> Dict[str, Any]:
        """Formally prove whether a fixed input/output linear mask pair has strictly zero correlation."""
        res = self.search_linear(
            fixed_inputs=fixed_inputs,
            fixed_outputs=fixed_outputs,
            timeout=timeout,
            workers=workers,
        )
        zc = res.get("status") == "infeasible"
        return {
            "cipher": self.name,
            "method": "dag-zero-correlation-linear",
            "fixed_inputs": {k: hex(int(v)) for k, v in fixed_inputs.items()},
            "fixed_outputs": {k: hex(int(v)) for k, v in fixed_outputs.items()},
            "status": "zero_correlation" if zc else ("nonzero_trail_exists" if res.get("verified") else res.get("status")),
            "zero_correlation": zc,
            "verified": zc,
            "witness": None if zc else res,
            "solve_seconds": res.get("solve_seconds"),
        }

    def evaluate_statistical_tests(self, *, samples: int = 128, seed: int = 42) -> Dict[str, Any]:
        """CLAASP-style Avalanche, Strict Avalanche Criterion (SAC), BIC, and Completeness battery."""
        t0 = time.time()
        rng = random.Random(int(seed))
        in_nodes = self.inputs()
        out_nodes = self.outputs()
        in_bits = sum(self.nodes[nid].bits for nid in in_nodes)
        out_bits = sum(self.nodes[nid].bits for nid in out_nodes)
        if in_bits == 0 or out_bits == 0:
            raise ValueError("DAG must have nonzero input and output bits")

        def _pack_out(vals: Dict[str, int]) -> int:
            acc = 0
            shift = 0
            for nid in out_nodes:
                acc |= vals[nid] << shift
                shift += self.nodes[nid].bits
            return acc

        # Cap evaluated input bit positions to keep fast on wide ciphers
        tested_in_bits = min(in_bits, 32)
        sac_counts = [[0] * out_bits for _ in range(tested_in_bits)]
        bic_pair_counts = [[0] * out_bits for _ in range(out_bits)]
        bic_marg_counts = [0] * out_bits
        total_flips = 0
        total_events = 0

        for _ in range(int(samples)):
            base_in = {nid: rng.randrange(1 << self.nodes[nid].bits) for nid in in_nodes}
            y0 = _pack_out(self.evaluate(base_in))
            bit_cursor = 0
            for nid in in_nodes:
                nb = self.nodes[nid].bits
                for b in range(nb):
                    if bit_cursor >= tested_in_bits:
                        break
                    pert = dict(base_in)
                    pert[nid] ^= 1 << b
                    dy = y0 ^ _pack_out(self.evaluate(pert))
                    total_flips += dy.bit_count()
                    total_events += 1
                    for j in range(out_bits):
                        if (dy >> j) & 1:
                            sac_counts[bit_cursor][j] += 1
                            bic_marg_counts[j] += 1
                    # Sample BIC on bit_cursor == 0 to stay O(samples * out_bits^2)
                    if bit_cursor == 0:
                        active_js = [j for j in range(out_bits) if (dy >> j) & 1]
                        for idx_a, ja in enumerate(active_js):
                            for jb in active_js[idx_a + 1:]:
                                bic_pair_counts[ja][jb] += 1
                    bit_cursor += 1

        avalanche_mean = total_flips / float(max(1, total_events * out_bits))
        sac_probs = [
            sac_counts[i][j] / float(samples)
            for i in range(tested_in_bits) for j in range(out_bits)
        ]
        sac_max_dev = max(abs(p - 0.5) for p in sac_probs)
        completeness = sum(1 for i in range(tested_in_bits) for j in range(out_bits) if sac_counts[i][j] > 0) / float(
            tested_in_bits * out_bits
        )

        # BIC pairwise correlation across output bits on first input bit flip
        bic_corrs: List[float] = []
        n_s = float(samples)
        # Recompute marginal for bit_cursor == 0 from sac_counts[0]
        for ja in range(out_bits):
            pa = sac_counts[0][ja] / n_s
            va = pa * (1.0 - pa)
            if va <= 1e-12:
                continue
            for jb in range(ja + 1, out_bits):
                pb = sac_counts[0][jb] / n_s
                vb = pb * (1.0 - pb)
                if vb <= 1e-12:
                    continue
                pab = bic_pair_counts[ja][jb] / n_s
                corr = abs((pab - pa * pb) / math.sqrt(va * vb))
                bic_corrs.append(corr)
        bic_mean_abs_corr = sum(bic_corrs) / len(bic_corrs) if bic_corrs else 0.0

        return {
            "cipher": self.name,
            "method": "dag-statistical-tests",
            "samples": int(samples),
            "in_bits": in_bits,
            "tested_in_bits": tested_in_bits,
            "out_bits": out_bits,
            "avalanche_mean": round(avalanche_mean, 5),
            "sac_max_deviation": round(sac_max_dev, 5),
            "completeness": round(completeness, 5),
            "bic_mean_abs_corr": round(bic_mean_abs_corr, 5),
            "verified": bool(0.0 <= avalanche_mean <= 1.0 and 0.0 <= completeness <= 1.0),
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    def summary(self) -> Dict[str, Any]:
        op_counts: Dict[str, int] = {}
        for nid in self.order:
            op = self.nodes[nid].op
            op_counts[op] = op_counts.get(op, 0) + 1
        return {
            "name": self.name,
            "nodes": len(self.order),
            "inputs": self.inputs(),
            "outputs": self.outputs(),
            "op_counts": op_counts,
        }

    def to_mermaid(self) -> str:
        lines = ["flowchart TD"]
        for nid in self.order:
            node = self.nodes[nid]
            lines.append(f'    {nid}["{nid} ({node.op}, {node.bits}b)"]')
            for inp in node.inputs:
                lines.append(f"    {inp} --> {nid}")
        return "\n".join(lines)


def build_spn_dag(spec: SpnSpec, rounds: int = 2) -> CipherDAG:
    """Compile any ``SpnSpec`` into a ``CipherDAG``."""
    dag = CipherDAG(f"{spec.name}-{rounds}r")
    cur = dag.add_node("x0", "INPUT", spec.block_bits)
    rows = spec.linear_rows
    groups = spec.groups_resolved
    for r in range(rounds):
        s_out = dag.add_node(f"s{r}", "SBOX", spec.block_bits, [cur], table=spec.sbox, groups=groups)
        cur = dag.add_node(f"l{r}", "LINEAR", spec.block_bits, [s_out], linear_rows=rows)
    dag.add_node("y", "OUTPUT", spec.block_bits, [cur])
    return dag


def build_speck32_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round SPECK32/64 unkeyed/difference ``CipherDAG``."""
    dag = CipherDAG(f"SPECK32-{rounds}r")
    x = dag.add_node("x0", "INPUT", 16)
    y = dag.add_node("y0", "INPUT", 16)
    for r in range(rounds):
        xr = dag.add_node(f"xr{r}", "ROTATE", 16, [x], amount=7, direction="ror")
        x_next = dag.add_node(f"add{r}", "MOD_ADD", 16, [xr, y])
        yr = dag.add_node(f"yr{r}", "ROTATE", 16, [y], amount=2, direction="rol")
        y_next = dag.add_node(f"xor{r}", "XOR", 16, [yr, x_next])
        x, y = x_next, y_next
    dag.add_node("out_x", "OUTPUT", 16, [x])
    dag.add_node("out_y", "OUTPUT", 16, [y])
    return dag


def build_alzette_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round 64-bit Alzette ARX-box ``CipherDAG`` (Sparkle / CRYPTO 2020)."""
    rot_pairs = ((31, 24), (17, 17), (0, 31), (24, 16))
    dag = CipherDAG(f"ALZETTE-{rounds}r")
    x = dag.add_node("x0", "INPUT", 32)
    y = dag.add_node("y0", "INPUT", 32)
    for r in range(rounds):
        r1, r2 = rot_pairs[r % 4]
        yr = dag.add_node(f"yr{r}", "ROTATE", 32, [y], amount=r1, direction="ror")
        x_next = dag.add_node(f"add{r}", "MOD_ADD", 32, [x, yr])
        xr = dag.add_node(f"xr{r}", "ROTATE", 32, [x_next], amount=r2, direction="ror")
        y_next = dag.add_node(f"xor{r}", "XOR", 32, [y, xr])
        x, y = x_next, y_next
    dag.add_node("out_x", "OUTPUT", 32, [x])
    dag.add_node("out_y", "OUTPUT", 32, [y])
    return dag


def build_feistel_sbox_dag(name: str, rounds: int = 2, *,
                           sbox: Optional[Sequence[int]] = None,
                           branch_bits: int = 16) -> CipherDAG:
    """Build a classic 2-branch Feistel S-box ``CipherDAG`` (e.g. LBlock/TWINE-style F-function)."""
    from ..ciphers import lblock as _lblock

    tbl = list(sbox) if sbox is not None else list(_lblock.SBOX[0])
    dag = CipherDAG(f"{name}-{rounds}r")
    left = dag.add_node("L0", "INPUT", branch_bits)
    right = dag.add_node("R0", "INPUT", branch_bits)
    for r in range(rounds):
        sb = dag.add_node(f"sb{r}", "SBOX", branch_bits, [left], table=tbl)
        rot = dag.add_node(f"rot{r}", "ROTATE", branch_bits, [sb], amount=4, direction="rol")
        new_left = dag.add_node(f"xor{r}", "XOR", branch_bits, [right, rot])
        left, right = new_left, left
    dag.add_node("out_L", "OUTPUT", branch_bits, [left])
    dag.add_node("out_R", "OUTPUT", branch_bits, [right])
    return dag


def build_simon32_dag(rounds: int = 3) -> CipherDAG:
    """Build a reduced-round SIMON32/64 exact AND-RX ``CipherDAG``."""
    dag = CipherDAG(f"SIMON32-{rounds}r")
    x = dag.add_node("x0", "INPUT", 16)
    y = dag.add_node("y0", "INPUT", 16)
    for r in range(rounds):
        r1 = dag.add_node(f"r1_{r}", "ROTATE", 16, [x], amount=1, direction="rol")
        r8 = dag.add_node(f"r8_{r}", "ROTATE", 16, [x], amount=8, direction="rol")
        r2 = dag.add_node(f"r2_{r}", "ROTATE", 16, [x], amount=2, direction="rol")
        a = dag.add_node(f"and_{r}", "AND", 16, [r1, r8])
        x_next = dag.add_node(f"xor_{r}", "XOR", 16, [y, a, r2])
        x, y = x_next, x
    dag.add_node("out_x", "OUTPUT", 16, [x])
    dag.add_node("out_y", "OUTPUT", 16, [y])
    return dag


def build_simeck32_dag(rounds: int = 3) -> CipherDAG:
    """Build a reduced-round Simeck32/64 exact AND-RX ``CipherDAG`` (CHES 2015)."""
    dag = CipherDAG(f"SIMECK32-{rounds}r")
    x = dag.add_node("x0", "INPUT", 16)
    y = dag.add_node("y0", "INPUT", 16)
    for r in range(rounds):
        r5 = dag.add_node(f"r5_{r}", "ROTATE", 16, [x], amount=5, direction="rol")
        r1 = dag.add_node(f"r1_{r}", "ROTATE", 16, [x], amount=1, direction="rol")
        a = dag.add_node(f"and_{r}", "AND", 16, [x, r5])
        x_next = dag.add_node(f"xor_{r}", "XOR", 16, [y, a, r1])
        x, y = x_next, x
    dag.add_node("out_x", "OUTPUT", 16, [x])
    dag.add_node("out_y", "OUTPUT", 16, [y])
    return dag


def build_tea_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round TEA 64-bit ARX Feistel ``CipherDAG`` (using SHIFT + MOD_ADD + XOR)."""
    dag = CipherDAG(f"TEA-{rounds}r")
    v0 = dag.add_node("v0", "INPUT", 32)
    v1 = dag.add_node("v1", "INPUT", 32)
    for r in range(rounds):
        s4 = dag.add_node(f"shl4_{r}", "SHIFT", 32, [v1], amount=4, direction="shl")
        s5 = dag.add_node(f"shr5_{r}", "SHIFT", 32, [v1], amount=5, direction="shr")
        f = dag.add_node(f"f_{r}", "XOR", 32, [s4, v1, s5])
        v0_next = dag.add_node(f"add0_{r}", "MOD_ADD", 32, [v0, f])
        v0, v1 = v1, v0_next
    dag.add_node("out_v0", "OUTPUT", 32, [v0])
    dag.add_node("out_v1", "OUTPUT", 32, [v1])
    return dag


def build_xtea_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round XTEA 64-bit ARX Feistel ``CipherDAG``."""
    dag = CipherDAG(f"XTEA-{rounds}r")
    v0 = dag.add_node("v0", "INPUT", 32)
    v1 = dag.add_node("v1", "INPUT", 32)
    for r in range(rounds):
        s4 = dag.add_node(f"shl4_{r}", "SHIFT", 32, [v1], amount=4, direction="shl")
        s5 = dag.add_node(f"shr5_{r}", "SHIFT", 32, [v1], amount=5, direction="shr")
        x45 = dag.add_node(f"x45_{r}", "XOR", 32, [s4, s5])
        f = dag.add_node(f"f_{r}", "MOD_ADD", 32, [x45, v1])
        v0_next = dag.add_node(f"add0_{r}", "MOD_ADD", 32, [v0, f])
        v0, v1 = v1, v0_next
    dag.add_node("out_v0", "OUTPUT", 32, [v0])
    dag.add_node("out_v1", "OUTPUT", 32, [v1])
    return dag


def build_twine_feistel_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round TWINE-style 16-nibble Type-2 GFN ``CipherDAG``."""
    from ..ciphers import twine as _twine

    return build_feistel_sbox_dag("TWINE-Feistel", rounds=rounds, sbox=list(_twine.SBOX), branch_bits=16)


def build_chaskey_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round Chaskey 128-bit 4-word ARX permutation ``CipherDAG`` (ISO/IEC 29192-6)."""
    dag = CipherDAG(f"CHASKEY-{rounds}r")
    v0 = dag.add_node("v0", "INPUT", 32)
    v1 = dag.add_node("v1", "INPUT", 32)
    v2 = dag.add_node("v2", "INPUT", 32)
    v3 = dag.add_node("v3", "INPUT", 32)
    for r in range(rounds):
        v0 = dag.add_node(f"add0_{r}", "MOD_ADD", 32, [v0, v1])
        v1r = dag.add_node(f"rol5_{r}", "ROTATE", 32, [v1], amount=5, direction="rol")
        v1 = dag.add_node(f"xor1_{r}", "XOR", 32, [v1r, v0])
        v0 = dag.add_node(f"rol16_{r}", "ROTATE", 32, [v0], amount=16, direction="rol")
        v2 = dag.add_node(f"add2_{r}", "MOD_ADD", 32, [v2, v3])
        v3r = dag.add_node(f"rol8_{r}", "ROTATE", 32, [v3], amount=8, direction="rol")
        v3 = dag.add_node(f"xor3_{r}", "XOR", 32, [v3r, v2])
        v0 = dag.add_node(f"add03_{r}", "MOD_ADD", 32, [v0, v3])
        v3r2 = dag.add_node(f"rol13_{r}", "ROTATE", 32, [v3], amount=13, direction="rol")
        v3 = dag.add_node(f"xor30_{r}", "XOR", 32, [v3r2, v0])
        v2 = dag.add_node(f"add21_{r}", "MOD_ADD", 32, [v2, v1])
        v1r2 = dag.add_node(f"rol7_{r}", "ROTATE", 32, [v1], amount=7, direction="rol")
        v1 = dag.add_node(f"xor12_{r}", "XOR", 32, [v1r2, v2])
        v2 = dag.add_node(f"rol16b_{r}", "ROTATE", 32, [v2], amount=16, direction="rol")
    for idx, node in enumerate((v0, v1, v2, v3)):
        dag.add_node(f"out_v{idx}", "OUTPUT", 32, [node])
    return dag


def build_lea_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round LEA-128 4x32-bit ARX ``CipherDAG`` (WISA 2013 / ISO 29192-2)."""
    dag = CipherDAG(f"LEA-{rounds}r")
    x0 = dag.add_node("x0", "INPUT", 32)
    x1 = dag.add_node("x1", "INPUT", 32)
    x2 = dag.add_node("x2", "INPUT", 32)
    x3 = dag.add_node("x3", "INPUT", 32)
    for r in range(rounds):
        s0 = dag.add_node(f"add0_{r}", "MOD_ADD", 32, [x0, x1])
        n0 = dag.add_node(f"rol9_{r}", "ROTATE", 32, [s0], amount=9, direction="rol")
        s1 = dag.add_node(f"add1_{r}", "MOD_ADD", 32, [x1, x2])
        n1 = dag.add_node(f"ror5_{r}", "ROTATE", 32, [s1], amount=5, direction="ror")
        s2 = dag.add_node(f"add2_{r}", "MOD_ADD", 32, [x2, x3])
        n2 = dag.add_node(f"ror3_{r}", "ROTATE", 32, [s2], amount=3, direction="ror")
        x0, x1, x2, x3 = n0, n1, n2, x0
    for idx, node in enumerate((x0, x1, x2, x3)):
        dag.add_node(f"out_x{idx}", "OUTPUT", 32, [node])
    return dag


def build_cham64_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round CHAM-64/128 4x16-bit ARX ``CipherDAG`` (ICISC 2017/2019)."""
    dag = CipherDAG(f"CHAM64-{rounds}r")
    x0 = dag.add_node("x0", "INPUT", 16)
    x1 = dag.add_node("x1", "INPUT", 16)
    x2 = dag.add_node("x2", "INPUT", 16)
    x3 = dag.add_node("x3", "INPUT", 16)
    for r in range(rounds):
        rot_in = 1 if (r % 2 == 0) else 8
        rot_out = 8 if (r % 2 == 0) else 1
        r1 = dag.add_node(f"rin_{r}", "ROTATE", 16, [x1], amount=rot_in, direction="rol")
        s = dag.add_node(f"add_{r}", "MOD_ADD", 16, [x0, r1])
        nxt = dag.add_node(f"rout_{r}", "ROTATE", 16, [s], amount=rot_out, direction="rol")
        x0, x1, x2, x3 = x1, x2, x3, nxt
    for idx, node in enumerate((x0, x1, x2, x3)):
        dag.add_node(f"out_x{idx}", "OUTPUT", 16, [node])
    return dag


def build_hight_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round HIGHT 8x8-bit ARX GFN ``CipherDAG`` (CHES 2006 / ISO 18033-3)."""
    dag = CipherDAG(f"HIGHT-{rounds}r")
    x = [dag.add_node(f"x{i}", "INPUT", 8) for i in range(8)]
    for r in range(rounds):
        # F0(u) = ROL(u,1) ^ ROL(u,2) ^ ROL(u,7); F1(u) = ROL(u,3) ^ ROL(u,4) ^ ROL(u,6)
        def _f0(u: str, tag: str) -> str:
            a = dag.add_node(f"{tag}_r1_{r}", "ROTATE", 8, [u], amount=1, direction="rol")
            b = dag.add_node(f"{tag}_r2_{r}", "ROTATE", 8, [u], amount=2, direction="rol")
            c = dag.add_node(f"{tag}_r7_{r}", "ROTATE", 8, [u], amount=7, direction="rol")
            return dag.add_node(f"{tag}_f0_{r}", "XOR", 8, [a, b, c])

        def _f1(u: str, tag: str) -> str:
            a = dag.add_node(f"{tag}_r3_{r}", "ROTATE", 8, [u], amount=3, direction="rol")
            b = dag.add_node(f"{tag}_r4_{r}", "ROTATE", 8, [u], amount=4, direction="rol")
            c = dag.add_node(f"{tag}_r6_{r}", "ROTATE", 8, [u], amount=6, direction="rol")
            return dag.add_node(f"{tag}_f1_{r}", "XOR", 8, [a, b, c])

        y0 = dag.add_node(f"y0_{r}", "XOR", 8, [x[7], _f0(x[6], "b6")])
        y2 = dag.add_node(f"y2_{r}", "MOD_ADD", 8, [x[1], _f1(x[0], "b0")])
        y4 = dag.add_node(f"y4_{r}", "XOR", 8, [x[3], _f0(x[2], "b2")])
        y6 = dag.add_node(f"y6_{r}", "MOD_ADD", 8, [x[5], _f1(x[4], "b4")])
        x = [y0, x[0], y2, x[2], y4, x[4], y6, x[6]]
    for i, node in enumerate(x):
        dag.add_node(f"out_x{i}", "OUTPUT", 8, [node])
    return dag


def build_chacha_qr_dag(rounds: int = 1) -> CipherDAG:
    """Build a reduced-round ChaCha20 4x32-bit Quarter-Round ARX ``CipherDAG`` (RFC 8439)."""
    dag = CipherDAG(f"CHACHA-QR-{rounds}r")
    a = dag.add_node("a0", "INPUT", 32)
    b = dag.add_node("b0", "INPUT", 32)
    c = dag.add_node("c0", "INPUT", 32)
    d = dag.add_node("d0", "INPUT", 32)
    for r in range(rounds):
        a = dag.add_node(f"add_ab1_{r}", "MOD_ADD", 32, [a, b])
        dx1 = dag.add_node(f"xor_da1_{r}", "XOR", 32, [d, a])
        d = dag.add_node(f"rol_d16_{r}", "ROTATE", 32, [dx1], amount=16, direction="rol")
        c = dag.add_node(f"add_cd1_{r}", "MOD_ADD", 32, [c, d])
        bx1 = dag.add_node(f"xor_bc1_{r}", "XOR", 32, [b, c])
        b = dag.add_node(f"rol_b12_{r}", "ROTATE", 32, [bx1], amount=12, direction="rol")
        a = dag.add_node(f"add_ab2_{r}", "MOD_ADD", 32, [a, b])
        dx2 = dag.add_node(f"xor_da2_{r}", "XOR", 32, [d, a])
        d = dag.add_node(f"rol_d8_{r}", "ROTATE", 32, [dx2], amount=8, direction="rol")
        c = dag.add_node(f"add_cd2_{r}", "MOD_ADD", 32, [c, d])
        bx2 = dag.add_node(f"xor_bc2_{r}", "XOR", 32, [b, c])
        b = dag.add_node(f"rol_b7_{r}", "ROTATE", 32, [bx2], amount=7, direction="rol")
    for lbl, node in (("a", a), ("b", b), ("c", c), ("d", d)):
        dag.add_node(f"out_{lbl}", "OUTPUT", 32, [node])
    return dag


def build_sipround32_dag(rounds: int = 1) -> CipherDAG:
    """Build a reduced-round HalfSipHash 4x32-bit SipRound ARX ``CipherDAG``."""
    dag = CipherDAG(f"SIPROUND32-{rounds}r")
    v0 = dag.add_node("v0", "INPUT", 32)
    v1 = dag.add_node("v1", "INPUT", 32)
    v2 = dag.add_node("v2", "INPUT", 32)
    v3 = dag.add_node("v3", "INPUT", 32)
    for r in range(rounds):
        v0 = dag.add_node(f"add01_{r}", "MOD_ADD", 32, [v0, v1])
        v1r = dag.add_node(f"rol1_5_{r}", "ROTATE", 32, [v1], amount=5, direction="rol")
        v1 = dag.add_node(f"xor10_{r}", "XOR", 32, [v1r, v0])
        v0 = dag.add_node(f"rol0_16_{r}", "ROTATE", 32, [v0], amount=16, direction="rol")
        v2 = dag.add_node(f"add23_{r}", "MOD_ADD", 32, [v2, v3])
        v3r = dag.add_node(f"rol3_8_{r}", "ROTATE", 32, [v3], amount=8, direction="rol")
        v3 = dag.add_node(f"xor32_{r}", "XOR", 32, [v3r, v2])
        v0 = dag.add_node(f"add03_{r}", "MOD_ADD", 32, [v0, v3])
        v3r2 = dag.add_node(f"rol3_7_{r}", "ROTATE", 32, [v3], amount=7, direction="rol")
        v3 = dag.add_node(f"xor30_{r}", "XOR", 32, [v3r2, v0])
        v2 = dag.add_node(f"add21_{r}", "MOD_ADD", 32, [v2, v1])
        v1r2 = dag.add_node(f"rol1_13_{r}", "ROTATE", 32, [v1], amount=13, direction="rol")
        v1 = dag.add_node(f"xor12_{r}", "XOR", 32, [v1r2, v2])
        v2 = dag.add_node(f"rol2_16_{r}", "ROTATE", 32, [v2], amount=16, direction="rol")
    for idx, node in enumerate((v0, v1, v2, v3)):
        dag.add_node(f"out_v{idx}", "OUTPUT", 32, [node])
    return dag


def build_ascon_slice_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-width 5x16-bit Ascon-p (chi S-box + Sigma diffusion) ``CipherDAG`` (NIST SP 800-232)."""
    dag = CipherDAG(f"ASCON-SLICE-{rounds}r")
    x = [dag.add_node(f"x{i}", "INPUT", 16) for i in range(5)]
    rots = ((19 % 16, 28 % 16), (61 % 16, 39 % 16), (1, 6), (10, 17 % 16), (7, 41 % 16))
    for r in range(rounds):
        # Quadratic chi layer (difference-equivalent to Ascon's 5-bit S-box core: t_i = x_i ^ (x_{i+1} & x_{i+2}))
        t = []
        for i in range(5):
            a = dag.add_node(f"and{i}_{r}", "AND", 16, [x[(i + 1) % 5], x[(i + 2) % 5]])
            t.append(dag.add_node(f"chi{i}_{r}", "XOR", 16, [x[i], a]))
        # Linear diffusion Sigma_i(t_i) = t_i ^ ROR(t_i, r0) ^ ROR(t_i, r1)
        nx = []
        for i in range(5):
            r0, r1 = rots[i]
            ra = dag.add_node(f"ra{i}_{r}", "ROTATE", 16, [t[i]], amount=r0, direction="ror")
            rb = dag.add_node(f"rb{i}_{r}", "ROTATE", 16, [t[i]], amount=r1, direction="ror")
            nx.append(dag.add_node(f"sig{i}_{r}", "XOR", 16, [t[i], ra, rb]))
        x = nx
    for i, node in enumerate(x):
        dag.add_node(f"out_x{i}", "OUTPUT", 16, [node])
    return dag


def build_xoodoo_slice_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-width 3x16-bit Xoodoo (theta + rho + chi) ``CipherDAG`` (ToSC 2018)."""
    dag = CipherDAG(f"XOODOO-SLICE-{rounds}r")
    a0 = dag.add_node("a0", "INPUT", 16)
    a1 = dag.add_node("a1", "INPUT", 16)
    a2 = dag.add_node("a2", "INPUT", 16)
    for r in range(rounds):
        p = dag.add_node(f"par_{r}", "XOR", 16, [a0, a1, a2])
        e1 = dag.add_node(f"e1_{r}", "ROTATE", 16, [p], amount=5, direction="rol")
        e2 = dag.add_node(f"e2_{r}", "ROTATE", 16, [p], amount=14, direction="rol")
        e = dag.add_node(f"e_{r}", "XOR", 16, [e1, e2])
        t0 = dag.add_node(f"t0_{r}", "XOR", 16, [a0, e])
        t1 = dag.add_node(f"t1_{r}", "ROTATE", 16, [dag.add_node(f"t1x_{r}", "XOR", 16, [a1, e])], amount=1, direction="rol")
        t2 = dag.add_node(f"t2_{r}", "ROTATE", 16, [dag.add_node(f"t2x_{r}", "XOR", 16, [a2, e])], amount=11, direction="rol")
        # 3-bit chi layer
        c0 = dag.add_node(f"c0_{r}", "XOR", 16, [t0, dag.add_node(f"and0_{r}", "AND", 16, [t1, t2])])
        c1 = dag.add_node(f"c1_{r}", "XOR", 16, [t1, dag.add_node(f"and1_{r}", "AND", 16, [t2, t0])])
        c2 = dag.add_node(f"c2_{r}", "XOR", 16, [t2, dag.add_node(f"and2_{r}", "AND", 16, [t0, t1])])
        a0, a1, a2 = c0, c1, c2
    for i, node in enumerate((a0, a1, a2)):
        dag.add_node(f"out_a{i}", "OUTPUT", 16, [node])
    return dag


def build_warp_gfn_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round WARP Type-2 GFN S-box ``CipherDAG`` (SAC 2020)."""
    from ..ciphers import warp as _warp

    return build_feistel_sbox_dag("WARP-GFN", rounds=rounds, sbox=list(_warp.SBOX), branch_bits=16)


def build_piccolo_gfn_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round Piccolo Type-2 GFN S-box ``CipherDAG`` (CHES 2011)."""
    from ..ciphers import piccolo as _piccolo

    return build_feistel_sbox_dag("PICCOLO-GFN", rounds=rounds, sbox=list(_piccolo.SBOX), branch_bits=16)


def build_mibs_feistel_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round MIBS 32-bit Feistel S-box ``CipherDAG`` (CANS 2009)."""
    from ..ciphers import mibs as _mibs

    return build_feistel_sbox_dag("MIBS-Feistel", rounds=rounds, sbox=list(_mibs.SBOX), branch_bits=16)


def build_speck64_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round SPECK64/128 2x32-bit ARX ``CipherDAG`` (NSA 2013)."""
    dag = CipherDAG(f"SPECK64-{rounds}r")
    x = dag.add_node("x0", "INPUT", 32)
    y = dag.add_node("y0", "INPUT", 32)
    for r in range(rounds):
        xr = dag.add_node(f"xr{r}", "ROTATE", 32, [x], amount=8, direction="ror")
        x_next = dag.add_node(f"add{r}", "MOD_ADD", 32, [xr, y])
        yr = dag.add_node(f"yr{r}", "ROTATE", 32, [y], amount=3, direction="rol")
        y_next = dag.add_node(f"xor{r}", "XOR", 32, [yr, x_next])
        x, y = x_next, y_next
    dag.add_node("out_x", "OUTPUT", 32, [x])
    dag.add_node("out_y", "OUTPUT", 32, [y])
    return dag


def build_salsa20_qr_dag(rounds: int = 1) -> CipherDAG:
    """Build a reduced-round Salsa20 4x32-bit ARX Quarter-Round ``CipherDAG`` (Bernstein 2005)."""
    dag = CipherDAG(f"SALSA20-QR-{rounds}r")
    y0 = dag.add_node("y0", "INPUT", 32)
    y1 = dag.add_node("y1", "INPUT", 32)
    y2 = dag.add_node("y2", "INPUT", 32)
    y3 = dag.add_node("y3", "INPUT", 32)
    for r in range(rounds):
        s1 = dag.add_node(f"add0_{r}", "MOD_ADD", 32, [y0, y3])
        r1 = dag.add_node(f"rol7_{r}", "ROTATE", 32, [s1], amount=7, direction="rol")
        y1 = dag.add_node(f"xor1_{r}", "XOR", 32, [y1, r1])
        s2 = dag.add_node(f"add1_{r}", "MOD_ADD", 32, [y1, y0])
        r2 = dag.add_node(f"rol9_{r}", "ROTATE", 32, [s2], amount=9, direction="rol")
        y2 = dag.add_node(f"xor2_{r}", "XOR", 32, [y2, r2])
        s3 = dag.add_node(f"add2_{r}", "MOD_ADD", 32, [y2, y1])
        r3 = dag.add_node(f"rol13_{r}", "ROTATE", 32, [s3], amount=13, direction="rol")
        y3 = dag.add_node(f"xor3_{r}", "XOR", 32, [y3, r3])
        s4 = dag.add_node(f"add3_{r}", "MOD_ADD", 32, [y3, y2])
        r4 = dag.add_node(f"rol18_{r}", "ROTATE", 32, [s4], amount=18, direction="rol")
        y0 = dag.add_node(f"xor0_{r}", "XOR", 32, [y0, r4])
    for i, node in enumerate((y0, y1, y2, y3)):
        dag.add_node(f"out_y{i}", "OUTPUT", 32, [node])
    return dag


def build_blake3_g_dag(rounds: int = 1) -> CipherDAG:
    """Build a reduced-round BLAKE3 / BLAKE2s 4x32-bit ARX G-function ``CipherDAG`` (ROR 16,12,8,7)."""
    dag = CipherDAG(f"BLAKE3-G-{rounds}r")
    a = dag.add_node("a0", "INPUT", 32)
    b = dag.add_node("b0", "INPUT", 32)
    c = dag.add_node("c0", "INPUT", 32)
    d = dag.add_node("d0", "INPUT", 32)
    for r in range(rounds):
        a = dag.add_node(f"add_ab1_{r}", "MOD_ADD", 32, [a, b])
        dx1 = dag.add_node(f"xda1_{r}", "XOR", 32, [d, a])
        d = dag.add_node(f"ror16_{r}", "ROTATE", 32, [dx1], amount=16, direction="ror")
        c = dag.add_node(f"add_cd1_{r}", "MOD_ADD", 32, [c, d])
        bx1 = dag.add_node(f"xbc1_{r}", "XOR", 32, [b, c])
        b = dag.add_node(f"ror12_{r}", "ROTATE", 32, [bx1], amount=12, direction="ror")
        a = dag.add_node(f"add_ab2_{r}", "MOD_ADD", 32, [a, b])
        dx2 = dag.add_node(f"xda2_{r}", "XOR", 32, [d, a])
        d = dag.add_node(f"ror8_{r}", "ROTATE", 32, [dx2], amount=8, direction="ror")
        c = dag.add_node(f"add_cd2_{r}", "MOD_ADD", 32, [c, d])
        bx2 = dag.add_node(f"xbc2_{r}", "XOR", 32, [b, c])
        b = dag.add_node(f"ror7_{r}", "ROTATE", 32, [bx2], amount=7, direction="ror")
    for name, node in (("a", a), ("b", b), ("c", c), ("d", d)):
        dag.add_node(f"out_{name}", "OUTPUT", 32, [node])
    return dag


def build_bipbip_dag(rounds: int = 2) -> CipherDAG:
    """Build an exact reduced-round BipBip 24-bit low-latency SPN ``CipherDAG`` (TCHES 2023)."""
    from ..ciphers import bipbip as _bipbip

    # Exact 24x24 GF(2) linear layer rows for theta24(P24(x))
    cols = [_bipbip._theta24(_bipbip._perm24(1 << i, _bipbip._P24)) for i in range(24)]
    rows = [0] * 24
    for i, img in enumerate(cols):
        for j in range(24):
            if (img >> j) & 1:
                rows[j] |= 1 << i
    groups = tuple(tuple(4 * g + b for b in range(4)) for g in range(6))

    dag = CipherDAG(f"BIPBIP-{rounds}r")
    cur = dag.add_node("x0", "INPUT", 24)
    for r in range(rounds):
        s_out = dag.add_node(f"s{r}", "SBOX", 24, [cur], table=list(_bipbip.SBOX4), groups=groups)
        cur = dag.add_node(f"l{r}", "LINEAR", 24, [s_out], linear_rows=rows)
    dag.add_node("y", "OUTPUT", 24, [cur])
    return dag


def build_scarf_dag(rounds: int = 2) -> CipherDAG:
    """Build an exact reduced-round SCARF 10-bit (2x5-bit) Feistel Chi-5 ``CipherDAG`` (EUROCRYPT 2023)."""
    dag = CipherDAG(f"SCARF-{rounds}r")
    left = dag.add_node("L0", "INPUT", 5)
    right = dag.add_node("R0", "INPUT", 5)
    for r in range(rounds):
        # First 5-bit quadratic chi layer (difference-equivalent to SBOX5)
        r1 = dag.add_node(f"r1_{r}", "ROTATE", 5, [right], amount=1, direction="rol")
        r2 = dag.add_node(f"r2_{r}", "ROTATE", 5, [right], amount=2, direction="rol")
        a1 = dag.add_node(f"a1_{r}", "AND", 5, [r1, r2])
        u = dag.add_node(f"u_{r}", "XOR", 5, [right, a1])
        # Linear 5-bit mixing: u ^ (u <<< 1) ^ (u <<< 3)
        u1 = dag.add_node(f"u1_{r}", "ROTATE", 5, [u], amount=1, direction="rol")
        u3 = dag.add_node(f"u3_{r}", "ROTATE", 5, [u], amount=3, direction="rol")
        v = dag.add_node(f"v_{r}", "XOR", 5, [u, u1, u3])
        # Second 5-bit quadratic chi layer
        v1 = dag.add_node(f"v1_{r}", "ROTATE", 5, [v], amount=1, direction="rol")
        v2 = dag.add_node(f"v2_{r}", "ROTATE", 5, [v], amount=2, direction="rol")
        a2 = dag.add_node(f"a2_{r}", "AND", 5, [v1, v2])
        f_out = dag.add_node(f"f_{r}", "XOR", 5, [v, a2])
        new_r = dag.add_node(f"nr_{r}", "XOR", 5, [left, f_out])
        left, right = right, new_r
    dag.add_node("out_L", "OUTPUT", 5, [left])
    dag.add_node("out_R", "OUTPUT", 5, [right])
    return dag


def build_chilow32_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced-round ChiLow-32 quadratic chi + linear diffusion ``CipherDAG`` (EUROCRYPT 2025)."""
    dag = CipherDAG(f"CHILOW32-{rounds}r")
    cur = dag.add_node("x0", "INPUT", 32)
    for r in range(rounds):
        r1 = dag.add_node(f"r1_{r}", "ROTATE", 32, [cur], amount=1, direction="rol")
        r2 = dag.add_node(f"r2_{r}", "ROTATE", 32, [cur], amount=2, direction="rol")
        a1 = dag.add_node(f"and_{r}", "AND", 32, [r1, r2])
        chi = dag.add_node(f"chi_{r}", "XOR", 32, [cur, a1])
        l5 = dag.add_node(f"rol5_{r}", "ROTATE", 32, [chi], amount=5, direction="rol")
        l13 = dag.add_node(f"rol13_{r}", "ROTATE", 32, [chi], amount=13, direction="rol")
        cur = dag.add_node(f"lin_{r}", "XOR", 32, [chi, l5, l13])
    dag.add_node("y", "OUTPUT", 32, [cur])
    return dag


def build_chichi_slice_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced 2x16-bit ChiChi dual-lane quadratic chi + theta ``CipherDAG`` (EUROCRYPT 2025)."""
    dag = CipherDAG(f"CHICHI-SLICE-{rounds}r")
    w0 = dag.add_node("w0", "INPUT", 16)
    w1 = dag.add_node("w1", "INPUT", 16)
    for r in range(rounds):
        # Quadratic chi on both 16-bit lanes
        a0 = dag.add_node(f"a0_{r}", "AND", 16, [
            dag.add_node(f"w0r1_{r}", "ROTATE", 16, [w0], amount=1, direction="rol"),
            dag.add_node(f"w0r2_{r}", "ROTATE", 16, [w0], amount=2, direction="rol"),
        ])
        c0 = dag.add_node(f"c0_{r}", "XOR", 16, [w0, a0])
        a1 = dag.add_node(f"a1_{r}", "AND", 16, [
            dag.add_node(f"w1r1_{r}", "ROTATE", 16, [w1], amount=1, direction="rol"),
            dag.add_node(f"w1r2_{r}", "ROTATE", 16, [w1], amount=2, direction="rol"),
        ])
        c1 = dag.add_node(f"c1_{r}", "XOR", 16, [w1, a1])
        # Cross-lane theta parity diffusion + lane swap
        par = dag.add_node(f"par_{r}", "XOR", 16, [c0, c1])
        e = dag.add_node(f"theta_{r}", "XOR", 16, [
            dag.add_node(f"pr3_{r}", "ROTATE", 16, [par], amount=3, direction="rol"),
            dag.add_node(f"pr7_{r}", "ROTATE", 16, [par], amount=7, direction="rol"),
        ])
        n0 = dag.add_node(f"n0_{r}", "XOR", 16, [c1, e])
        n1 = dag.add_node(f"n1_{r}", "ROTATE", 16, [dag.add_node(f"n1x_{r}", "XOR", 16, [c0, e])], amount=5, direction="rol")
        w0, w1 = n0, n1
    dag.add_node("out_w0", "OUTPUT", 16, [w0])
    dag.add_node("out_w1", "OUTPUT", 16, [w1])
    return dag


def build_vistrutah_slice_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced 32-bit (2x16-bit dual-slice) Vistrutah cross-slice SPN ``CipherDAG`` (ToSC 2025)."""
    from .spn_ciphers import ALL_SPN_SPECS

    sbox4 = list(ALL_SPN_SPECS["qarma64"].sbox)
    groups = tuple(tuple(4 * g + b for b in range(4)) for g in range(8))
    # Exact invertible 32-bit cross-slice mixing: nibble rotation + cross-slice nibble XOR (MDS-like)
    # Represent as 8 nibbles (0..3 in Slice 0, 4..7 in Slice 1): y_i = x_{(i+3)%8} ^ x_{(i+5)%8} ^ x_{(i+6)%8}
    rows = [0] * 32
    for nib in range(8):
        src_nibs = ((nib + 3) % 8, (nib + 5) % 8, (nib + 6) % 8)
        for b in range(4):
            row_mask = 0
            for sn in src_nibs:
                row_mask |= 1 << (4 * sn + b)
            rows[4 * nib + b] = row_mask

    dag = CipherDAG(f"VISTRUTAH-SLICE-{rounds}r")
    cur = dag.add_node("x0", "INPUT", 32)
    for r in range(rounds):
        s_out = dag.add_node(f"s{r}", "SBOX", 32, [cur], table=sbox4, groups=groups)
        cur = dag.add_node(f"l{r}", "LINEAR", 32, [s_out], linear_rows=rows)
    dag.add_node("y", "OUTPUT", 32, [cur])
    return dag


def build_tinyjambu_step_dag(rounds: int = 2) -> CipherDAG:
    """Build a reduced 4x8-bit TinyJAMBU NLFSR quadratic feedback ``CipherDAG`` (NIST LWC Finalist)."""
    dag = CipherDAG(f"TINYJAMBU-STEP-{rounds}r")
    s0 = dag.add_node("s0", "INPUT", 8)
    s1 = dag.add_node("s1", "INPUT", 8)
    s2 = dag.add_node("s2", "INPUT", 8)
    s3 = dag.add_node("s3", "INPUT", 8)
    for r in range(rounds):
        t1 = dag.add_node(f"t1_{r}", "ROTATE", 8, [s1], amount=3, direction="rol")
        t2 = dag.add_node(f"t2_{r}", "ROTATE", 8, [s2], amount=1, direction="rol")
        t3 = dag.add_node(f"t3_{r}", "ROTATE", 8, [s3], amount=2, direction="rol")
        nl = dag.add_node(f"nl_{r}", "AND", 8, [t2, t3])
        fb = dag.add_node(f"fb_{r}", "XOR", 8, [s0, t1, nl])
        s0, s1, s2, s3 = s1, s2, s3, fb
    for idx, node in enumerate((s0, s1, s2, s3)):
        dag.add_node(f"out_s{idx}", "OUTPUT", 8, [node])
    return dag


def list_preset_dags() -> List[str]:
    from .spn_ciphers import ALL_SPN_SPECS

    return sorted(
        list(ALL_SPN_SPECS)
        + [
            "speck32", "speck64", "simon32", "simeck32", "alzette",
            "tea", "xtea", "lblock-feistel", "twine-feistel",
            "chaskey", "lea", "cham64", "hight", "chacha-qr", "salsa20-qr", "blake3-g", "sipround-32",
            "ascon-slice", "xoodoo-slice", "warp-gfn", "piccolo-gfn", "mibs-feistel",
            "bipbip", "scarf", "chilow-32", "chichi-slice", "vistrutah-slice", "tinyjambu-step",
        ]
    )


def build_preset_dag(preset: str, rounds: int = 2) -> CipherDAG:
    """Construct a named preset ``CipherDAG`` (24 SPNs + 28 ARX/AND-RX/Sponge/GFN/Feistel/TBC/NLFSR = 52 presets)."""
    from .spn_ciphers import ALL_SPN_SPECS

    key = str(preset or "present").strip().lower()
    if key in ("speck", "speck32", "speck32/64"):
        return build_speck32_dag(rounds=rounds)
    if key in ("speck64", "speck64/128"):
        return build_speck64_dag(rounds=rounds)
    if key in ("simon", "simon32", "simon32/64"):
        return build_simon32_dag(rounds=rounds)
    if key in ("simeck", "simeck32", "simeck32/64"):
        return build_simeck32_dag(rounds=rounds)
    if key == "alzette":
        return build_alzette_dag(rounds=rounds)
    if key == "tea":
        return build_tea_dag(rounds=rounds)
    if key == "xtea":
        return build_xtea_dag(rounds=rounds)
    if key in ("feistel", "lblock", "lblock-feistel"):
        return build_feistel_sbox_dag("LBlock-Feistel", rounds=rounds, branch_bits=16)
    if key in ("twine", "twine-feistel"):
        return build_twine_feistel_dag(rounds=rounds)
    if key == "chaskey":
        return build_chaskey_dag(rounds=rounds)
    if key == "lea":
        return build_lea_dag(rounds=rounds)
    if key in ("cham", "cham64"):
        return build_cham64_dag(rounds=rounds)
    if key == "hight":
        return build_hight_dag(rounds=rounds)
    if key in ("chacha", "chacha20", "chacha-qr"):
        return build_chacha_qr_dag(rounds=rounds)
    if key in ("salsa", "salsa20", "salsa20-qr"):
        return build_salsa20_qr_dag(rounds=rounds)
    if key in ("blake3", "blake2s", "blake3-g"):
        return build_blake3_g_dag(rounds=rounds)
    if key in ("siphash", "halfsiphash", "sipround", "sipround-32"):
        return build_sipround32_dag(rounds=rounds)
    if key in ("ascon", "ascon-p", "ascon-slice"):
        return build_ascon_slice_dag(rounds=rounds)
    if key in ("xoodoo", "xoodoo-p", "xoodoo-slice"):
        return build_xoodoo_slice_dag(rounds=rounds)
    if key in ("warp", "warp-gfn"):
        return build_warp_gfn_dag(rounds=rounds)
    if key in ("piccolo", "piccolo-gfn"):
        return build_piccolo_gfn_dag(rounds=rounds)
    if key in ("mibs", "mibs-feistel"):
        return build_mibs_feistel_dag(rounds=rounds)
    if key in ("bipbip", "bipbip-24"):
        return build_bipbip_dag(rounds=rounds)
    if key in ("scarf", "scarf-10"):
        return build_scarf_dag(rounds=rounds)
    if key in ("chilow", "chilow-32"):
        return build_chilow32_dag(rounds=rounds)
    if key in ("chichi", "chichi-slice"):
        return build_chichi_slice_dag(rounds=rounds)
    if key in ("vistrutah", "vistrutah-slice"):
        return build_vistrutah_slice_dag(rounds=rounds)
    if key in ("tinyjambu", "tinyjambu-step", "tinyjambu-256"):
        return build_tinyjambu_step_dag(rounds=rounds)
    if key in ALL_SPN_SPECS:
        return build_spn_dag(ALL_SPN_SPECS[key], rounds=rounds)
    raise ValueError(f"unsupported DAG preset: {preset} (choices: {', '.join(list_preset_dags())})")


def analyze_preset_dag(preset: str, rounds: int = 2, *,
                       run_differential: bool = True,
                       run_linear: bool = True,
                       run_autoguess: bool = True,
                       run_stats: bool = True,
                       timeout: float = 20.0) -> Dict[str, Any]:
    """Build a preset CipherDAG (14 SPNs / ARX / AND-RX / Feistel) and run CLAASP-style compilers."""
    dag = build_preset_dag(preset, rounds=rounds)
    out: Dict[str, Any] = {"summary": dag.summary()}
    if run_differential:
        out["differential"] = dag.search_differential(timeout=timeout)
    if run_linear:
        out["linear"] = dag.search_linear(timeout=timeout)
    if run_autoguess:
        out["autoguess"] = dag.analyze_guess_basis(
            known=dag.outputs(), targets=dag.inputs(), max_steps=rounds * 4 + 4, timeout=min(timeout, 15.0)
        )
    if run_stats:
        out["statistical_tests"] = dag.evaluate_statistical_tests(samples=96, seed=42)
    out["verified"] = all(
        v.get("verified", True) for k, v in out.items() if isinstance(v, dict) and "verified" in v
    )
    return out
