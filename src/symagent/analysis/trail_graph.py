"""Cryptagraph-inspired layered trail graph and linear-hull clustering.

A trail set produced by CP-SAT enumeration is interpreted as a layered DAG:
each layer is a round boundary, nodes are state masks, and edges are local
round transitions annotated with log2 |correlation| and sign.  The module

* builds the DAG (merging shared intermediate mask states),
* runs a k-best path search over the DAG (allowing recombined mask paths that
  were not individually enumerated), and
* clusters trails by intermediate state mask to expose dominant trail
  clusters and hull lower-bound gaps.

This is a lower-bound analysis over the enumerated/recombined trail set; it
is not a complete linear hull and does not cover trails outside the graph.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


def _round_local(entry: Dict[str, Any]) -> Tuple[float, int, int]:
    """Return (log2|corr|, sign, active_sboxes) for one SPN round entry."""
    log2_abs = 0.0
    sign = 1
    active = 0
    sboxes = entry.get("sboxes") or []
    if sboxes:
        for sbox in sboxes:
            din = int(sbox.get("din", 0))
            dout = int(sbox.get("dout", 0))
            lat = sbox.get("lat")
            if lat is None:
                # Fall back to the signed LAT table for PRESENT/GIFT 4-bit S-boxes.
                from .present_linear import LAT as _PRESENT_LAT
                from .gift_linear import LAT as _GIFT_LAT
                lat = _PRESENT_LAT[din][dout] if din < 16 and dout < 16 else 0
            lat = int(lat)
            if din:
                active += 1
            if lat == 0:
                continue
            log2_abs += math.log2(abs(lat) / 16.0)
            if lat < 0:
                sign = -sign
    return log2_abs, sign, active


def normalize_linear_trails(trails: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalize PRESENT/GIFT linear trail records into graph trails."""
    normalized: List[Dict[str, Any]] = []
    for idx, item in enumerate(trails):
        entries = item.get("trail") or []
        if not entries:
            continue
        states = [str(entries[0].get("input_mask", item.get("input_mask", "")))]
        edges = []
        total_log2 = 0.0
        total_sign = 1
        active = 0
        for r, entry in enumerate(entries):
            nxt = str(entry.get("after_p", ""))
            if not nxt:
                # Some schemas store the next input mask directly.
                nxt = str(entry.get("output_mask", ""))
            log2_abs, sign, act = _round_local(entry)
            if r == len(entries) - 1 and item.get("output_mask"):
                # Final round output boundary is the reported output mask.
                out_val = str(item.get("output_mask"))
                if out_val:
                    nxt = out_val
            states.append(nxt)
            edges.append({
                "layer": r,
                "src": states[r],
                "dst": states[r + 1],
                "weight": round(log2_abs, 6),
                "sign": sign,
                "active_sboxes": act,
            })
            total_log2 += log2_abs
            if sign < 0:
                total_sign = -total_sign
            active += act
        # Prefer the verified per-trail values when present.
        if item.get("correlation_log2") is not None:
            total_log2 = float(item["correlation_log2"])
        if item.get("correlation_sign") is not None:
            total_sign = int(item["correlation_sign"])
        normalized.append({
            "index": idx,
            "rounds": len(entries),
            "input_mask": states[0],
            "output_mask": states[-1],
            "states": states,
            "edges": edges,
            "correlation_log2": round(total_log2, 6),
            "correlation_sign": total_sign,
            "active_sboxes": active,
        })
    return normalized


class TrailGraph:
    """Layered multigraph of mask states and local round transitions."""

    def __init__(self, layers: int):
        self.layers = int(layers)
        self.edges: List[Dict[str, Any]] = []
        self._edge_keys: Dict[Tuple[Any, ...], int] = {}
        self._outgoing: Dict[Tuple[int, str], List[int]] = defaultdict(list)
        self.nodes: Dict[int, set] = defaultdict(set)
        self.trail_count = 0

    def add_trail(self, trail: Dict[str, Any]) -> None:
        states = trail["states"]
        if len(states) != self.layers + 1:
            raise ValueError("trail state count does not match graph layers")
        self.trail_count += 1
        for layer, key in enumerate(states):
            self.nodes[layer].add(str(key))
        for edge in trail["edges"]:
            layer = int(edge["layer"])
            src = str(edge["src"])
            dst = str(edge["dst"])
            dedupe = (layer, src, dst, round(float(edge["weight"]), 6), int(edge["sign"]))
            existing = self._edge_keys.get(dedupe)
            if existing is not None:
                self.edges[existing]["trail_refs"].append(trail.get("index"))
                continue
            idx = len(self.edges)
            record = {
                "id": idx,
                "layer": layer,
                "src": src,
                "dst": dst,
                "weight": round(float(edge["weight"]), 6),
                "sign": int(edge["sign"]),
                "active_sboxes": int(edge.get("active_sboxes", 0)),
                "trail_refs": [trail.get("index")],
            }
            self.edges.append(record)
            self._edge_keys[dedupe] = idx
            self._outgoing[(layer, src)].append(idx)

    def incoming_edges(self, layer: int, dst: str) -> List[Dict[str, Any]]:
        return [
            e for e in self.edges
            if e["layer"] == layer - 1 and e["dst"] == dst
        ]

    def top_paths(self, k: int = 8) -> List[Dict[str, Any]]:
        """K-best signed paths through the layered DAG (dynamic programming)."""
        if self.layers < 1 or not self.edges:
            return []
        # paths[(layer,node)] = list of best path records ending at node.
        paths: Dict[Tuple[int, str], List[Dict[str, Any]]] = {}
        for node in self.nodes.get(0, set()):
            paths[(0, node)] = [{
                "score": 0.0, "sign": 1, "nodes": [node],
                "edges": [], "active_sboxes": 0,
            }]
        for layer in range(self.layers):
            layer_edges = [e for e in self.edges if e["layer"] == layer]
            next_best: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for edge in layer_edges:
                sources = paths.get((layer, edge["src"]), [])
                for path in sources:
                    cand = {
                        "score": round(path["score"] + edge["weight"], 6),
                        "sign": path["sign"] * edge["sign"],
                        "nodes": path["nodes"] + [edge["dst"]],
                        "edges": path["edges"] + [edge["id"]],
                        "active_sboxes": path["active_sboxes"] + edge["active_sboxes"],
                    }
                    next_best[edge["dst"]].append(cand)
            for node, cands in next_best.items():
                cands.sort(key=lambda p: p["score"], reverse=True)
                paths[(layer + 1, node)] = cands[: max(1, int(k))]
        finals: List[Dict[str, Any]] = []
        for (layer, node), cands in paths.items():
            if layer == self.layers:
                finals.extend(cands)
        finals.sort(key=lambda p: p["score"], reverse=True)
        # Deduplicate identical node sequences + sign + score (parallel paths
        # from the same mask sequence are already merged edge-wise).
        seen = set()
        out: List[Dict[str, Any]] = []
        for path in finals:
            key = (tuple(path["nodes"]), tuple(path["edges"]))
            if key in seen:
                continue
            seen.add(key)
            out.append(path)
            if len(out) >= max(1, int(k)):
                break
        return out

    def cluster_by_layer(self, layer: int) -> List[Dict[str, Any]]:
        """Cluster normalized trails by their mask state at ``layer``."""
        grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for trail in self._trails:
            states = trail["states"]
            idx = min(max(int(layer), 0), len(states) - 1)
            grouped[str(states[idx])].append(trail)
        clusters = []
        for state, items in grouped.items():
            signed = sum(int(t["correlation_sign"]) * (2.0 ** float(t["correlation_log2"])) for t in items)
            sq = sum(2.0 ** (2.0 * float(t["correlation_log2"])) for t in items)
            best = max(float(t["correlation_log2"]) for t in items)
            clusters.append({
                "state": state,
                "trail_count": len(items),
                "best_correlation_log2": round(best, 6),
                "log2_sum_squares": round(math.log2(sq), 6) if sq > 0 else None,
                "log2_signed_sum": round(math.log2(abs(signed)), 6) if signed else None,
                "signed_sum_sign": 1 if signed >= 0 else -1,
            })
        clusters.sort(key=lambda c: (-c["trail_count"], -c["best_correlation_log2"]))
        return clusters

    def analyze(self) -> Dict[str, Any]:
        return {
            "layers": self.layers,
            "node_count": sum(len(v) for v in self.nodes.values()),
            "edge_count": len(self.edges),
            "nodes_per_layer": {str(k): len(v) for k, v in sorted(self.nodes.items())},
            "trail_count": self.trail_count,
            "edges": [
                {
                    "id": e["id"], "layer": e["layer"], "src": e["src"], "dst": e["dst"],
                    "weight": e["weight"], "sign": e["sign"],
                    "active_sboxes": e["active_sboxes"],
                    "trail_refs": e["trail_refs"],
                }
                for e in self.edges
            ],
        }


def _cluster_metrics(trails: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    if not trails:
        return {}
    logs = [float(t["correlation_log2"]) for t in trails]
    signs = [int(t["correlation_sign"]) for t in trails]
    signed = sum(s * (2.0 ** l) for l, s in zip(logs, signs))
    sq = sum(2.0 ** (2.0 * l) for l in logs)
    best = max(logs)
    return {
        "trail_count": len(trails),
        "best_correlation_log2": round(best, 6),
        "log2_sum_squares": round(math.log2(sq), 6) if sq > 0 else None,
        "log2_signed_sum": round(math.log2(abs(signed)), 6) if signed else None,
        "signed_sum_sign": 1 if signed >= 0 else -1,
        "gap_sq_vs_best": round(math.log2(sq) - 2.0 * best, 6) if sq > 0 else None,
    }


def build_graph(trails: Sequence[Dict[str, Any]], rounds: Optional[int] = None) -> TrailGraph:
    normalized = normalize_linear_trails(trails)
    if not normalized:
        raise ValueError("no linear trails with per-round states to build a graph")
    layers = int(rounds) if rounds is not None else len(normalized[0]["states"]) - 1
    graph = TrailGraph(layers)
    for trail in normalized:
        if len(trail["states"]) != layers + 1:
            # Trails with different lengths cannot be mixed in one graph.
            continue
        graph.add_trail(trail)
    graph._trails = [t for t in normalized if len(t["states"]) == layers + 1]
    return graph


def analyze_trails(
    trails: Sequence[Dict[str, Any]],
    *,
    cipher: str = "",
    rounds: Optional[int] = None,
    k_paths: int = 8,
) -> Dict[str, Any]:
    normalized = normalize_linear_trails(trails)
    if not normalized:
        return {"ok": False, "message": "no trails"}
    actual_rounds = int(rounds) if rounds is not None else len(normalized[0]["states"]) - 1
    mixed = [t for t in normalized if len(t["states"]) == actual_rounds + 1]
    graph = TrailGraph(actual_rounds)
    for trail in mixed:
        graph.add_trail(trail)
    graph._trails = mixed
    metrics = _cluster_metrics(mixed)
    top_paths = graph.top_paths(k=k_paths)
    split_layer = max(1, actual_rounds // 2)
    clusters = graph.cluster_by_layer(split_layer)
    dominant = clusters[0] if clusters else None
    return {
        "ok": bool(mixed),
        "cipher": cipher,
        "method": "linear",
        "engine": "trail-graph",
        "kind": "hull-lower-bound",
        "rounds": actual_rounds,
        "trail_count": len(mixed),
        "analyzed_trails": len(mixed),
        **metrics,
        "best_correlation_log2": metrics.get("best_correlation_log2"),
        "probability_log2": metrics.get("best_correlation_log2"),
        "trails": mixed,
        "graph": graph.analyze(),
        "top_paths": top_paths,
        "cluster_layer": split_layer,
        "clusters": clusters[:20],
        "dominant_cluster": dominant,
        "dominant_cluster_share": round(
            (dominant["trail_count"] / len(mixed)), 6
        ) if dominant else None,
        "model_boundary": (
            "linear-hull lower bound over CP-SAT-enumerated/recombined trails for "
            "reduced rounds; not a full-cipher distinguisher"
        ),
        "note": (
            "cryptagraph-style layered mask-state graph over CP-SAT-enumerated trails; "
            "squared/signed sums are lower-bound hull estimates over enumerated/recombined "
            "paths, not a complete linear hull"
        ),
    }


def analyze(cipher: str, rounds: int, max_trails: int = 8,
            timeout: float = 60.0, workers: int = 8,
            same_weight: bool = False) -> Dict[str, Any]:
    """Enumerate linear trails with CP-SAT, then run graph clustering/search."""
    t0 = time.time()
    cipher = cipher.lower()
    if cipher == "present":
        from . import present_linear_hull as hull_mod
    elif cipher == "gift":
        from . import gift_linear_hull as hull_mod
    else:
        raise ValueError("trail-graph linear hull currently supports present and gift")
    base = hull_mod.estimate(
        rounds, max_trails=max_trails, timeout=timeout,
        workers=workers, same_weight=same_weight,
    )
    if not base.get("ok"):
        return {
            "ok": False, "cipher": cipher, "rounds": rounds,
            "message": base.get("message", "enumeration failed"),
            "base": base,
        }
    trails = base.get("trails") or []
    result = analyze_trails(
        trails, cipher=cipher, rounds=rounds,
        k_paths=max(4, int(max_trails) * 2),
    )
    result["seconds"] = round(time.time() - t0, 3)
    result["input_mask"] = base.get("input_mask")
    result["output_mask"] = base.get("output_mask")
    result["enumerated_trails"] = trails
    result["base_estimate"] = {
        "log2_sum_squares": base.get("log2_sum_squares"),
        "log2_signed_sum": base.get("log2_signed_sum"),
        "gap_sq_vs_best": base.get("gap_sq_vs_best"),
    }
    result["note"] = result.get("note", "") + f"; enumeration timeout={timeout}s"
    return result
