"""Typed knowledge graph over the SymAgent knowledge base.

The platform already stores four structured sub-libraries in SQLite.  This
module turns those tables (plus plans, experiments, hypotheses and capability
metadata) into an explicit graph so that:

- an LLM can retrieve a compact neighbourhood instead of a whole table dump;
- humans can see provenance: paper -> attack -> cipher -> experiment -> evidence;
- gap analysis can rank where the platform is behind the literature or missing
  standards/benchmarks.

Inspired by the dual-layer knowledge graph in DKG (ePrint 2026/2838) and the
typed cross-artifact provenance in MechCrypto (ePrint 2026/3050), but kept
deliberately lightweight: SQLite remains the source of truth, the graph is a
derived view that can be rebuilt at any time.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import yaml

from .config import KB_DIR
from .db import jload, query

# A probability/correlation field is only meaningful for differential-like
# distinguishers.  Requiring it on integral, cube, biclique or hash-collision
# records would manufacture missing data rather than measure it.
CIPHER_ALIASES = {
    "grain-128aead": ["Grain-128", "Grain"],
    "xoodoo": ["Xoodyak"],
    "alzette": ["SPARKLE"],
    "zuc": ["ZUC"],
    "midori": ["Midori", "Midori-64"],
}

PROBABILITY_ATTACK_TYPES = (
    "differential",
    "linear",
    "differential-linear",
    "boomerang",
    "rectangle",
    "truncated-differential",
    "improbable-differential",
    # "zero-correlation-linear" is deliberately absent: a zero-correlation
    # distinguisher is defined by correlation 0, so a probability value is
    # not meaningful.  Neural-differential attacks are likewise audited by
    # accuracy/advantage, not by a single differential probability.
    "differential-mitm",
)

NODE_TYPES = (
    "cipher",
    "variant",
    "component",
    "paper",
    "attack",
    "standard",
    "capability",
    "template",
    "experiment",
    "plan",
    "hypothesis",
    "evidence",
    "method_card",
    "category",
)

TEACHER_CATEGORIES = {
    "A": "A 差分及变体",
    "B": "B 线性/零相关",
    "C": "C 差分-线性",
    "D": "D 回旋镖/矩形",
    "E": "E 积分/可分性",
    "F": "F 代数/立方/流密码",
    "G": "G MitM/不变子空间/相关密钥",
    "H": "H Hash 模差分碰撞",
    "I": "I 回弹/Super-Sbox",
    "J": "J 原像/第二原像",
    "K": "K 设计理论",
}

EDGE_LABELS = {
    "has_variant": "有变体",
    "has_component": "含组件",
    "defined_by": "由标准定义",
    "has_attack": "有攻击记录",
    "reported_in": "出处论文",
    "supports": "平台能力",
    "implemented_by": "代码/工具",
    "targets": "目标算法",
    "tests": "检验假设",
    "produces": "产出实验",
    "supported_by": "证据",
    "mentions": "标题提及",
    "in_category": "属于方法类别",
    "related_method": "相关方法",
    "classified_as": "方法分类",
    "uses_method_card": "使用方法卡",
}

TYPE_LABELS = {
    "cipher": "算法",
    "variant": "变体",
    "component": "组件",
    "paper": "文献",
    "attack": "攻击",
    "standard": "标准",
    "capability": "能力",
    "template": "模板",
    "experiment": "实验",
    "plan": "计划",
    "hypothesis": "假设",
    "evidence": "证据",
    "method_card": "方法卡",
    "category": "方法类别",
}

# Order used when a focused subgraph has to be cut to max_nodes.
TYPE_PRIORITY = {
    "cipher": 0,
    "capability": 1,
    "method_card": 2,
    "category": 3,
    "attack": 4,
    "paper": 5,
    "standard": 6,
    "hypothesis": 7,
    "plan": 8,
    "experiment": 9,
    "template": 10,
    "component": 11,
    "variant": 12,
    "evidence": 13,
}


def _clean(value: Any, limit: int = 240) -> str:
    text = " ".join(str(value or "").split())
    return text[:limit]


def _nid(kind: str, *parts: Any) -> str:
    safe = [re.sub(r"[:|]+", "-", str(p or "")).strip() for p in parts]
    return ":".join([kind, *safe])


def _word_match(text: str, needle: str) -> bool:
    needle = needle.strip()
    if len(needle) < 3:
        return False
    if re.fullmatch(r"[0-9A-Za-z-]+", needle):
        return re.search(rf"(?<![0-9A-Za-z]){re.escape(needle)}(?![0-9A-Za-z])", text, re.I) is not None
    return needle.lower() in text.lower()


class _Graph:
    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self.adj: Dict[str, Set[str]] = defaultdict(set)

    def add_node(self, node_id: str, node_type: str, label: str, **meta: Any) -> None:
        if not node_id or not label:
            return
        if node_id in self.nodes:
            self.nodes[node_id]["meta"].update({k: v for k, v in meta.items() if v is not None})
            return
        self.nodes[node_id] = {
            "id": node_id,
            "type": node_type,
            "label": _clean(label, 120),
            "meta": {k: v for k, v in meta.items() if v is not None},
        }

    def add_edge(self, source: str, target: str, edge_type: str, label: Optional[str] = None) -> None:
        if source not in self.nodes or target not in self.nodes or source == target:
            return
        key = (source, target, edge_type)
        if key in self.edges:
            return
        self.edges[key] = {
            "source": source,
            "target": target,
            "type": edge_type,
            "label": label or EDGE_LABELS.get(edge_type, edge_type),
        }
        self.adj[source].add(target)
        self.adj[target].add(source)

    def to_dict(self, include_edges: bool = True) -> Dict[str, Any]:
        node_counts = Counter(n["type"] for n in self.nodes.values())
        edge_counts = Counter(e["type"] for e in self.edges.values())
        isolated = [n["id"] for n in self.nodes.values() if not self.adj.get(n["id"])]
        degree = Counter()
        for source, target, _ in self.edges:
            degree[source] += 1
            degree[target] += 1
        top = sorted(self.nodes.values(), key=lambda n: degree.get(n["id"], 0), reverse=True)[:15]
        return {
            "nodes": list(self.nodes.values()),
            "edges": list(self.edges.values()) if include_edges else [],
            "stats": {
                "nodes": len(self.nodes),
                "edges": len(self.edges),
                "node_types": dict(sorted(node_counts.items())),
                "edge_types": dict(sorted(edge_counts.items())),
                "isolated": len(isolated),
                "isolated_ids": isolated[:50],
                "average_degree": round(sum(degree.values()) / max(1, len(self.nodes)), 3),
                "top_nodes": [
                    {"id": n["id"], "type": n["type"], "label": n["label"], "degree": degree.get(n["id"], 0)}
                    for n in top
                ],
            },
        }


def _load_hypotheses() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name in ("hypotheses.yaml", "agent-hypotheses.yaml"):
        path = KB_DIR / "exploration" / name
        if not path.exists():
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        for item in doc.get("hypotheses", []):
            if isinstance(item, dict):
                out.append(item)
    return out


def build(conn: sqlite3.Connection, include_evidence: bool = False) -> _Graph:
    """Build the derived graph from SQLite and kb/exploration."""
    graph = _Graph()

    ciphers = [dict(r) for r in query(conn, "SELECT * FROM ciphers ORDER BY family, name")]
    cipher_names: Dict[str, List[str]] = {}
    for row in ciphers:
        slug = str(row["slug"])
        graph.add_node(
            _nid("cipher", slug), "cipher", row["name"],
            slug=slug, family=row.get("family"), structure=row.get("structure"),
            block_bits=row.get("block_bits"), key_bits=row.get("key_bits"),
            rounds=row.get("rounds"), year=row.get("year"), standard=row.get("standard"),
            verified=bool(row.get("verified")),
        )
        cipher_names[slug] = [str(row.get("name") or slug), slug, *CIPHER_ALIASES.get(slug, [])]

    for row in query(conn, "SELECT * FROM cipher_variants ORDER BY cipher_slug, key_bits"):
        item = dict(row)
        cipher_id = _nid("cipher", item["cipher_slug"])
        variant_id = _nid("variant", item["cipher_slug"], item["name"])
        graph.add_node(
            variant_id, "variant", item["name"],
            slug=item["name"], block_bits=item.get("block_bits"),
            key_bits=item.get("key_bits"), rounds=item.get("rounds"),
        )
        graph.add_edge(cipher_id, variant_id, "has_variant")

    for row in query(conn, "SELECT * FROM components ORDER BY cipher_slug, kind, name"):
        item = dict(row)
        cipher_id = _nid("cipher", item["cipher_slug"])
        component_id = _nid("component", item["cipher_slug"], item["kind"], item["name"])
        graph.add_node(
            component_id, "component", item["name"],
            slug=item["name"], kind=item["kind"], source=item.get("source"),
        )
        graph.add_edge(cipher_id, component_id, "has_component")

    for row in query(conn, "SELECT * FROM papers ORDER BY year DESC, title"):
        item = dict(row)
        paper_id = _nid("paper", item["slug"])
        graph.add_node(
            paper_id, "paper", item["title"],
            slug=item["slug"], year=item.get("year"), venue=item.get("venue"),
            category=item.get("category"), subcategory=item.get("subcategory"),
            url=item.get("url"), status=item.get("status"),
        )

    # Conservative title-based paper -> cipher edges.  Match the cipher's
    # display name exactly (not lowercased) so a generic word like "present"
    # in a title does not create a false link.
    for row in query(conn, "SELECT slug,title,abstract FROM papers"):
        haystack = f"{row['title'] or ''} {row['abstract'] or ''}"
        if not haystack.strip():
            continue
        paper_id = _nid("paper", row["slug"])
        for slug, names in cipher_names.items():
            if any(
                (len(name) >= 4 or any(ch.isdigit() for ch in name) or name.isupper())
                and name in haystack
                for name in names
            ):
                graph.add_edge(paper_id, _nid("cipher", slug), "mentions")

    # Teacher A-K method categories, connected to papers that carry the
    # corresponding subcategory and to executable method cards below.
    for code, label in TEACHER_CATEGORIES.items():
        graph.add_node(
            _nid("category", code), "category", label, code=code,
        )
    for row in query(conn, "SELECT slug, subcategory FROM papers"):
        sub = str(row["subcategory"] or "").strip().upper()
        if sub in TEACHER_CATEGORIES:
            graph.add_edge(
                _nid("paper", row["slug"]),
                _nid("category", sub),
                "in_category",
            )

    for row in query(conn, "SELECT * FROM standards ORDER BY organization, year"):
        item = dict(row)
        standard_id = _nid("standard", item["slug"])
        graph.add_node(
            standard_id, "standard", item["title"],
            slug=item["slug"], standard_id=item.get("standard_id"),
            organization=item.get("organization"), year=item.get("year"),
            status=item.get("status"), url=item.get("url"),
            verified=bool(item.get("verified")),
        )

    # Executable method cards (teacher A-K methodology layer) and their
    # relationships to A-K categories and to each other.
    method_card_rows = [
        dict(r) for r in query(conn, "SELECT * FROM method_cards ORDER BY category, slug")
    ]
    method_card_by_slug: Dict[str, str] = {}
    attack_type_cards: Dict[str, List[str]] = defaultdict(list)
    for item in method_card_rows:
        slug = str(item.get("slug") or "")
        if not slug:
            continue
        card_id = _nid("method_card", slug)
        method_card_by_slug[slug] = card_id
        graph.add_node(
            card_id, "method_card", item.get("name_zh") or item.get("name") or slug,
            slug=slug, name_en=item.get("name_en"),
            category=item.get("category"), attack_type=item.get("attack_type"),
            status=item.get("status"), summary=_clean(item.get("summary"), 320),
        )
        category = str(item.get("category") or "").strip().upper()
        if category in TEACHER_CATEGORIES:
            graph.add_edge(card_id, _nid("category", category), "in_category")
        attack_type_cards[str(item.get("attack_type") or "").lower()].append(card_id)
    # A few cards share or refine attack_type; make the link aliases explicit
    # without inventing support that is not in the method-card registry.
    for alias, slugs in {
        "rectangle": ("boomerang-rectangle",),
        "boomerang": ("boomerang-rectangle",),
        "rebound": ("rebound-superbox", "super-sbox"),
        "integral": ("integral-division-property", "monomial-prediction"),
        "differential-linear": ("differential-linear", "differential-linear-dlct"),
        "collision": ("message-modification", "modular-differential-collision"),
        "preimage": ("preimage-second-preimage",),
        "second-preimage": ("herding-second-preimage", "preimage-second-preimage"),
    }.items():
        cards = [method_card_by_slug[s] for s in slugs if s in method_card_by_slug]
        if cards:
            attack_type_cards[alias] = cards
    for item in method_card_rows:
        slug = str(item.get("slug") or "")
        card_id = method_card_by_slug.get(slug)
        if not card_id:
            continue
        spec = jload(item.get("spec_json"), {}) or {}
        for rel in spec.get("related") or []:
            target = method_card_by_slug.get(str(rel))
            if target:
                graph.add_edge(card_id, target, "related_method")
    # Capabilities/experiments use lab method names (mostly attack_type/slug).
    def _cards_for_method(method: Any) -> List[str]:
        key = str(method or "").lower()
        if key in method_card_by_slug:
            return [method_card_by_slug[key]]
        return list(attack_type_cards.get(key, []))

    for row in query(conn, "SELECT * FROM attacks ORDER BY cipher_slug, id"):
        item = dict(row)
        attack_id = _nid("attack", item["id"])
        rounds = item.get("rounds_broken") or item.get("distinguisher_rounds")
        label = (
            f"{item['cipher_slug']} {item.get('variant') or ''} "
            f"{item.get('attack_type') or 'attack'} {rounds or '?'}r"
        )
        graph.add_node(
            attack_id, "attack", label,
            cipher_slug=item["cipher_slug"], variant=item.get("variant"),
            attack_type=item.get("attack_type"), model=item.get("model"),
            rounds_broken=item.get("rounds_broken"),
            distinguisher_rounds=item.get("distinguisher_rounds"),
            total_rounds=item.get("total_rounds"),
            time_log2=item.get("time_log2"), data_log2=item.get("data_log2"),
            memory_log2=item.get("memory_log2"),
            probability_log2=item.get("probability_log2"),
            year=item.get("year"), verified=bool(item.get("verified")),
            notes=_clean(item.get("notes"), 300),
        )
        graph.add_edge(_nid("cipher", item["cipher_slug"]), attack_id, "has_attack")
        if item.get("source_slug"):
            graph.add_edge(attack_id, _nid("paper", item["source_slug"]), "reported_in")
        for card_id in attack_type_cards.get(str(item.get("attack_type") or "").lower(), []):
            graph.add_edge(attack_id, card_id, "classified_as")

    for row in query(conn, "SELECT * FROM code_templates ORDER BY category, name"):
        item = dict(row)
        template_id = _nid("template", item["slug"])
        graph.add_node(
            template_id, "template", item["name"],
            slug=item["slug"], category=item.get("category"),
            language=item.get("language"), solver=item.get("solver"),
            repo_url=item.get("repo_url"), path=item.get("path"),
        )
        haystack = " ".join(
            str(item.get(k) or "") for k in ("name", "description", "tags", "path", "category")
        )
        for slug, names in cipher_names.items():
            if any(_word_match(haystack, name) for name in names):
                graph.add_edge(_nid("cipher", slug), template_id, "implemented_by")

    experiment_rows = [dict(r) for r in query(conn, "SELECT * FROM experiments ORDER BY id")]
    for item in experiment_rows:
        experiment_id = _nid("experiment", item["id"])
        best = jload(item.get("best_result_json"), {}) or {}
        rounds = best.get("rounds") or item.get("target_rounds")
        label = f"#{item['id']} {item['cipher_slug']}/{item.get('method')} {rounds or '?'}r"
        graph.add_node(
            experiment_id, "experiment", label,
            slug=item.get("slug"), cipher_slug=item.get("cipher_slug"),
            method=item.get("method"), status=item.get("status"),
            target_rounds=item.get("target_rounds"), rounds=rounds,
            probability_log2=best.get("probability_log2"),
            lower_bound_log2=best.get("log2_lower_bound"),
            gap_log2=best.get("gap_log2"),
            report_path=item.get("report_path"), started_at=item.get("started_at"),
        )
        graph.add_edge(_nid("cipher", item["cipher_slug"]), experiment_id, "targets")
        for card_id in _cards_for_method(item.get("method")):
            graph.add_edge(experiment_id, card_id, "uses_method_card")

    plan_rows = [dict(r) for r in query(conn, "SELECT * FROM plans ORDER BY id")]
    for item in plan_rows:
        spec = jload(item.get("spec_json"), {}) or {}
        plan_id = _nid("plan", item["id"])
        graph.add_node(
            plan_id, "plan", item.get("title") or item.get("slug"),
            slug=item.get("slug"), source=item.get("source"),
            kind=item.get("kind"), status=item.get("status"),
            proxy=bool(spec.get("proxy")), hypothesis_key=item.get("hypothesis_key"),
        )
        cipher = str(spec.get("cipher") or "").lower()
        if cipher:
            graph.add_edge(plan_id, _nid("cipher", cipher), "targets")
        if item.get("hypothesis_key"):
            graph.add_edge(plan_id, _nid("hypothesis", item["hypothesis_key"]), "tests")
        if item.get("experiment_id"):
            graph.add_edge(plan_id, _nid("experiment", item["experiment_id"]), "produces")

    for item in _load_hypotheses():
        key = str(item.get("key") or item.get("title") or "").strip()
        if not key:
            continue
        hypothesis_id = _nid("hypothesis", key)
        graph.add_node(
            hypothesis_id, "hypothesis", item.get("title") or key,
            key=key, target=item.get("target"), status=item.get("status"),
            attack_type=item.get("attack_type"), score=item.get("score"),
            novelty_risk=item.get("novelty_risk"),
        )
        if item.get("target"):
            graph.add_edge(hypothesis_id, _nid("cipher", str(item["target"]).lower()), "targets")

    # Capability nodes come from the single source of truth used by the planner.
    from . import capabilities

    for row in capabilities.matrix():
        cap_id = _nid("capability", row["cipher"], row["method"], row["engine"])
        graph.add_node(
            cap_id, "capability",
            f"{row['cipher']}/{row['method']}/{row['engine']}",
            cipher=row["cipher"], method=row["method"], engine=row["engine"],
            kind=row.get("kind"), status=row.get("status"),
            verifier=row.get("verifier"), direct_pilot=bool(row.get("direct_pilot")),
        )
        graph.add_edge(_nid("cipher", row["cipher"]), cap_id, "supports")
        for card_id in _cards_for_method(row.get("method")):
            graph.add_edge(cap_id, card_id, "uses_method_card")

    # Standards -> cipher edges via the same alias-aware matcher used by the UI.
    try:
        from . import kb as kb_lib

        for row in ciphers:
            slug = str(row["slug"])
            for standard in kb_lib.standards_for_cipher(conn, slug, str(row.get("name") or slug)):
                graph.add_edge(_nid("cipher", slug), _nid("standard", standard["slug"]), "defined_by")
    except Exception:
        pass

    if include_evidence:
        for row in query(conn, "SELECT * FROM evidence ORDER BY id"):
            item = dict(row)
            ev_id = _nid("evidence", item["id"])
            graph.add_node(
                ev_id, "evidence", f"ev#{item['id']} {item.get('kind')}",
                kind=item.get("kind"), experiment_id=item.get("experiment_id"),
                plan_id=item.get("plan_id"), sha256=item.get("sha256"),
                path=item.get("path"),
            )
            if item.get("experiment_id"):
                graph.add_edge(_nid("experiment", item["experiment_id"]), ev_id, "supported_by")
            if item.get("plan_id"):
                graph.add_edge(_nid("plan", item["plan_id"]), ev_id, "supported_by")

    return graph


def build_dict(conn: sqlite3.Connection, include_evidence: bool = False) -> Dict[str, Any]:
    return build(conn, include_evidence=include_evidence).to_dict()


def _resolve(graph: _Graph, ident: str) -> Optional[str]:
    ident = str(ident or "").strip()
    if not ident:
        return None
    if ident in graph.nodes:
        return ident
    lowered = ident.lower()
    candidates = [
        f"cipher:{lowered}",
        f"paper:{lowered}",
        f"standard:{lowered}",
        f"template:{lowered}",
        f"hypothesis:{lowered}",
        f"method_card:{lowered}",
        f"category:{lowered}",
    ]
    for candidate in candidates:
        if candidate in graph.nodes:
            return candidate
    if lowered.isdigit():
        for kind in ("attack", "experiment", "plan", "evidence"):
            candidate = f"{kind}:{lowered}"
            if candidate in graph.nodes:
                return candidate
    # Last resort: a unique label substring match.
    matches = [
        node["id"] for node in graph.nodes.values()
        if lowered in str(node.get("label", "")).lower()
    ]
    if len(matches) == 1:
        return matches[0]
    return None


def focus(conn: sqlite3.Connection, ident: str, depth: int = 2,
          max_nodes: int = 120, include_evidence: bool = False) -> Dict[str, Any]:
    graph = build(conn, include_evidence=include_evidence)
    center = _resolve(graph, ident)
    if not center:
        return {"ok": False, "error": f"node not found: {ident}", "center": None}
    depth = max(1, min(int(depth), 4))
    max_nodes = max(10, min(int(max_nodes), 400))

    selected: Set[str] = {center}
    frontier: Set[str] = {center}
    for _ in range(depth):
        nxt: Set[str] = set()
        for node_id in frontier:
            for neighbor in graph.adj.get(node_id, set()):
                if neighbor not in selected:
                    nxt.add(neighbor)
        # Keep the most informative node types when the neighbourhood explodes.
        ordered = sorted(
            nxt,
            key=lambda n: (TYPE_PRIORITY.get(graph.nodes[n]["type"], 99), n),
        )
        for node_id in ordered:
            if len(selected) >= max_nodes:
                break
            selected.add(node_id)
        frontier = nxt
        if len(selected) >= max_nodes:
            break

    nodes = [graph.nodes[n] for n in selected]
    edges = [
        e for e in graph.edges.values()
        if e["source"] in selected and e["target"] in selected
    ]
    nodes.sort(key=lambda n: (TYPE_PRIORITY.get(n["type"], 99), n["id"]))
    return {
        "ok": True,
        "center": graph.nodes[center],
        "nodes": nodes,
        "edges": edges,
        "truncated": len(selected) >= max_nodes,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "node_types": dict(Counter(n["type"] for n in nodes)),
            "edge_types": dict(Counter(e["type"] for e in edges)),
        },
    }


def focus_text(result: Dict[str, Any], limit_lines: int = 80) -> str:
    if not result.get("ok"):
        return result.get("error", "graph focus failed")
    center = result["center"]
    lines = [f"{center['id']}  [{TYPE_LABELS.get(center['type'], center['type'])}] {center['label']}"]
    by_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for edge in result["edges"]:
        other_id = edge["target"] if edge["source"] == center["id"] else edge["source"]
        other = next((n for n in result["nodes"] if n["id"] == other_id), None)
        if not other:
            continue
        direction = "→" if edge["source"] == center["id"] else "←"
        by_type[edge["type"]].append(
            {"line": f"  {EDGE_LABELS.get(edge['type'], edge['type'])} {direction} "
                     f"{other['id']}  {other['label']}", "type": other["type"]}
        )
    for edge_type in sorted(by_type):
        for item in by_type[edge_type][: max(1, limit_lines // max(1, len(by_type)))]:
            lines.append(item["line"])
    if result.get("truncated"):
        lines.append("  … subgraph truncated")
    return "\n".join(lines[:limit_lines])


def _mermaid_label(text: str) -> str:
    return (
        str(text or "")
        .replace('"', "'")
        .replace("[", "(").replace("]", ")")
        .replace("|", "/").replace(">", ")").replace("<", "(")
        .replace("\n", " ")[:70]
    )


def to_mermaid(result: Dict[str, Any], max_nodes: int = 80) -> str:
    if not result.get("ok"):
        return "flowchart LR\n  ERR[\"graph not found\"]"
    nodes = result["nodes"][:max_nodes]
    ids = {n["id"] for n in nodes}
    aliases = {node_id: f"n{i}" for i, node_id in enumerate(sorted(ids))}
    lines = ["flowchart LR"]
    for node in nodes:
        lines.append(f'  {aliases[node["id"]]}["{_mermaid_label(node["label"])}"]')
    for edge in result["edges"]:
        if edge["source"] in ids and edge["target"] in ids:
            lines.append(
                f'  {aliases[edge["source"]]} -->|{_mermaid_label(edge["label"])}| {aliases[edge["target"]]}'
            )
    classes: Dict[str, List[str]] = defaultdict(list)
    for node in nodes:
        classes[node["type"]].append(aliases[node["id"]])
    colors = {
        "cipher": "#dbeafe", "attack": "#fee2e2", "paper": "#fef3c7",
        "standard": "#dcfce7", "capability": "#e0e7ff", "experiment": "#f3e8ff",
        "plan": "#fce7f3", "hypothesis": "#ffedd5", "template": "#e5e7eb",
        "component": "#f1f5f9", "variant": "#f8fafc", "evidence": "#f0fdfa",
    }
    for kind, members in classes.items():
        lines.append(
            f"  classDef {kind} fill:{colors.get(kind, '#ffffff')},stroke:#64748b,stroke-width:1px;"
        )
        lines.append(f"  class {','.join(members)} {kind};")
    return "\n".join(lines)


def _best_experiment(experiments: Iterable[Dict[str, Any]], method: Optional[str] = None,
                     completed_only: bool = True) -> Optional[Dict[str, Any]]:
    best = None
    for item in experiments:
        if completed_only and str(item.get("status") or "") not in ("completed", "done"):
            continue
        if str(item.get("method") or "").lower() in ("vector-verify", "component-check"):
            continue
        if method and str(item.get("method") or "").lower() != method.lower():
            continue
        data = jload(item.get("best_result_json"), {}) or {}
        rounds = data.get("rounds") or item.get("target_rounds") or 0
        probability = data.get("probability_log2")
        try:
            rounds = int(rounds)
        except (TypeError, ValueError):
            rounds = 0
        score = (rounds, probability if isinstance(probability, (int, float)) else -10**9)
        if best is None or score > best["_score"]:
            best = {
                "id": item.get("id"), "slug": item.get("slug"),
                "method": item.get("method"), "status": item.get("status"),
                "rounds": rounds, "probability_log2": probability,
                "lower_bound_log2": data.get("log2_lower_bound"),
                "gap_log2": data.get("gap_log2"),
                "model_boundary": data.get("model_boundary"),
                "target_rounds": item.get("target_rounds"),
                "report_path": item.get("report_path"),
                "_score": score,
            }
    if best:
        best.pop("_score", None)
    return best


def _base_attack_type(method: str) -> str:
    return str(method or "").lower().replace("-hull", "")


def gaps(conn: sqlite3.Connection, cipher: Optional[str] = None) -> Dict[str, Any]:
    """Rank ciphers by missing evidence relative to the literature/platform."""
    from . import capabilities, kb

    cipher_rows = [dict(r) for r in query(conn, "SELECT * FROM ciphers ORDER BY name")]
    if cipher:
        cipher_rows = [r for r in cipher_rows if str(r["slug"]).lower() == str(cipher).lower()]

    probability_types = ",".join("?" for _ in PROBABILITY_ATTACK_TYPES)
    attack_stats = {
        str(r["cipher_slug"]): dict(r)
        for r in query(
            conn,
            "SELECT cipher_slug, COUNT(*) AS n, "
            "SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END) AS verified, "
            "MAX(CASE WHEN verified=1 THEN COALESCE(rounds_broken, distinguisher_rounds) END) AS best_rounds, "
            "MAX(CASE WHEN verified=1 THEN year END) AS latest_year, "
            "SUM(CASE WHEN probability_log2 IS NOT NULL THEN 1 ELSE 0 END) AS probability_filled, "
            f"SUM(CASE WHEN attack_type IN ({probability_types}) THEN 1 ELSE 0 END) AS probability_expected, "
            f"SUM(CASE WHEN attack_type IN ({probability_types}) AND probability_log2 IS NOT NULL THEN 1 ELSE 0 END) AS probability_relevant_filled, "
            "SUM(CASE WHEN rounds_broken IS NULL AND distinguisher_rounds IS NULL THEN 1 ELSE 0 END) AS missing_rounds "
            "FROM attacks GROUP BY cipher_slug",
            PROBABILITY_ATTACK_TYPES * 2,
        )
    }
    attack_by_type: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    for row in query(
        conn,
        "SELECT cipher_slug, attack_type, "
        "MAX(CASE WHEN verified=1 THEN distinguisher_rounds END) AS best_distinguisher, "
        "MAX(CASE WHEN verified=1 THEN COALESCE(rounds_broken, distinguisher_rounds) END) AS best_broken "
        "FROM attacks GROUP BY cipher_slug, attack_type",
    ):
        item = dict(row)
        attack_by_type[str(item["cipher_slug"])][str(item.get("attack_type") or "other")] = {
            "best_distinguisher": item.get("best_distinguisher"),
            "best_broken": item.get("best_broken"),
        }
    experiment_rows = [dict(r) for r in query(conn, "SELECT * FROM experiments ORDER BY id")]
    by_cipher_experiments: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for item in experiment_rows:
        by_cipher_experiments[str(item["cipher_slug"])].append(item)

    plan_rows = [dict(r) for r in query(conn, "SELECT * FROM plans ORDER BY id")]
    plan_count: Dict[str, int] = Counter()
    for item in plan_rows:
        spec = jload(item.get("spec_json"), {}) or {}
        slug = str(spec.get("cipher") or "").lower()
        if slug:
            plan_count[slug] += 1

    paper_years: Dict[str, List[int]] = defaultdict(list)
    for row in query(
        conn,
        "SELECT a.cipher_slug, p.year FROM attacks a JOIN papers p ON p.slug=a.source_slug "
        "WHERE p.year IS NOT NULL",
    ):
        paper_years[str(row["cipher_slug"])].append(int(row["year"]))
    # Recent literature coverage should not depend only on attack-source papers.
    # Use the same conservative title match as the paper -> cipher mention edge.
    cipher_names = {
        str(row["slug"]): [
            str(row.get("name") or row["slug"]),
            str(row["slug"]),
            *CIPHER_ALIASES.get(str(row["slug"]), []),
        ]
        for row in cipher_rows
    }
    for row in query(conn, "SELECT title,abstract,year FROM papers WHERE year IS NOT NULL"):
        haystack = f"{row['title'] or ''} {row['abstract'] or ''}"
        year = int(row["year"])
        for slug, names in cipher_names.items():
            if any(
                (len(name) >= 4 or any(ch.isdigit() for ch in name) or name.isupper())
                and name in haystack
                for name in names
            ):
                paper_years[slug].append(year)

    capability_map: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in capabilities.matrix():
        capability_map[row["cipher"]].append(row)
    try:
        from .coverage_targets import required_targets
    except Exception:  # pragma: no cover - defensive for partial installs
        def required_targets(slug, family=None, structure=None):
            return {}

    standard_counts: Dict[str, int] = {}
    for row in cipher_rows:
        slug = str(row["slug"])
        try:
            standard_counts[slug] = len(kb.standards_for_cipher(conn, slug, str(row.get("name") or slug)))
        except Exception:
            standard_counts[slug] = 0

    now = dt.datetime.now(dt.timezone.utc).date()
    items: List[Dict[str, Any]] = []
    for row in cipher_rows:
        slug = str(row["slug"])
        attacks = attack_stats.get(slug, {})
        experiments = by_cipher_experiments.get(slug, [])
        best_exp = _best_experiment(experiments)
        last_exp = max(
            (str(e.get("started_at") or "") for e in experiments),
            default="",
        )
        recent_cutoff = (now - dt.timedelta(days=180)).isoformat()
        latest_paper = max(paper_years.get(slug, []), default=None)
        caps = capability_map.get(slug, [])
        implemented = [c for c in caps if str(c.get("status", "")).startswith("implemented")]
        flags: List[Dict[str, Any]] = []

        verified = int(attacks.get("verified") or 0)
        total_attacks = int(attacks.get("n") or 0)
        by_type = attack_by_type.get(slug, {})
        best_known = attacks.get("best_rounds")
        # Platform searches produce distinguishers/trails, not full key-recovery
        # attacks.  Compare like with like: only a public *distinguisher* round
        # count is a valid benchmark for a platform distinguisher search.
        best_known_by_type = {
            key: value.get("best_distinguisher")
            for key, value in by_type.items()
        }
        if verified == 0:
            flags.append({"id": "no_verified_attack", "weight": 3, "message": "没有已核验的公开攻击记录"})
        if not experiments:
            flags.append({"id": "no_platform_experiment", "weight": 2, "message": "平台尚未跑过该算法"})
        # Only compare like with like: a platform characteristic/hull search is
        # compared with the literature *distinguisher* round count, not with a
        # full key-recovery attack.
        for cap in implemented:
            method = str(cap.get("method") or "")
            base_type = _base_attack_type(method)
            known = best_known_by_type.get(base_type)
            best_for_method = _best_experiment(experiments, method, completed_only=True)
            if known is None or not best_for_method or best_for_method.get("rounds") is None:
                continue
            if best_for_method.get("model_boundary"):
                # Comparing a reduced-round/component model with a full-cipher
                # literature distinguisher is not like-for-like.
                continue
            try:
                if int(best_for_method["rounds"]) < int(known):
                    flags.append({
                        "id": "platform_behind_benchmark", "weight": 2,
                        "message": f"{method}: 平台完成 {best_for_method['rounds']} 轮 "
                                   f"< 公开区分器 {known} 轮",
                    })
                    break
            except (TypeError, ValueError):
                continue
        if experiments and last_exp and last_exp < recent_cutoff:
            flags.append({"id": "stale_experiment", "weight": 1, "message": "最近 180 天没有新实验"})
        probability_expected = int(attacks.get("probability_expected") or 0)
        probability_filled = int(attacks.get("probability_relevant_filled") or 0)
        if probability_expected and probability_filled < probability_expected:
            flags.append({
                "id": "missing_probability", "weight": 1,
                "message": f"概率/相关字段仅 {probability_filled}/{probability_expected}（概率类攻击）",
            })
        if int(attacks.get("missing_rounds") or 0) > 0:
            flags.append({"id": "missing_rounds", "weight": 1, "message": "有攻击记录缺少轮数"})
        if standard_counts.get(slug, 0) == 0:
            flags.append({"id": "no_standard", "weight": 1, "message": "未关联标准/设计规范"})
        if latest_paper is None or latest_paper < 2024:
            flags.append({"id": "stale_literature", "weight": 1, "message": "近年文献覆盖不足"})
        if not implemented:
            flags.append({"id": "no_capability", "weight": 2, "message": "没有可执行的搜索/验证能力"})

        implemented_methods = {str(c.get("method") or "") for c in implemented}
        required = required_targets(slug, row.get("family"), row.get("structure"))
        missing_methods = [
            target for target, variants in required.items()
            if not any(variant in implemented_methods for variant in variants)
        ]
        baseline_methods = {"vector-verify", "component-check"}
        model_experiments = [
            e for e in experiments
            if str(e.get("method") or "").lower() not in baseline_methods
        ]
        completed_model = [
            e for e in model_experiments
            if str(e.get("status") or "").lower() in ("completed", "done")
        ]
        if missing_methods:
            flags.append({
                "id": "method_gap",
                "weight": min(3, len(missing_methods)),
                "message": "方法族缺口: " + ", ".join(missing_methods),
            })
        if not model_experiments:
            flags.append({
                "id": "baseline_only", "weight": 2,
                "message": "只有 reference-vector/component baseline，没有结构模型实验",
            })
        elif not completed_model:
            flags.append({
                "id": "no_completed_model", "weight": 2,
                "message": "有结构模型实验，但没有 completed 的结构模型结果",
            })
        boundary = any(
            str(cap.get("scope") or "") in ("reduced-round", "component")
            for cap in caps
        )
        for exp in completed_model:
            if (jload(exp.get("best_result_json"), {}) or {}).get("model_boundary"):
                boundary = True
                break
        if boundary:
            flags.append({
                "id": "reduced_round_boundary", "weight": 1,
                "message": "当前结构模型能力/实验是 reduced-round/component 边界",
            })

        score = sum(int(f["weight"]) for f in flags)
        if any(f["id"] == "no_verified_attack" for f in flags):
            recommendation = "先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。"
        elif any(f["id"] == "no_capability" for f in flags):
            recommendation = "先实现该算法的搜索与独立复核，再接基准。"
        elif any(f["id"] == "no_completed_model" for f in flags):
            recommendation = "先跑一个非 baseline 结构模型实验，并确认状态为 completed。"
        elif any(f["id"] == "baseline_only" for f in flags):
            recommendation = "补结构模型实验（discover / search --record），不要只停留在 vector-verify baseline。"
        elif any(f["id"] == "method_gap" for f in flags):
            recommendation = "按方法族缺口排优先级：先补 linear/integral/impossible/boomerang 等尚未覆盖的搜索层。"
        elif any(f["id"] == "platform_behind_benchmark" for f in flags):
            recommendation = "用已实现方法复现到公开记录的轮数，再考虑端点扫描/聚类扩展。"
        elif any(f["id"] == "no_platform_experiment" for f in flags):
            recommendation = "跑一个 bounded baseline，把配置/复核/证据写入实验库。"
        elif any(f["id"] == "stale_literature" for f in flags):
            recommendation = "回填 2024+ 文献，并做一次 novelty 扫描。"
        else:
            recommendation = "边界较完整，可作为扩展候选：尝试更多端点、聚类下界或密钥恢复。"

        items.append({
            "cipher": slug,
            "name": row.get("name"),
            "family": row.get("family"),
            "structure": row.get("structure"),
            "verified_attacks": verified,
            "total_attacks": total_attacks,
            "best_known_rounds": best_known,
            "best_known_by_type": best_known_by_type,
            "best_experiment": best_exp,
            "experiment_count": len(experiments),
            "last_experiment": last_exp or None,
            "latest_attack_year": attacks.get("latest_year") or latest_paper,
            "standards": standard_counts.get(slug, 0),
            "plans": plan_count.get(slug, 0),
            "capabilities": [
                {"method": c["method"], "engine": c["engine"], "status": c["status"]}
                for c in caps
            ],
            "implemented_methods": sorted(implemented_methods),
            "missing_methods": missing_methods,
            "model_experiments": len(model_experiments),
            "completed_model_experiments": len(completed_model),
            "flags": flags,
            "score": score,
            "recommendation": recommendation,
        })

    items.sort(key=lambda x: (-x["score"], x["cipher"]))
    flag_counts = Counter(f["id"] for item in items for f in item["flags"])
    return {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "cipher_filter": cipher,
        "total": len(items),
        "items": items,
        "summary": {
            "flag_counts": dict(sorted(flag_counts.items(), key=lambda kv: -kv[1])),
            "top_gaps": [
                {"cipher": item["cipher"], "score": item["score"],
                 "flags": [f["id"] for f in item["flags"]]}
                for item in items[:8]
            ],
        },
    }


def gaps_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# 研究缺口雷达（Knowledge-Graph Gap Report）",
        "",
        f"> 生成时间：{report.get('generated_at')}；算法数：{report.get('total')}。",
        "> 这是平台根据本地 KB/实验记录自动计算的“该补什么”，不是对文献完整性的证明。",
        "",
        "## 1. 缺口分布",
        "",
        "| 缺口 | 算法数 |",
        "| --- | ---: |",
    ]
    for key, count in (report.get("summary", {}).get("flag_counts") or {}).items():
        lines.append(f"| {key} | {count} |")
    lines.extend([
        "",
        "## 2. 优先队列",
        "",
        "| 算法 | 分数 | 已核验攻击 | 公开最佳（所有类型） | 平台最佳轮数 | 最近实验 | 主要缺口 | 建议 |",
        "| --- | ---: | ---: | ---: | ---: | --- | --- | --- |",
    ])
    for item in report.get("items", []):
        best_exp = item.get("best_experiment") or {}
        flags = ", ".join(f["id"] for f in item.get("flags", []))
        lines.append(
            f"| {item['cipher']} | {item['score']} | {item['verified_attacks']}/{item['total_attacks']} | "
            f"{item.get('best_known_rounds') if item.get('best_known_rounds') is not None else '-'} | "
            f"{best_exp.get('rounds', '-')} | {str(item.get('last_experiment') or '-')[:10]} | "
            f"{flags or '-'} | {item.get('recommendation')} |"
        )
    lines.extend([
        "",
        "## 3. 使用方式",
        "",
        "```powershell",
        "symagent gaps --out docs/research-gaps.md",
        "symagent context --cipher sm4 --method differential",
        "```",
        "",
        "缺口分数只用于排序：`no_verified_attack`(3)、`no_capability`/`no_platform_experiment`/"
        "`baseline_only`/`no_completed_model`/`platform_behind_benchmark`(2)、`method_gap`(1-3)、"
        "`reduced_round_boundary` 及其余(1)。不要把分数当成论文指标。",
        "",
    ])
    return "\n".join(lines)


def graph_markdown(report: Dict[str, Any]) -> str:
    stats = report.get("stats", {})
    lines = [
        "# 知识图谱快照",
        "",
        f"- 节点：{stats.get('nodes')}；边：{stats.get('edges')}；孤立节点：{stats.get('isolated')}",
        f"- 平均度：{stats.get('average_degree')}",
        "",
        "## 节点类型",
        "",
        "| 类型 | 数量 |",
        "| --- | ---: |",
    ]
    for key, count in (stats.get("node_types") or {}).items():
        lines.append(f"| {key} | {count} |")
    lines.extend(["", "## 边类型", "", "| 类型 | 数量 |", "| --- | ---: |"])
    for key, count in (stats.get("edge_types") or {}).items():
        lines.append(f"| {key} | {count} |")
    lines.extend(["", "## 高度节点", "", "| 节点 | 类型 | 度 |", "| --- | --- | ---: |"])
    for row in stats.get("top_nodes", []):
        lines.append(f"| {row['id']} | {row['type']} | {row['degree']} |")
    lines.append("")
    return "\n".join(lines)
