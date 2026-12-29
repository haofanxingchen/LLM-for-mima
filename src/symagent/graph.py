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
import functools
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
    "skill",
    "method",
    "category",
    "attack",
    "standard",
    "capability",
    "template",
    "experiment",
    "plan",
    "hypothesis",
    "evidence",
)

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
    "reproduced_by": "复现技能包",
    "analyzes": "复现分析算法",
    "uses_method": "采用方法",
    "in_category": "所属分类",
    "extends": "研究演进",
}

TYPE_LABELS = {
    "cipher": "算法",
    "variant": "变体",
    "component": "组件",
    "paper": "文献",
    "skill": "复现技能",
    "method": "分析方法",
    "category": "学科分类",
    "attack": "攻击",
    "standard": "标准",
    "capability": "能力",
    "template": "模板",
    "experiment": "实验",
    "plan": "计划",
    "hypothesis": "假设",
    "evidence": "证据",
}

# Order used when a focused subgraph has to be cut to max_nodes.
TYPE_PRIORITY = {
    "cipher": 0,
    "capability": 1,
    "attack": 2,
    "paper": 3,
    "method": 4,
    "skill": 5,
    "standard": 6,
    "hypothesis": 7,
    "plan": 8,
    "experiment": 9,
    "category": 10,
    "template": 11,
    "component": 12,
    "variant": 13,
    "evidence": 14,
}

# Canonical 18 cryptanalysis & symmetric-design taxonomy hubs for all KB papers.
METHOD_TAXONOMY: Dict[str, Dict[str, str]] = {
    "differential": {"label": "差分密码分析", "group": "attack"},
    "linear": {"label": "线性与零相关分析", "group": "attack"},
    "differential-linear": {"label": "差分-线性与 DLCT/MAC", "group": "attack"},
    "boomerang-rectangle": {"label": "回旋镖与矩形分析", "group": "attack"},
    "impossible-differential": {"label": "不可能与低概率差分", "group": "attack"},
    "integral-division": {"label": "积分与可分性分析", "group": "attack"},
    "cube-algebraic": {"label": "立方、代数与 CICO/Gröbner", "group": "attack"},
    "mitm-biclique": {"label": "中间相遇与双团攻击", "group": "attack"},
    "structural-weakkey": {"label": "滑移、相关密钥与不变子空间", "group": "attack"},
    "hash-collision": {"label": "哈希碰撞与消息修改", "group": "hash"},
    "rebound-supersbox": {"label": "Rebound 与 Super-Sbox", "group": "hash"},
    "hash-preimage": {"label": "哈希原像与牧群攻击", "group": "hash"},
    "stream-correlation": {"label": "流密码与快速相关/谱分析", "group": "stream"},
    "quantum-cryptanalysis": {"label": "量子密码分析与资源估算", "group": "frontier"},
    "cipher-design-sbox": {"label": "密码设计、S 盒与扩散层", "group": "design"},
    "aead-modes": {"label": "工作模式、AEAD 误用与承诺安全", "group": "design"},
    "automated-solvers": {"label": "SAT/SMT/MILP/CP 自动化求解", "group": "tooling"},
    "ml-llm-cryptanalysis": {"label": "神经区分器与 LLM 智能体", "group": "frontier"},
}

FOUNDATIONAL_HUBS: Dict[str, str] = {
    "differential": "biham1990differential",
    "linear": "matsui1993linear",
    "differential-linear": "langford1994differential-linear",
    "boomerang-rectangle": "wagner1999boomerang",
    "impossible-differential": "biham1999miss",
    "integral-division": "todo2015division",
    "cube-algebraic": "dinur2009cube",
    "mitm-biclique": "bogdanov2011biclique",
    "structural-weakkey": "leander2011invariant",
    "hash-collision": "wang2004collisions",
    "rebound-supersbox": "mendel2009rebound",
    "hash-preimage": "kelsey2005secondpreimage",
    "stream-correlation": "cannire2005trivium",
    "cipher-design-sbox": "daemen2002rijndael",
    "automated-solvers": "mouha2011milp",
}


def classify_paper_methods(paper: Dict[str, Any], repro_meta: Optional[Dict[str, Any]] = None) -> List[str]:
    """Infer one or more canonical cryptanalysis/design methods for a KB paper."""
    text = " ".join(
        str(paper.get(k) or "") for k in ("slug", "title", "abstract", "notes", "category", "subcategory")
    ).lower()
    cat = f"{paper.get('category') or ''}/{paper.get('subcategory') or ''}".lower()
    methods: List[str] = []

    def add(m: str) -> None:
        if m in METHOD_TAXONOMY and m not in methods:
            methods.append(m)

    if any(k in text for k in ("quantum", "grover", "simon's", "qubit", "toffoli", "qiskit", "annealing", "3-sieve", "4-sieve")):
        add("quantum-cryptanalysis")
    if any(k in text for k in ("llm", "large language model", "neural", "deep learning", "agent", "kryptopilot", "mechcrypto", "cryptanalysisbench", "pilot-sailor", "dkg", "acts", "rao-blackwell", "ai grinding", "ngcc")):
        add("ml-llm-cryptanalysis")
    if any(k in text for k in ("differential-linear", "differential–linear", "dlct", "masked auto-correlation", "datf", "sdlct")) or cat == "1.1/c":
        add("differential-linear")
    if any(k in text for k in ("boomerang", "rectangle", "bct", "four-wise")) or cat == "1.1/d":
        add("boomerang-rectangle")
    if any(k in text for k in ("impossible differential", "improbable differential", "miss in the middle", "miss-in-the-middle", "idma")):
        add("impossible-differential")
    if any(k in text for k in ("rebound", "super-sbox", "supersbox")) or cat == "1.2/i":
        add("rebound-supersbox")
    if any(k in text for k in ("division property", "integral", "zero-sum", "monomial prediction", "divisibility", "square attack")) or cat == "1.1/e":
        add("integral-division")
    if any(k in text for k in ("cube", "superpoly", "algebraic", "gröbner", "grobner", "cico", "freelunch", "cheaplunch", "graeffe", "xl ", "polynomial system", "anemoi", "poseidon", "lowmc", "griffin", "rescue")):
        add("cube-algebraic")
    if any(k in text for k in ("meet-in-the-middle", "mitm", "biclique", "autoguess", "guess-and-determine", "dissection", "tmto")):
        add("mitm-biclique")
    if any(k in text for k in ("slide", "invariant subspace", "nonlinear invariant", "related-key", "weak-key", "weak key", "ff3", "format-preserving", "fault", "tofa", "side-channel", "white-box", "whitebox", "threshold implementation")):
        add("structural-weakkey")
    if any(k in text for k in ("preimage", "herding", "nostradamus", "expandable", "dithered", "combiner")) or cat in ("1.1/j", "1.2/j"):
        add("hash-preimage")
    if any(k in text for k in ("collision", "shattered", "chosen-prefix", "cayley", "message modification", "md5", "sha-1", "sha-2", "sha-3", "sm3", "ripemd")) or cat in ("1.1/h", "1.2/h"):
        add("hash-collision")
    if any(k in text for k in ("correlation", "spectral", "lfsr", "nfsr", "trivium", "grain", "zuc", "snow-v", "lol-mini", "chacha", "salsa20", "stream cipher", "nonlinear filter", "e0", "pnb", "neutral bit")):
        add("stream-correlation")
    if any(k in text for k in ("zero-correlation", "zero correlation", "linear hull", "linear cryptanalysis", "multiple linear", "multidimensional linear", "linear approximation", "walsh", "libfwht")) or cat == "1.1/b":
        add("linear")
    if any(k in text for k in ("milp", "sat", "smt", "cp-sat", "zeroplus", "cryptosmt", "algsat", "bonc", "automatic search", "automated", "github")) or cat.startswith("4/") or cat.startswith("tool/"):
        add("automated-solvers")
    if any(k in text for k in ("aead", "gcm", "poly1305", "committing", "nonce-misuse", "nonce misuse", "adiantum", "hctr2", "aegis", "rocca", "acorn", "modes", "beyond primitives")):
        add("aead-modes")
    if any(k in text for k in ("differential", "rotational", "truncated", "higher order", "modular addition")) or cat == "1.1/a":
        add("differential")
    if cat.startswith("1.3/") or any(k in text for k in ("design", "s-box", "sbox", "mds", "boolean function", "textbook", "companion", "specification", "standard", "rfc ", "power permutation", "branch number")):
        add("cipher-design-sbox")

    if not methods:
        # Fallback by category
        if cat.startswith("1.1/f"):
            add("cube-algebraic")
        elif cat.startswith("1.1/g"):
            add("structural-weakkey")
        elif cat.startswith("1.1/k"):
            add("quantum-cryptanalysis")
        elif cat.startswith("1.2/"):
            add("hash-collision")
        elif cat.startswith("1.3/"):
            add("cipher-design-sbox")
        elif cat.startswith("2."):
            add("differential")
        else:
            add("automated-solvers")
    return methods[:4]


def _clean(value: Any, limit: int = 240) -> str:
    text = " ".join(str(value or "").split())
    return text[:limit]


def _nid(kind: str, *parts: Any) -> str:
    safe = [re.sub(r"[:|]+", "-", str(p or "")).strip() for p in parts]
    return ":".join([kind, *safe])


@functools.lru_cache(maxsize=2048)
def _compiled_word_regex(needle: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![0-9A-Za-z]){re.escape(needle)}(?![0-9A-Za-z])", re.I)


def _word_match(text: str, needle: str) -> bool:
    needle = needle.strip()
    if len(needle) < 3:
        return False
    if needle.lower() not in text.lower():
        return False
    if re.fullmatch(r"[0-9A-Za-z-]+", needle):
        return _compiled_word_regex(needle).search(text) is not None
    return True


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

    # Load live reproduction registry so every paper connects to its verified skill,
    # target ciphers, cryptanalysis methods, category, and chronological research lineage.
    try:
        from .analysis import paper_repro_suite as _prs
        repro_map: Dict[str, Dict[str, Any]] = dict(_prs.REPRODUCTIONS)
    except Exception:
        repro_map = {}

    for m_slug, m_info in METHOD_TAXONOMY.items():
        graph.add_node(
            _nid("method", m_slug), "method", m_info["label"],
            slug=m_slug, group=m_info["group"],
        )

    paper_rows = [dict(r) for r in query(conn, "SELECT * FROM papers ORDER BY year DESC, title")]
    lineage_buckets: Dict[Tuple[str, str], List[Tuple[int, str]]] = defaultdict(list)

    for item in paper_rows:
        slug = str(item["slug"])
        paper_id = _nid("paper", slug)
        rmeta = repro_map.get(slug)
        methods = classify_paper_methods(item, rmeta)
        cat_label = f"{item.get('category') or 'other'}/{item.get('subcategory') or 'general'}"
        graph.add_node(
            paper_id, "paper", item["title"],
            slug=slug, authors=item.get("authors"), year=item.get("year"),
            venue=item.get("venue"), category=item.get("category"),
            subcategory=item.get("subcategory"), url=item.get("url"),
            status=item.get("status"),
            reproduced=bool(rmeta is not None),
            verified=bool(rmeta is not None),
            skill_name=rmeta["skill_name"] if rmeta else None,
            scope_boundary=rmeta["scope_boundary"] if rmeta else None,
            methods=methods,
            repro_ciphers=list(rmeta["ciphers"]) if rmeta else [],
        )
        cat_id = _nid("category", cat_label)
        graph.add_node(cat_id, "category", cat_label, slug=cat_label)
        graph.add_edge(paper_id, cat_id, "in_category")

        for m_slug in methods:
            graph.add_edge(paper_id, _nid("method", m_slug), "uses_method")

        if rmeta:
            sk_name = str(rmeta["skill_name"])
            sk_id = _nid("skill", sk_name)
            graph.add_node(
                sk_id, "skill", sk_name,
                slug=sk_name, paper_slug=slug,
                category=rmeta.get("category"),
                ciphers=list(rmeta.get("ciphers") or []),
                scope_boundary=rmeta.get("scope_boundary"),
                path=f"kb/skills/{sk_name}/SKILL.md",
                verified=True,
            )
            graph.add_edge(paper_id, sk_id, "reproduced_by")
            for c_slug in rmeta.get("ciphers") or []:
                c_id = _nid("cipher", str(c_slug).lower())
                if c_id in graph.nodes:
                    graph.add_edge(paper_id, c_id, "analyzes")
                    if methods:
                        lineage_buckets[(str(c_slug).lower(), methods[0])].append(
                            (int(item.get("year") or 2026), slug)
                        )

    # Second pass: now that all paper nodes exist, link papers to foundational hubs
    # of their primary method and chronological predecessors within each (cipher, method) bucket.
    for item in paper_rows:
        slug = str(item["slug"])
        paper_id = _nid("paper", slug)
        methods = graph.nodes[paper_id]["meta"].get("methods") or []
        if methods:
            hub_slug = FOUNDATIONAL_HUBS.get(methods[0])
            if hub_slug and hub_slug != slug:
                hub_id = _nid("paper", hub_slug)
                if hub_id in graph.nodes:
                    graph.add_edge(paper_id, hub_id, "extends")

    for (_c_slug, _m_slug), members in lineage_buckets.items():
        if len(members) < 2:
            continue
        ordered = sorted(set(members), key=lambda t: (t[0], t[1]))
        for idx in range(1, len(ordered)):
            prev_slug = ordered[idx - 1][1]
            curr_slug = ordered[idx][1]
            graph.add_edge(_nid("paper", curr_slug), _nid("paper", prev_slug), "extends")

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
        tpl_methods = classify_paper_methods({
            "slug": item.get("slug"),
            "title": item.get("name"),
            "abstract": item.get("description"),
            "notes": item.get("tags"),
            "category": item.get("category"),
            "subcategory": item.get("solver"),
        })
        for m_slug in tpl_methods:
            graph.add_edge(template_id, _nid("method", m_slug), "uses_method")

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

    # Standards -> cipher edges via the same alias-aware matcher used by the UI.
    try:
        from . import kb as kb_lib

        all_stds = kb_lib.list_standards(conn)
        for row in ciphers:
            slug = str(row["slug"])
            for standard in kb_lib.standards_for_cipher(conn, slug, str(row.get("name") or slug), standards=all_stds):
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
        "skill": "#d1fae5", "method": "#ede9fe", "category": "#fce7f3",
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

    standard_counts: Dict[str, int] = {}
    all_stds_for_gaps = kb.list_standards(conn)
    for row in cipher_rows:
        slug = str(row["slug"])
        try:
            standard_counts[slug] = len(
                kb.standards_for_cipher(conn, slug, str(row.get("name") or slug), standards=all_stds_for_gaps)
            )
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

        score = sum(int(f["weight"]) for f in flags)
        if any(f["id"] == "no_verified_attack" for f in flags):
            recommendation = "先补核验攻击记录：读原文，填轮数/复杂度/概率，保持 verified=false 直到核对完毕。"
        elif any(f["id"] == "no_capability" for f in flags):
            recommendation = "先实现该算法的搜索与独立复核，再接基准。"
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
        "`platform_behind_benchmark`(2)、其余(1)。不要把分数当成论文指标。",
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


def build_paper_knowledge_graph(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Build a dedicated All-Papers Knowledge Graph covering 100% of KB papers,
    their reproduction skills, cryptanalysis methods, target ciphers, categories,
    linked attacks, and chronological research-lineage relations.
    """
    from .config import ROOT

    full = build(conn, include_evidence=False)
    receipts_path = ROOT / "data" / "repro_all_results.json"
    if not receipts_path.exists():
        receipts_path = ROOT / "data" / "repro_534_results.json"
    if not receipts_path.exists():
        receipts_path = ROOT / "data" / "repro_498_results.json"
    receipts: Dict[str, Any] = {}
    if receipts_path.exists():
        try:
            receipts = json.loads(receipts_path.read_text(encoding="utf-8"))
        except Exception:
            receipts = {}

    from .analysis import paper_repro_suite as _prs

    paper_meta_by_slug = {
        str(r["slug"]): dict(r) for r in query(conn, "SELECT * FROM papers")
    }
    tier_by_slug = {
        slug: _prs.classify_reproduction_tier(slug, meta)
        for slug, meta in _prs.REPRODUCTIONS.items()
    }
    keep_types = {"paper", "cipher", "method", "skill", "category"}
    nodes = []
    keep_ids: Set[str] = set()
    for n in full.nodes.values():
        if n["type"] not in keep_types:
            continue
        node_copy = {
            "id": n["id"],
            "type": n["type"],
            "label": n["label"],
            "meta": dict(n["meta"]),
        }
        if n["type"] == "paper":
            slug = n["meta"].get("slug")
            db_p = paper_meta_by_slug.get(slug, {})
            rec = receipts.get(slug, {})
            tier_info = tier_by_slug.get(slug) or {
                "repro_tier": "tier3_component_or_mechanism",
                "repro_tier_short": "Tier-3",
                "repro_tier_label": "Tier 3 · 核心组件性质 / 数学边界与设计机理验证",
            }
            node_copy["repro_tier"] = tier_info["repro_tier"]
            node_copy["repro_tier_short"] = tier_info["repro_tier_short"]
            node_copy["meta"].update(tier_info)
            node_copy["meta"]["abstract"] = _clean(db_p.get("abstract") or "", 500)
            node_copy["meta"]["notes"] = _clean(db_p.get("notes") or "", 300)
            if rec:
                node_copy["meta"]["elapsed_seconds"] = rec.get("elapsed_seconds")
                node_copy["meta"]["verified"] = bool(rec.get("verified"))
                node_copy["meta"]["metrics"] = rec.get("metrics") or {}
        nodes.append(node_copy)
        keep_ids.add(n["id"])

    edges = [
        e for e in full.edges.values()
        if e["source"] in keep_ids and e["target"] in keep_ids
    ]

    degree: Counter = Counter()
    for e in edges:
        degree[e["source"]] += 1
        degree[e["target"]] += 1

    paper_nodes = [n for n in nodes if n["type"] == "paper"]
    isolated_papers = [n["id"] for n in paper_nodes if degree[n["id"]] == 0]
    reproduced_papers = sum(1 for n in paper_nodes if n["meta"].get("reproduced"))
    verified_papers = sum(1 for n in paper_nodes if n["meta"].get("verified"))

    # Analytics: method distribution, cipher x method matrix, era timeline, top paper hubs
    method_counts: Counter = Counter()
    cipher_counts: Counter = Counter()
    era_counts: Counter = Counter()
    tier_counts: Counter = Counter()
    cipher_method_matrix: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for p in paper_nodes:
        tier_counts[str(p.get("repro_tier_short") or "Tier-3")] += 1
        yr = p["meta"].get("year")
        if isinstance(yr, int):
            if yr < 2005:
                era = "1990-2004 (奠基期)"
            elif yr < 2015:
                era = "2005-2014 (标准化与自动化)"
            elif yr < 2021:
                era = "2015-2020 (轻量级与连通表)"
            elif yr < 2025:
                era = "2021-2024 (SAT/MILP/AO/神经)"
            else:
                era = "2025-2026 (前沿与AI密码分析)"
        else:
            era = "未知年份"
        era_counts[era] += 1
        ms = p["meta"].get("methods") or []
        cs = p["meta"].get("repro_ciphers") or []
        for m in ms:
            method_counts[m] += 1
        for c in cs:
            cipher_counts[c] += 1
            for m in ms:
                cipher_method_matrix[c][m] += 1

    top_papers = sorted(paper_nodes, key=lambda n: (-degree[n["id"]], n["id"]))[:20]
    top_ciphers = sorted(
        [n for n in nodes if n["type"] == "cipher"],
        key=lambda n: (-degree[n["id"]], n["id"]),
    )[:20]

    return {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "node_types": dict(sorted(Counter(n["type"] for n in nodes).items())),
            "edge_types": dict(sorted(Counter(e["type"] for e in edges).items())),
            "total_papers": len(paper_nodes),
            "reproduced_papers": reproduced_papers,
            "verified_papers": verified_papers,
            "isolated_papers": len(isolated_papers),
            "reproduction_coverage_pct": round(100.0 * reproduced_papers / max(1, len(paper_nodes)), 2),
        },
        "analytics": {
            "method_counts": dict(sorted(method_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "method_labels": {k: v["label"] for k, v in METHOD_TAXONOMY.items()},
            "cipher_counts": dict(sorted(cipher_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "era_counts": dict(era_counts),
            "repro_tiers": dict(sorted(tier_counts.items())),
            "cipher_method_matrix": {
                c: dict(ms) for c, ms in sorted(cipher_method_matrix.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))[:30]
            },
            "top_paper_hubs": [
                {"id": n["id"], "slug": n["meta"]["slug"], "title": n["label"], "year": n["meta"].get("year"), "degree": degree[n["id"]]}
                for n in top_papers
            ],
            "top_cipher_hubs": [
                {"id": n["id"], "slug": n["meta"]["slug"], "name": n["label"], "degree": degree[n["id"]]}
                for n in top_ciphers
            ],
        },
    }
