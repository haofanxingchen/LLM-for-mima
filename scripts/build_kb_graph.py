"""Build the persistent KB knowledge-graph artifacts.

Writes:
- kb/graph/knowledge_graph.json (full derived graph, including evidence nodes)
- kb/graph/graph_manifest.yaml (stats/manifest)
- kb/graph/methods_overview.mmd (teacher A-K categories -> method cards)
- docs/knowledge-graph-snapshot.md

SQLite remains the source of truth; these files are derived KB content.
"""
from __future__ import annotations
import datetime as dt
import json
from pathlib import Path
import yaml

from symagent import graph
from symagent.config import ROOT
from symagent.db import init_db, query

def main() -> None:
    conn = init_db()
    report = graph.build_dict(conn, include_evidence=True)
    out_dir = ROOT / "kb" / "graph"
    out_dir.mkdir(parents=True, exist_ok=True)
    generated = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    json_path = out_dir / "knowledge_graph.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest = {
        "generated_at": generated,
        "source": "SQLite + kb/exploration/*.yaml (derived view; SQLite is source of truth)",
        "include_evidence": True,
        "stats": report.get("stats", {}),
        "artifacts": {
            "json": "kb/graph/knowledge_graph.json",
            "manifest": "kb/graph/graph_manifest.yaml",
            "methods_overview": "kb/graph/methods_overview.mmd",
            "snapshot_doc": "docs/knowledge-graph-snapshot.md",
        },
    }
    (out_dir / "graph_manifest.yaml").write_text(
        yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False), encoding="utf-8"
    )
    # Compact Mermaid overview: categories -> method cards.
    nodes = {n["id"]: n for n in report.get("nodes", [])}
    lines = ["flowchart LR"]
    cats = [n for n in report.get("nodes", []) if n["type"] == "category"]
    for c in sorted(cats, key=lambda x: x["id"]):
        cid = "cat_" + c["id"].split(":")[-1]
        lines.append(f'  {cid}["{c["label"]}"]')
    for e in report.get("edges", []):
        if e["type"] != "in_category":
            continue
        s, t = nodes.get(e["source"]), nodes.get(e["target"])
        if not s or not t or s["type"] != "method_card" or t["type"] != "category":
            continue
        mid = "mc_" + s["id"].split(":", 1)[-1].replace("-", "_")
        cid = "cat_" + t["id"].split(":")[-1]
        lines.append(f'  {cid} --> {mid}["{s["label"]}"]')
    (out_dir / "methods_overview.mmd").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (ROOT / "docs" / "knowledge-graph-snapshot.md").write_text(
        graph.graph_markdown(report), encoding="utf-8"
    )
    print(json.dumps({
        "nodes": report["stats"]["nodes"],
        "edges": report["stats"]["edges"],
        "json_bytes": json_path.stat().st_size,
        "artifacts": [str(json_path), str(out_dir / "graph_manifest.yaml"), str(out_dir / "methods_overview.mmd")],
    }, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
