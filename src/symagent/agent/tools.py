from __future__ import annotations

import datetime as dt
import json
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from .. import (async_compute, campaign, capabilities, contracts, distinguisher, evidence, frontier,
                game, graph, kb, kb_extract, library, living_memory, memory, plans, roles)
from .. import skills as skills_lib
from ..analysis.registry import run_search
from ..config import KB_DIR, WORKSPACE_DIR, sandbox_env
from ..research import context as context_lib
from ..research import pipeline


TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "search_kb",
            "description": "Search the symmetric-cryptography knowledge base (ciphers, papers, attack records, code templates).",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "default": 10}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_cipher",
            "description": "Get the full structured record for one cipher, including variants, S-boxes, test vectors and benchmark attacks.",
            "parameters": {
                "type": "object",
                "properties": {"slug": {"type": "string", "description": "e.g. present, speck, sm4, aes"}},
                "required": ["slug"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_method_card",
            "description": "Get an executable methodology card (applicability, workflow, complexity model, modeling recipe, verifier, pitfalls, tools, papers). Use this before choosing a search method.",
            "parameters": {
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "e.g. differential, linear, impossible-differential, integral-division-property, key-recovery-stitching"},
                },
                "required": ["slug"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_method_cards",
            "description": "List method cards, optionally filtered by teacher category A-K or implementation status.",
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {"type": "string", "description": "A..K"},
                    "status": {"type": "string", "description": "implemented/partial/reference-only/planned"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_capabilities",
            "description": "Return the platform capability matrix: cipher, method, engine, kind, verifier and status.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_research_context",
            "description": "Build a budgeted, provenance-aware knowledge pack for one cipher/method or an open-ended goal. Call this before planning: it includes capabilities, verified benchmarks, gap radar, recent experiments, research memory, papers, standards, templates and the claim contract.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "description": "e.g. present, gift, sm4; optional if goal can infer it"},
                    "method": {"type": "string", "description": "differential/linear/differential-hull/linear-hull/sample"},
                    "goal": {"type": "string"},
                    "budget_chars": {"type": "integer", "default": 12000},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_knowledge_graph",
            "description": "Return a typed neighbourhood around a KB node (cipher/paper/attack/standard/experiment/plan/hypothesis) plus provenance edges; or the global graph stats when focus is omitted.",
            "parameters": {
                "type": "object",
                "properties": {
                    "focus": {"type": "string", "description": "e.g. cipher:sm4, paper:<slug>, or a numeric experiment id"},
                    "depth": {"type": "integer", "default": 2},
                    "max_nodes": {"type": "integer", "default": 80},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_research_memory",
            "description": "Return active research memory (results, lessons, decisions) relevant to a cipher/method so the agent does not repeat failed configurations.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string"},
                    "method": {"type": "string"},
                    "limit": {"type": "integer", "default": 10},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_claim_contract",
            "description": "Check whether an experiment's evidence supports its claimed result: independent verification, evidence bundle, benchmark/novelty, reproduction and forbidden phrases. Read-only unless record=true.",
            "parameters": {
                "type": "object",
                "properties": {
                    "experiment": {"type": "string", "description": "experiment id or slug"},
                    "record": {"type": "boolean", "default": False},
                },
                "required": ["experiment"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "extract_kb_record",
            "description": "Propose structured attack-record candidates from paper abstracts. Candidates are always unverified and never enter the attacks table automatically.",
            "parameters": {
                "type": "object",
                "properties": {
                    "paper": {"type": "string", "description": "paper slug or title fragment"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "default": 3},
                    "engine": {"type": "string", "enum": ["auto", "llm", "heuristic"], "default": "auto"},
                    "apply": {"type": "boolean", "default": False, "description": "write candidates.yaml (still unverified)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "start_game",
            "description": "Start a local security game (differential, scaled TKR, or IND-CPA) with a hidden-key oracle held by a separate controller process.",
            "parameters": {
                "type": "object",
                "properties": {
                    "game_type": {"type": "string", "enum": ["differential", "tkr", "ind-cpa"], "default": "differential"},
                    "cipher": {"type": "string", "enum": ["gift", "present", "speck"], "default": "gift"},
                    "rounds": {"type": "integer", "default": 4},
                    "variant": {"type": "string", "description": "SPECK variant, e.g. SPECK32/64"},
                    "key_bits": {"type": "integer", "description": "scaled TKR key space, default 16"},
                    "trials": {"type": "integer", "default": 20},
                    "threshold_log2": {"type": "number", "description": "e.g. -16; default -4*rounds"},
                    "query_budget": {"type": "integer", "default": 2000},
                    "samples": {"type": "integer", "default": 30000},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "game_query",
            "description": "Query the reduced-round GIFT-64 challenge oracle with one chosen plaintext (16 hex chars).",
            "parameters": {
                "type": "object",
                "properties": {
                    "session": {"type": "string"},
                    "plaintext": {"type": "string", "description": "16 hex chars"},
                },
                "required": ["session", "plaintext"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "game_submit",
            "description": "Submit input/output differential for the challenge; verifier samples fresh plaintexts and checks the Wilson 95% lower bound against the threshold.",
            "parameters": {
                "type": "object",
                "properties": {
                    "session": {"type": "string"},
                    "input_diff": {"type": "string"},
                    "output_diff": {"type": "string"},
                    "samples": {"type": "integer", "default": 30000},
                },
                "required": ["session", "input_diff", "output_diff"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "game_submit_key",
            "description": "TKR game: submit a recovered full cipher key (scaled key space).",
            "parameters": {
                "type": "object",
                "properties": {
                    "session": {"type": "string"},
                    "key_hex": {"type": "string"},
                },
                "required": ["session", "key_hex"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "game_challenge",
            "description": "IND-CPA game: submit two equal-length messages and receive a challenge ciphertext.",
            "parameters": {
                "type": "object",
                "properties": {
                    "session": {"type": "string"},
                    "m0": {"type": "string"},
                    "m1": {"type": "string"},
                },
                "required": ["session", "m0", "m1"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "game_guess",
            "description": "IND-CPA game: guess whether the challenge encrypts m0 (0) or m1 (1).",
            "parameters": {
                "type": "object",
                "properties": {
                    "session": {"type": "string"},
                    "bit": {"type": "integer", "enum": [0, 1]},
                },
                "required": ["session", "bit"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "game_replay",
            "description": "Replay a submitted differential on fresh independent keys and report the win rate.",
            "parameters": {
                "type": "object",
                "properties": {
                    "session": {"type": "string"},
                    "trials": {"type": "integer", "default": 3},
                },
                "required": ["session"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_differential",
            "description": "Run the built-in SAT differential-characteristic search for one reduced-round target. Returns a verified trail if available.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "default": "present"},
                    "rounds": {"type": "integer"},
                    "objective": {"type": "string", "enum": ["weight", "active"], "default": "weight"},
                    "timeout": {"type": "number", "default": 60},
                },
                "required": ["rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "evaluate_distinguisher",
            "description": "Statistically evaluate a differential or linear distinguisher with fresh keys and held-out samples. Returns confirmed/candidate_only/no_signal/inconclusive_low_data; use it before claiming a distinguisher works.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "description": "e.g. present, gift, speck, simon"},
                    "variant": {"type": "string", "description": "e.g. SPECK32/64, SIMON32/64"},
                    "rounds": {"type": "integer"},
                    "method": {"type": "string", "enum": ["differential", "linear"], "default": "differential"},
                    "input_diff": {"type": "string"},
                    "output_diff": {"type": "string"},
                    "input_mask": {"type": "string"},
                    "output_mask": {"type": "string"},
                    "samples": {"type": "integer", "default": 20000},
                    "seed": {"type": "integer"},
                    "key": {"type": "string", "description": "optional fixed key hex"},
                    "record": {"type": "boolean", "default": False, "description": "record experiment + evidence"},
                },
                "required": ["cipher", "method"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_experiment",
            "description": "Run a full recorded experiment (plan -> search -> verify -> database -> report) for a range of rounds.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "default": "present"},
                    "method": {"type": "string", "default": "differential"},
                    "max_rounds": {"type": "integer", "default": 4},
                    "objective": {"type": "string", "enum": ["weight", "active"], "default": "weight"},
                    "timeout": {"type": "number", "default": 30},
                },
                "required": ["cipher", "max_rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_experiments",
            "description": "List recent experiments stored in the platform database.",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "default": 10}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_experiment",
            "description": "Get one experiment with runs, results, benchmark comparison and report path.",
            "parameters": {
                "type": "object",
                "properties": {"ident": {"type": "string", "description": "numeric id or slug"}},
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a UTF-8 text file inside the agent workspace.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a UTF-8 text file inside the agent workspace.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_python",
            "description": "Execute a short Python script inside the agent workspace and return stdout/stderr. Use for experiments and solver prototypes.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "timeout": {"type": "number", "default": 120},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "frontier_scan",
            "description": "Scan recent literature by direction (differential, linear, hash, LLM, ARX, ...) and return titles/links.",
            "parameters": {
                "type": "object",
                "properties": {
                    "since": {"type": "string", "default": "2025-01-01"},
                    "limit": {"type": "integer", "default": 5},
                    "query": {"type": "string", "description": "optional custom query"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_hypotheses",
            "description": "List current autonomy hypotheses with status, score and recent result.",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "default": 20}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "propose_hypothesis",
            "description": "Append a reviewable research hypothesis to kb/exploration/agent-hypotheses.yaml.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "target": {"type": "string"},
                    "idea": {"type": "string"},
                    "why": {"type": "string"},
                    "next_step": {"type": "string"},
                    "risk": {"type": "string", "enum": ["low", "medium", "high"], "default": "medium"},
                },
                "required": ["title", "target", "idea", "why", "next_step"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "propose_task",
            "description": "Append a concrete research/engineering task to kb/exploration/agent-tasks.yaml.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "priority": {"type": "string", "enum": ["P0", "P1", "P2"], "default": "P1"},
                },
                "required": ["title", "description"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_hull",
            "description": "Run PRESENT/GIFT/SIMON trail-clustering lower-bound estimate.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "enum": ["present", "gift", "simon"], "default": "present"},
                    "method": {"type": "string", "enum": ["differential", "linear"], "default": "differential"},
                    "rounds": {"type": "integer", "default": 4},
                    "max_trails": {"type": "integer", "default": 4},
                    "same_weight": {"type": "boolean", "default": False},
                    "endpoint_attempts": {"type": "integer", "default": 1},
                    "timeout": {"type": "number", "default": 60},
                },
                "required": ["cipher", "rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "sample_diff",
            "description": "Record a GPU/CPU Monte Carlo estimate of a fixed GIFT-64 differential probability (experiment + report + evidence).",
            "parameters": {
                "type": "object",
                "properties": {
                    "rounds": {"type": "integer"},
                    "input_diff": {"type": "string"},
                    "output_diff": {"type": "string"},
                    "samples": {"type": "integer", "default": 1000000},
                    "device": {"type": "string", "enum": ["auto", "cuda", "cpu"], "default": "auto"},
                },
                "required": ["rounds", "input_diff", "output_diff"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_gpu",
            "description": "Report PyTorch/CUDA availability and device names.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_plan",
            "description": "Create a structured research plan (proposed) for later platform execution.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "spec": {"type": "object", "description": "structured spec, e.g. {type: research, cipher, method, max_rounds, engine}"},
                    "notes": {"type": "string"},
                },
                "required": ["title", "spec"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_plans",
            "description": "List research plans and their statuses.",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "default": 20}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_approved_plans",
            "description": "Execute a bounded queue of human-approved plans in one call.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "default": 5},
                    "timeout": {"type": "number", "default": 60},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_plan",
            "description": "Execute a structured plan by id or slug; records experiment and evidence.",
            "parameters": {
                "type": "object",
                "properties": {"ident": {"type": "string"}, "timeout": {"type": "number", "default": 60}},
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "scaffold_plan",
            "description": "Create an editable model.py skeleton in workspace/plans/<slug> for a needs_model plan.",
            "parameters": {
                "type": "object",
                "properties": {"ident": {"type": "string", "description": "plan id or slug"}},
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_plan",
            "description": "Get one plan with its spec, status and evidence.",
            "parameters": {
                "type": "object",
                "properties": {"ident": {"type": "string", "description": "plan id or slug"}},
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fill_plan",
            "description": "Ask the configured LLM to fill a scaffolded needs_model plan's model.py, optionally execute it and repair failures.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ident": {"type": "string", "description": "plan id or slug"},
                    "run": {"type": "boolean", "default": True},
                    "attempts": {"type": "integer", "default": 2},
                    "timeout": {"type": "number", "default": 120},
                    "max_seconds": {"type": "number", "default": 600},
                    "max_tokens": {"type": "integer", "default": 12000},
                },
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify_evidence",
            "description": "Re-hash an evidence file and report whether its recorded sha256 still matches.",
            "parameters": {
                "type": "object",
                "properties": {"evidence_id": {"type": "integer"}},
                "required": ["evidence_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_evidence",
            "description": "List evidence records for an experiment or plan.",
            "parameters": {
                "type": "object",
                "properties": {
                    "experiment_id": {"type": "integer"},
                    "plan_id": {"type": "integer"},
                    "limit": {"type": "integer", "default": 20},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "start_campaign",
            "description": "Ask the LLM research director to turn a goal into 2-4 structured, executeable campaign steps.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "goal": {"type": "string"},
                    "steps": {"type": "integer", "default": 3},
                },
                "required": ["title", "goal"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_campaign",
            "description": "Execute one or more steps of a campaign, with automatic approval only when autonomous=true.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ident": {"type": "string"},
                    "steps": {"type": "integer", "default": 1},
                    "autonomous": {"type": "boolean", "default": False},
                    "fill": {"type": "boolean", "default": False},
                    "timeout": {"type": "number", "default": 90},
                },
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "campaign_tree",
            "description": "Return the campaign plan tree, node statuses, scores and best leaf.",
            "parameters": {
                "type": "object",
                "properties": {"ident": {"type": "string"}},
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "load_skill",
            "description": "Load the full text of a role skill pack (SKILL.md) from kb/skills, e.g. cryptanalytic-hypothesis, compute-engineering, knowledge-steward, literature-scout, zero-import-verification, paradigm-shift, distillation-curation.",
            "parameters": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "living_memory_read",
            "description": "Read the bounded shared living memory layers visible to the current role (PRIMITIVES / SYMBOLIC_CARDS / GRAVEYARD / ASSUMPTIONS / ACTIVE_LEDGER / CAMPAIGN_SUMMARY), with byte caps.",
            "parameters": {
                "type": "object",
                "properties": {"name": {"type": "string", "description": "optional single layer name; omit to read all visible layers"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "living_memory_append",
            "description": "Append one compact line to a bounded living-memory file (standard-isolation roles only). Fails with an actionable budget error if the hard UTF-8 byte cap would be exceeded; archive superseded lines first.",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "SYMBOLIC_CARDS/GRAVEYARD/ASSUMPTIONS/ACTIVE_LEDGER/CAMPAIGN_SUMMARY/PRIMITIVES"},
                    "text": {"type": "string"},
                    "kind": {"type": "string", "description": "optional K1/K2/K3 when writing SYMBOLIC_CARDS"},
                },
                "required": ["name", "text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "library_search",
            "description": "Search the local full-text paper archive (data/library) by keyword; returns page-level hits with snippets and page numbers.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "default": 8},
                    "paper": {"type": "string", "description": "optional paper id prefix/slug/title filter"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "library_read",
            "description": "Read specific pages (e.g. '1,3-5') of an archived paper with [Page N] markers. Only user-archived local documents are readable.",
            "parameters": {
                "type": "object",
                "properties": {
                    "paper": {"type": "string", "description": "paper id prefix, paper_slug or title fragment"},
                    "pages": {"type": "string", "description": "optional page spec like 1,3-5"},
                    "max_chars": {"type": "integer", "default": 12000},
                },
                "required": ["paper"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "library_cards",
            "description": "List reviewed knowledge cards distilled from library papers (default only approved cards).",
            "parameters": {
                "type": "object",
                "properties": {
                    "paper": {"type": "string"},
                    "status": {"type": "string", "default": "approved"},
                    "limit": {"type": "integer", "default": 20},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "library_card_add",
            "description": "Create a pending knowledge card for an archived paper. Cards stay pending until approved by a reviewer; never mark your own unverified summary as approved.",
            "parameters": {
                "type": "object",
                "properties": {
                    "paper": {"type": "string"},
                    "title": {"type": "string"},
                    "body": {"type": "string"},
                    "pages": {"type": "string", "description": "cited page range, e.g. 3-4"},
                },
                "required": ["paper", "title", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_compute_job",
            "description": "Submit an asynchronous long-running Python/SAT job in an isolated job directory (stdout/stderr captured, timeout enforced, artifacts in SYMAGENT_OUTPUT_DIR). Returns a job_id immediately; poll with get_compute_job. Duplicate active code+args are rejected.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python script to execute"},
                    "label": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                    "timeout": {"type": "number", "default": 600},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_compute_job",
            "description": "Get status, stdout/stderr tails, result JSON and output file list for an async compute job.",
            "parameters": {
                "type": "object",
                "properties": {"job_id": {"type": "string"}},
                "required": ["job_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_compute_jobs",
            "description": "List recent asynchronous compute jobs and their statuses.",
            "parameters": {
                "type": "object",
                "properties": {"status": {"type": "string"}, "limit": {"type": "integer", "default": 10}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cancel_compute_job",
            "description": "Cancel a queued/running asynchronous compute job (kills its process tree).",
            "parameters": {
                "type": "object",
                "properties": {"job_id": {"type": "string"}},
                "required": ["job_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_sbox",
            "description": "SboxAnalyzer-style S-box cryptographic profiler: DDT uniformity, LAT linearity/nonlinearity, BCT/FBCT uniformity, UBCT/LBCT sum invariants, DLCT max correlation, algebraic degree, fixed points, involution, and optional minimized SAT CNF clauses + MILP linear inequalities.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "description": "e.g. present, gift, skinny, prince, sm4, aes"},
                    "table": {"type": "array", "items": {"type": "integer"}, "description": "optional explicit S-box permutation table"},
                    "include_tables": {"type": "boolean", "default": False, "description": "include full DDT/LAT/BCT/FBCT/DLCT matrices (4-bit S-boxes only)"},
                    "export_constraints": {"type": "string", "enum": ["", "ddt", "lat", "bct", "fbct", "dlct"], "default": "", "description": "export minimized SAT CNF clauses and MILP inequalities for this table (<=4-bit S-box)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_impossible_differential",
            "description": "Prove a fixed input/output differential impossible via CP-SAT infeasibility, or search single-bit impossible differentials across 7 SPN ciphers (present/gift/rectangle/skinny/led/midori/prince).",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string"},
                    "rounds": {"type": "integer"},
                    "input_diff": {"type": "string", "description": "optional hex input difference; omit to search single-bit pairs"},
                    "output_diff": {"type": "string", "description": "optional hex output difference"},
                    "max_pairs": {"type": "integer", "default": 32},
                    "timeout": {"type": "number", "default": 20.0},
                },
                "required": ["cipher", "rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_division_property",
            "description": "Bit-based division-property integral distinguisher search (supports both bit-permutation and GF(2) linear-layer SPNs: present/gift/rectangle/skinny/led/midori/prince).",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string"},
                    "rounds": {"type": "integer"},
                    "active_bits": {"type": "string", "default": "0-15", "description": "range or comma list e.g. '0-15' or '0,1,2,3'"},
                    "bits": {"type": "string", "description": "optional subset of output bits to check e.g. '0-7'"},
                    "timeout": {"type": "number", "default": 15.0},
                },
                "required": ["cipher", "rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_boomerang",
            "description": "Search a boomerang characteristic or 1-round BCT sandwich distinguisher (middle_rounds=1 uses EUROCRYPT 2018 BCT switching with independent BCT verification) for present/gift/rectangle/skinny/led/midori/prince.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string"},
                    "upper_rounds": {"type": "integer"},
                    "lower_rounds": {"type": "integer"},
                    "middle_rounds": {"type": "integer", "enum": [0, 1], "default": 1},
                    "timeout": {"type": "number", "default": 30.0},
                },
                "required": ["cipher", "upper_rounds", "lower_rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_differential_linear",
            "description": "Search a differential-linear distinguisher or 1-round DLCT middle-layer distinguisher (middle_rounds=1 uses EUROCRYPT 2019 DLCT with independent verification) for present/gift/rectangle/skinny/led/midori/prince.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string"},
                    "differential_rounds": {"type": "integer"},
                    "linear_rounds": {"type": "integer"},
                    "middle_rounds": {"type": "integer", "enum": [0, 1], "default": 1},
                    "timeout": {"type": "number", "default": 30.0},
                },
                "required": ["cipher", "differential_rounds", "linear_rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "plan_key_recovery",
            "description": "Compute a transparent key-recovery cost plan (active recovery S-boxes, guessed key bits, Data/Time/Memory, brute-force gain) from an SPN differential trail.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string"},
                    "rounds": {"type": "integer"},
                    "key_bits": {"type": "integer", "default": 128},
                    "recovery_rounds": {"type": "integer", "default": 1},
                    "target_pairs": {"type": "integer", "default": 2},
                    "timeout": {"type": "number", "default": 30.0},
                },
                "required": ["cipher", "rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "estimate_attack_cost",
            "description": "Estimate Data/Time/Memory complexity and brute-force gain for a distinguisher or KB attack record.",
            "parameters": {
                "type": "object",
                "properties": {
                    "attack_id": {"type": "integer", "description": "optional KB attack record ID"},
                    "cipher": {"type": "string"},
                    "method": {"type": "string", "default": "differential"},
                    "probability_log2": {"type": "number"},
                    "key_bits": {"type": "integer"},
                    "block_bits": {"type": "integer"},
                    "guessed_key_bits": {"type": "integer", "default": 0},
                    "distinguisher_rounds": {"type": "integer", "default": 1},
                    "key_recovery_rounds": {"type": "integer", "default": 0},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "living_memory_archive",
            "description": "Archive lines from a capped living-memory file (e.g. GRAVEYARD, SYMBOLIC_CARDS) into ARCHIVE_LOG.md to free byte budget before appending.",
            "parameters": {
                "type": "object",
                "properties": {
                    "layer": {"type": "string", "description": "GRAVEYARD/SYMBOLIC_CARDS/ASSUMPTIONS/ACTIVE_LEDGER/CAMPAIGN_SUMMARY/PRIMITIVES"},
                    "matcher": {"type": "string", "description": "optional substring filter; if omitted, archives all body lines of that layer"},
                },
                "required": ["layer"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_skills",
            "description": "Search the 1,100+ skill playbooks (including paper-reproduction playbooks for AES, PRESENT, GIFT, BCT, DLCT, Division Property, MITM, ARX, Hash, Stream, Masking, and Committing AEAD) by keyword or tag, then call load_skill to read the full playbook.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "keywords e.g. 'aes division', 'bct boomerang', 'skinny', 'trivium cube'"},
                    "tag": {"type": "string", "description": "optional tag filter"},
                    "limit": {"type": "integer", "default": 10},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "solve_guess_and_determine",
            "description": "Autoguess-inspired CP-SAT solver for minimal guess-and-determine basis and key-schedule bridges. Accepts symmetric relations (vars: any k-1 determines the k-th) and directed relations (inputs -> output), with independent forward-propagation verification.",
            "parameters": {
                "type": "object",
                "properties": {
                    "relations": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "list of {name, vars, symmetric:true} or {name, inputs, output}",
                    },
                    "known": {"type": "array", "items": {"type": "string"}, "default": []},
                    "targets": {"type": "array", "items": {"type": "string"}},
                    "max_steps": {"type": "integer", "default": 10},
                    "timeout": {"type": "number", "default": 20.0},
                },
                "required": ["relations"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "evaluate_avalanche",
            "description": "CLAASP-style empirical Avalanche, Strict Avalanche Criterion (SAC) max deviation, and diffusion completeness evaluator on any implemented block cipher (optionally reduced rounds).",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "description": "e.g. present, gift, aes, sm4, speck, prince"},
                    "rounds": {"type": "integer", "description": "optional reduced round count (if supported by cipher)"},
                    "mode": {"type": "string", "enum": ["plaintext", "key"], "default": "plaintext"},
                    "trials": {"type": "integer", "default": 64},
                    "max_input_bits": {"type": "integer", "description": "optional cap on tested input bits for fast probes"},
                },
                "required": ["cipher"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_zero_correlation",
            "description": "Formally prove a fixed input/output linear mask pair has strictly zero correlation via LAT/L^T CP-SAT infeasibility (or search single-bit zero-correlation masks) across 7 SPN ciphers.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string"},
                    "rounds": {"type": "integer"},
                    "input_mask": {"type": "string", "description": "optional hex input linear mask; omit to search single-bit pairs"},
                    "output_mask": {"type": "string", "description": "optional hex output linear mask"},
                    "max_pairs": {"type": "integer", "default": 32},
                    "timeout": {"type": "number", "default": 20.0},
                },
                "required": ["cipher", "rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_cube_attack",
            "description": "Run Dinur-Shamir Cube Attack & BLR superpoly linearity testing with fresh-key verification on reduced-round Trivium, Grain-128, or Grain-128AEAD.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "enum": ["trivium", "grain-128", "grain-128aead"]},
                    "rounds": {"type": "integer", "description": "reduced initialization clocks (e.g. 200-400 for trivium, 40-100 for grain)"},
                    "cube_size": {"type": "integer", "default": 3},
                    "max_cubes": {"type": "integer", "default": 24},
                },
                "required": ["cipher", "rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_sha2_diff",
            "description": "Run pure-Python hashlib-verified SHA-256 / SHA-512 step-reduced differential probes or exact single-step message modification (steps 0..15).",
            "parameters": {
                "type": "object",
                "properties": {
                    "algorithm": {"type": "string", "enum": ["sha256", "sha512"], "default": "sha256"},
                    "mode": {"type": "string", "enum": ["diff", "modify"], "default": "diff"},
                    "steps": {"type": "integer", "default": 8},
                    "step": {"type": "integer", "default": 0, "description": "target step 0..15 for message modification"},
                    "target_a": {"type": "string", "default": "12345678", "description": "hex target working register a for modify mode"},
                    "samples": {"type": "integer", "default": 64},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_rotational_xor",
            "description": "Compute exact O(n) Ashur-Liu Rotational-XOR (RX) modular-addition probability and/or evaluate a fresh-key RX distinguisher on reduced-round SPECK32/64.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rounds": {"type": "integer", "default": 3},
                    "gamma": {"type": "integer", "default": 1},
                    "samples": {"type": "integer", "default": 4096},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_cipher_dag",
            "description": "CLAASP-style unified CipherDAG IR compiler: builds a DAG for present/gift/rectangle/skinny/led/midori/prince/speck32/alzette/lblock-feistel and runs CP-SAT differential + exact CP-SAT linear (Wallen MOD_ADD) + Autoguess minimal guess-basis + statistical avalanche/SAC/BIC tests.",
            "parameters": {
                "type": "object",
                "properties": {
                    "preset": {"type": "string", "default": "present"},
                    "rounds": {"type": "integer", "default": 2},
                    "run_differential": {"type": "boolean", "default": True},
                    "run_linear": {"type": "boolean", "default": True},
                    "run_autoguess": {"type": "boolean", "default": True},
                    "run_stats": {"type": "boolean", "default": True},
                    "timeout": {"type": "number", "default": 20.0},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_paper_reproductions",
            "description": "List all 80 registered runnable paper reproductions with paper slug, skill name, category, target ciphers, and strict scope boundary.",
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {"type": "string", "description": "Optional filter by category/subcategory (e.g. '1.1-A', 'D', '1.2-I')"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "reproduce_paper",
            "description": "Execute and independently verify one of the 80 registered paper reproductions by KB paper slug or skill name, returning live metrics and scope boundary.",
            "parameters": {
                "type": "object",
                "properties": {
                    "paper": {"type": "string", "description": "Canonical KB paper slug or skill name (use list_paper_reproductions to see all 1,050+ verified papers)"},
                },
                "required": ["paper"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_advanced_primitive",
            "description": "Run one of SymAgent's 51 advanced cryptanalytic engines: impossible_boomerang, super_sbox_inbound, quantum_resources, simon_even_mansour, diamond_herding, ml_distinguisher, biclique_partition, branch_number, monomial_prediction, fast_correlation_lfsr, mitm_preimage, invariant_subspace, truncated_diff, sponge_collision_zerosum, dag_linear_and_stats, sbox_invariants_and_equiv, trail_realizability, blind_benchmark, frontier_cipher_analysis, export_formal_models, evolve_distinguisher, spn_hull_clustering, rebound_analyze, mitm_dag_analyze, empirical_verify, audit_8bit_sboxes, dag_formal_prove, wide_trail_audit, conditional_cube_analyze, physical_fault_suite, quantum_maxdepth_eval, hash_collision_suite, neural_distinguisher_train, algebraic_stream_ao_eval, tweakey_cpsat_analyze, arx_dl_analyze, sbox_connectivity_audit, impossible_zc_prove, invariant_subspace_audit, algebraic_slide_rx_audit, aead_mode_security_lab, kb_freshness_audit, fpe_cryptanalysis_lab, sponge_zk_cryptanalysis_lab, telecom_kdf_mode_lab, quantum_circuit_depth_lab, sidechannel_masking_fault_lab, key_wrap_xts_committing_lab, key_recovery_stitcher, zk_algebraic_solver, or symagent_eval_ablation_suite.",
            "parameters": {
                "type": "object",
                "properties": {
                    "primitive": {
                        "type": "string",
                        "enum": [
                            "impossible_boomerang",
                            "super_sbox_inbound",
                            "quantum_resources",
                            "simon_even_mansour",
                            "diamond_herding",
                            "ml_distinguisher",
                            "biclique_partition",
                            "branch_number",
                            "monomial_prediction",
                            "fast_correlation_lfsr",
                            "mitm_preimage",
                            "invariant_subspace",
                            "truncated_diff",
                            "sponge_collision_zerosum",
                            "dag_linear_and_stats",
                            "sbox_invariants_and_equiv",
                            "trail_realizability",
                            "blind_benchmark",
                            "frontier_cipher_analysis",
                            "export_formal_models",
                            "evolve_distinguisher",
                            "spn_hull_clustering",
                            "rebound_analyze",
                            "mitm_dag_analyze",
                            "empirical_verify",
                            "audit_8bit_sboxes",
                            "dag_formal_prove",
                            "wide_trail_audit",
                            "conditional_cube_analyze",
                            "physical_fault_suite",
                            "quantum_maxdepth_eval",
                            "hash_collision_suite",
                            "neural_distinguisher_train",
                            "algebraic_stream_ao_eval",
                            "tweakey_cpsat_analyze",
                            "arx_dl_analyze",
                            "sbox_connectivity_audit",
                            "impossible_zc_prove",
                            "invariant_subspace_audit",
                            "algebraic_slide_rx_audit",
                            "aead_mode_security_lab",
                            "kb_freshness_audit",
                            "fpe_cryptanalysis_lab",
                            "sponge_zk_cryptanalysis_lab",
                            "telecom_kdf_mode_lab",
                            "quantum_circuit_depth_lab",
                            "sidechannel_masking_fault_lab",
                            "key_wrap_xts_committing_lab",
                            "key_recovery_stitcher",
                            "zk_algebraic_solver",
                            "symagent_eval_ablation_suite",
                        ],
                    },
                    "cipher": {"type": "string", "default": "present"},
                    "params": {"type": "object", "description": "Optional engine-specific keyword overrides"},
                },
                "required": ["primitive"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "semantic_kb_search",
            "description": "Hybrid offline semantic (TF-IDF + bilingual symmetric-cryptanalysis ontology expansion) + FTS5 RRF search across all KB ciphers, papers, method cards, skills, standards, and code templates.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Chinese, English, or mixed concept query"},
                    "kind": {"type": "string", "description": "Optional filter: cipher, paper, method_card, skill, standard, code_template"},
                    "limit": {"type": "integer", "default": 12},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "Finish the research session and return a concise summary.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_blind_review_draft",
            "description": "Zero-import independent reviewer: submit an immutable SHA-256 sealed first draft for a blind review session before the author's claim is unsealed.",
            "parameters": {
                "type": "object",
                "properties": {
                    "review_id": {"type": "integer"},
                    "independent_result": {"type": "object", "description": "Your independently computed key metrics/verdict."},
                    "reasoning": {"type": "string", "description": "Verifiable derivation or command basis."},
                },
                "required": ["review_id", "independent_result", "reasoning"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "reconcile_blind_review",
            "description": "Lead reviewer: unseal author claim after immutable first draft is sealed, compute discrepancies, and seal the final audit report.",
            "parameters": {
                "type": "object",
                "properties": {
                    "review_id": {"type": "integer"},
                    "resolution_note": {"type": "string", "default": ""},
                },
                "required": ["review_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "load_tool_group",
            "description": "Dynamically unlock an additional specialized tool group into the current agent session (keeps prompt compact for DeepSeek prefix caching). Groups: cryptanalysis_solvers, formal_dag_repro, research_planning, library_memory, games_oracle, compute_workspace, blind_review, all.",
            "parameters": {
                "type": "object",
                "properties": {
                    "group": {
                        "type": "string",
                        "enum": [
                            "cryptanalysis_solvers",
                            "formal_dag_repro",
                            "research_planning",
                            "library_memory",
                            "games_oracle",
                            "compute_workspace",
                            "blind_review",
                            "all",
                        ],
                    },
                },
                "required": ["group"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_custom_cipher",
            "description": "Zero-code Custom Cipher Designer & Automated Security Auditor. Supports 4 architectures: 'spn4' (custom 4-bit S-box + bit permutation), 'arx' (custom Speck-like ARX rotations alpha/beta), 'feistel' (custom 4-bit S-box Feistel/GFN), and 'sbox8' (custom 8-bit S-box FWHT/DDT/LAT/ANF audit vs AES/SM4/Camellia/ARIA). Accepts YAML/JSON spec text or preset name (present_custom_sbox, gift64_variant, mini32_toy_spn, custom_arx32, custom_feistel32, custom_sbox8_aes_like).",
            "parameters": {
                "type": "object",
                "properties": {
                    "spec": {"type": "string", "description": "YAML/JSON custom cipher specification or preset template name"},
                    "dist_rounds": {"type": "integer", "default": 3},
                    "r_in": {"type": "integer", "default": 1},
                    "r_out": {"type": "integer", "default": 1},
                },
                "required": ["spec"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "joint_key_recovery",
            "description": "ToSC-style Joint CP-SAT Distinguisher + Outer Key-Recovery Optimizer for 4-bit SPN ciphers (present, gift, skinny, midori, rectangle, craft, prince, qarma64, klein, led, joltik, pride). Supports both differential (DDT+M) and linear/linear_hull (LAT+M^T) modes, automatic split sweeping, and optional SVG/LaTeX TikZ diagram generation.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "default": "present"},
                    "attack_mode": {"type": "string", "enum": ["differential", "linear", "linear_hull"], "default": "differential"},
                    "total_rounds": {"type": "integer", "default": 5},
                    "r_in": {"type": "integer", "default": 1},
                    "r_out": {"type": "integer", "default": 1},
                    "sweep": {"type": "boolean", "default": False},
                    "include_diagrams": {"type": "boolean", "default": True},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "render_attack_diagram",
            "description": "Generate publication-ready vector SVG and LaTeX TikZ (\\begin{tikzpicture}) key-recovery state propagation diagrams for any of the 24 supported ciphers (4-bit SPN, 8-bit SPN, ARX, GFN) across differential, linear_hull, and differential_linear modes.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "default": "present"},
                    "attack_mode": {"type": "string", "enum": ["differential", "linear_hull", "differential_linear"], "default": "differential"},
                    "dist_rounds": {"type": "integer"},
                    "r_in": {"type": "integer", "default": 1},
                    "r_out": {"type": "integer", "default": 1},
                    "joint": {"type": "boolean", "default": False},
                },
                "required": ["cipher"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "library_extract_attacks",
            "description": "Extract page-cited *unverified* structured attack-record candidates from an archived library PDF/MD paper and diff them against existing verified KB best rounds (flagging new_record, improves_attack_type, duplicate, or matches_or_below).",
            "parameters": {
                "type": "object",
                "properties": {
                    "paper_id": {"type": "string", "description": "Library paper_id prefix or paper_slug"},
                    "mode": {"type": "string", "enum": ["auto", "llm", "heuristic"], "default": "auto"},
                    "apply": {"type": "boolean", "default": False},
                },
                "required": ["paper_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "assess_research_value",
            "description": "Autonomous Prior-Art & Feasibility Gate: BEFORE starting any new cryptanalysis direction or experiment, check whether others have already done it (local 356-cipher/691-attack/1,050-paper KB + live online IACR ePrint/OpenAlex/Crossref/arXiv/DBLP + internal experiments/GRAVEYARD memory) and evaluate whether it is worthwhile (5-axis 0-100 score, GO/PIVOT/BASELINE_ONLY/STOP verdict, and concrete pivot suggestions). Gracefully falls back to offline KB if network is unavailable.",
            "parameters": {
                "type": "object",
                "properties": {
                    "goal": {"type": "string", "description": "Research topic or question in Chinese or English, e.g. '对 Ascon-AEAD128 做 6 轮差分-线性分析，看看有没有人做过、值不值得做'"},
                    "cipher": {"type": "string", "description": "Optional explicit cipher slug (auto-detected from goal if omitted)"},
                    "method": {"type": "string", "description": "Optional explicit attack method (differential, linear, boomerang, impossible-differential, differential-linear, integral, cube, algebraic, committing, quantum, ...)"},
                    "target_rounds": {"type": "integer", "description": "Optional target round count (auto-extracted from goal if omitted)"},
                    "attack_model": {"type": "string", "description": "Optional attack model (single-key, related-key, weak-key, nonce-misuse, committing, quantum)"},
                    "online": {"type": "boolean", "default": True, "description": "Whether to query live online academic databases (ePrint/OpenAlex/Crossref/arXiv/DBLP)"},
                    "since": {"type": "string", "default": "2018-01-01"},
                    "auto_ingest_drafts": {"type": "boolean", "default": False, "description": "Append newly discovered online papers not yet in KB to kb/literature/inbox.yaml as drafts"},
                },
                "required": ["goal"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_online_literature",
            "description": "Live multi-source academic literature lookup across IACR ePrint, OpenAlex, Crossref, arXiv, and DBLP with automatic round-number extraction, local 1,050-paper KB deduplication, and optional draft capture to kb/literature/inbox.yaml.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search query (cipher + attack method or cryptanalysis topic)"},
                    "cipher": {"type": "string", "description": "Optional cipher slug for strict relevance filtering"},
                    "method": {"type": "string", "description": "Optional attack method"},
                    "since": {"type": "string", "default": "2020-01-01"},
                    "limit_per_source": {"type": "integer", "default": 5},
                    "auto_ingest_drafts": {"type": "boolean", "default": False},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_autonomous_research_team",
            "description": "AI Chief Research Director: given ONLY a single research topic, autonomously checks prior art & research value (local KB + online 5 sources + GRAVEYARD), dynamically spawns 3-6 topic-tailored specialist AI researchers (with mandatory clean_room independent verifier), assigns tasks in parallel DAG waves, executes & reviews deliverables, dynamically spawns follow-up specialists if gaps/pivots arise, and synthesizes a verified executive Chinese research report.",
            "parameters": {
                "type": "object",
                "properties": {
                    "topic": {"type": "string", "description": "Single research topic proposed by the user"},
                    "mode": {"type": "string", "enum": ["auto", "local", "llm"], "default": "auto"},
                    "online_prior_art": {"type": "boolean", "default": True},
                    "max_researchers": {"type": "integer", "default": 5},
                    "parallel": {"type": "boolean", "default": True},
                },
                "required": ["topic"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "recommend_research_topics",
            "description": "Autonomously mine the 356-cipher / 691-attack KB to recommend the highest-value, unexplored, platform-executable research topics today (automatically excluding deprecated or full-round standard-broken ciphers).",
            "parameters": {
                "type": "object",
                "properties": {
                    "family": {"type": "string", "description": "Optional family filter (block, aead, hash, stream, permutation, mode)"},
                    "limit": {"type": "integer", "default": 8},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "draft_research_paper",
            "description": "Generate an Overleaf-ready LaTeX research manuscript (`main.tex`), 1-to-1 grounded BibTeX (`references.bib`, zero hallucinated keys), TikZ figures, and standalone offline `reproduce.py` script from any completed AI Research Director run.",
            "parameters": {
                "type": "object",
                "properties": {
                    "run_id": {"type": "integer", "description": "Director run ID from run_autonomous_research_team"},
                    "style": {"type": "string", "enum": ["zh_thesis", "iacr_lncs", "ieee_trans"], "default": "zh_thesis"},
                    "author": {"type": "string", "default": "SymAgent Autonomous Research Team"},
                    "title": {"type": "string"},
                },
                "required": ["run_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "generate_literature_review",
            "description": "Generate a zero-hallucination multi-paper related-work survey, chronological SOTA attack comparison matrix (Markdown + Overleaf LaTeX booktabs table), unexplored method gaps, and 1-to-1 grounded BibTeX from the verified SymAgent KB.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ciphers": {"type": "string", "description": "Comma-separated cipher slugs, e.g. 'ascon,ascon-aead128,ascon-80pq'"},
                    "family": {"type": "string", "description": "Optional cipher family filter (block/aead/hash/stream/permutation/tweakable/mac)"},
                    "method": {"type": "string", "description": "Optional attack method filter (e.g. 'differential-linear', 'algebraic', 'boomerang')"},
                    "query": {"type": "string", "description": "Optional free-text topic query for semantic paper matching"},
                    "since_year": {"type": "integer", "description": "Optional minimum publication/attack year"},
                    "limit_papers": {"type": "integer", "default": 35},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "manage_research_project",
            "description": "Create, list, inspect, or attach research artifacts (director_run, cipher, paper, watchlist, prior_art, note) to a persistent SymAgent Research Project workspace with 5-stage readiness tracking.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "create", "get", "attach", "update_notes"], "default": "list"},
                    "project_id": {"type": "integer"},
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "target_ciphers": {"type": "string", "description": "Comma-separated cipher slugs"},
                    "kind": {"type": "string", "enum": ["director_run", "prior_art", "watchlist", "cipher", "paper", "experiment", "note"]},
                    "item_ref": {"type": "string"},
                    "notes_md": {"type": "string"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "hunt_kb_and_research_gaps",
            "description": "Scan the SymAgent KB and platform state to surface highest-leverage research opportunities, thin-coverage 2020+ modern ciphers, KB readiness metrics, and live platform alerts.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "default": 10},
                    "include_notifications": {"type": "boolean", "default": True},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_budget_and_scorecard",
            "description": "Inspect SymAgent's live KB readiness scorecard (with optional Overleaf LaTeX booktabs table), DeepSeek/LLM spend budget status, and pre-flight cost estimate for an autonomous Director team run.",
            "parameters": {
                "type": "object",
                "properties": {
                    "researchers": {"type": "integer", "default": 5},
                    "model": {"type": "string", "default": "deepseek-chat"},
                    "include_latex": {"type": "boolean", "default": True},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "generate_cipher_dossier",
            "description": "Generate a complete one-click deterministic cryptographic security dossier for any cipher slug: live KAT verification, standards, SOTA attack frontier, live SPN/S-box/CipherDAG/Key-Recovery/Quantum solver audit, unexplored attack-method gaps, Markdown report, Overleaf LaTeX section, and 1-to-1 grounded BibTeX.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "description": "Cipher slug, e.g. 'present', 'aes', 'ascon', 'spook', 'scarf'"},
                    "run_solvers": {"type": "boolean", "default": True},
                },
                "required": ["cipher"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_security_heatmap",
            "description": "Compute the live Cipher Family x Canonical Attack Method security coverage & security-margin heatmap across the entire verified SymAgent KB, including zero-coverage research hotspots, CSV, and Overleaf LaTeX booktabs table.",
            "parameters": {
                "type": "object",
                "properties": {
                    "include_latex": {"type": "boolean", "default": False},
                    "include_csv": {"type": "boolean", "default": False},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_cipher_playground",
            "description": "Live-execute any of SymAgent's 380 implemented symmetric ciphers or hashes with auto-loaded official KAT defaults or custom hex inputs, verify decryption round-trip, and run single-bit / multi-bit Strict Avalanche Criterion (SAC 50%) bit-flip diffusion analysis.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "description": "Cipher slug, e.g. 'aes', 'present', 'ascon-aead128', 'sm4', 'sha3', 'chilow'"},
                    "key_hex": {"type": "string"},
                    "iv_hex": {"type": "string"},
                    "plaintext_hex": {"type": "string"},
                    "variant": {"type": "string"},
                    "counter": {"type": "integer"},
                    "flip_target": {"type": "string", "enum": ["plaintext", "key", "iv"], "default": "plaintext"},
                    "flip_bit": {"type": "integer", "default": 0},
                    "sweep_bits": {"type": "integer", "default": 0, "description": "Optional number of bits (0-64) to sweep for multi-bit SAC statistics"},
                },
                "required": ["cipher"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "assess_cipher_portfolio",
            "description": "Audit a curated standards portfolio (nist-lwc-finalists, china-gm, zk-stark-hashes, pqc-256bit, low-latency-tbc, aead-standards, 5g-telecom, caesar-finalists) or custom cipher list: live KAT pass rate, SOTA security margins, post-quantum readiness, solver availability, and optional CSV / Overleaf LaTeX booktabs table.",
            "parameters": {
                "type": "object",
                "properties": {
                    "portfolio": {"type": "string", "description": "Curated preset id, e.g. 'nist-lwc-finalists', 'china-gm', 'pqc-256bit', 'zk-stark-hashes'"},
                    "ciphers": {"type": "string", "description": "Optional comma-separated custom cipher slugs (overrides portfolio)"},
                    "run_kats": {"type": "boolean", "default": True},
                    "include_latex": {"type": "boolean", "default": False},
                    "include_csv": {"type": "boolean", "default": False},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "smart_cipher_picker",
            "description": "Machine-callable structured picker & alias resolver over all 380 ciphers in `cipher_action_index`: filter by 5-tier lifecycle status (common/hot/deprecated/legacy/academic), family, exact solver capability (spn_cpsat, sbox_8bit_fwht, cipher_dag, key_recovery_stitcher, tweakey_cpsat, impossible_zc, quantum_maxdepth), key bits, safety margin, PQ readiness, or resolve any Chinese/standard alias & get migration advice.",
            "parameters": {
                "type": "object",
                "properties": {
                    "resolve": {"type": "string", "description": "Optional cipher slug, Chinese alias, or standard ID (e.g. '国密SM4', 'FIPS 197', 'Triple-DES') to return its full machine-callable manifest & migration advice"},
                    "status": {"type": "string", "enum": ["common", "hot", "deprecated", "legacy", "academic"]},
                    "family": {"type": "string"},
                    "solver": {"type": "string", "description": "Solver capability ID, e.g. 'spn_cpsat', 'tweakey_cpsat', 'key_recovery_stitcher', 'quantum_maxdepth', 'sbox_8bit_fwht', 'cipher_dag', 'impossible_zc'"},
                    "min_key_bits": {"type": "integer"},
                    "pq_ready": {"type": "boolean", "default": False},
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "default": 20},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "auto_analyze_cipher",
            "description": "Universal one-click automated cipher analyzer: accepts any cipher slug, Chinese alias, or international/national standard ID (e.g. '国密SM4', 'Rijndael', 'SP 800-232', 'Triple-DES', 'SKINNY-128-128'), automatically dispatches live KAT verification, SAC 50% avalanche test, all applicable formal/component solvers, deprecated-cipher migration recommendations, and outputs a structured report + Chinese executive Markdown.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "description": "Cipher slug, Chinese alias, or standard ID"},
                    "depth": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "standard"},
                },
                "required": ["cipher"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_daily_research_briefing",
            "description": "Generate SymAgent's automated daily research & compliance briefing (380-cipher KB health, 5-tier lifecycle breakdown, top high-value hot research opportunities with multi-solver support, deprecated-cipher migration watchlist, anti-scoop watchlist, inbox drafts, recent Director runs, and DeepSeek budget) or run a batch compliance & SAC avalanche audit across a lifecycle tier, portfolio, or alias list.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["briefing", "batch_audit"], "default": "briefing"},
                    "status": {"type": "string", "description": "For batch_audit: lifecycle tier (deprecated/hot/common/legacy/academic)"},
                    "portfolio_id": {"type": "string", "description": "For batch_audit: curated portfolio preset ID"},
                    "ciphers": {"type": "string", "description": "For batch_audit: comma-separated cipher slugs or aliases"},
                    "limit": {"type": "integer", "default": 15},
                },
            },
        },
    },
]

# Deterministic core + domain tool groups for DeepSeek-friendly compact tool routing.
CORE_TOOL_NAMES: tuple[str, ...] = (
    "assess_research_value",
    "semantic_kb_search",
    "search_kb",
    "get_cipher",
    "get_research_context",
    "get_method_card",
    "get_capabilities",
    "run_advanced_primitive",
    "analyze_sbox",
    "analyze_cipher_dag",
    "run_experiment",
    "check_claim_contract",
    "load_skill",
    "load_tool_group",
    "finish",
)

TOOL_GROUPS: Dict[str, tuple[str, ...]] = {
    "cryptanalysis_solvers": (
        "search_differential",
        "run_hull",
        "sample_diff",
        "evaluate_distinguisher",
        "check_impossible_differential",
        "check_zero_correlation",
        "search_division_property",
        "search_boomerang",
        "search_differential_linear",
        "search_cube_attack",
        "plan_key_recovery",
        "estimate_attack_cost",
        "solve_guess_and_determine",
        "evaluate_avalanche",
        "analyze_sha2_diff",
        "analyze_rotational_xor",
        "audit_custom_cipher",
        "joint_key_recovery",
        "render_attack_diagram",
    ),
    "formal_dag_repro": (
        "analyze_cipher_dag",
        "list_paper_reproductions",
        "reproduce_paper",
        "list_method_cards",
        "search_skills",
        "get_knowledge_graph",
        "audit_custom_cipher",
        "render_attack_diagram",
    ),
    "research_planning": (
        "assess_research_value",
        "search_online_literature",
        "run_autonomous_research_team",
        "recommend_research_topics",
        "draft_research_paper",
        "generate_literature_review",
        "manage_research_project",
        "hunt_kb_and_research_gaps",
        "get_budget_and_scorecard",
        "generate_cipher_dossier",
        "get_security_heatmap",
        "run_cipher_playground",
        "assess_cipher_portfolio",
        "smart_cipher_picker",
        "auto_analyze_cipher",
        "get_daily_research_briefing",
        "list_experiments",
        "get_experiment",
        "frontier_scan",
        "list_hypotheses",
        "propose_hypothesis",
        "propose_task",
        "create_plan",
        "list_plans",
        "get_plan",
        "scaffold_plan",
        "fill_plan",
        "run_plan",
        "run_approved_plans",
        "start_campaign",
        "run_campaign",
        "campaign_tree",
        "verify_evidence",
        "list_evidence",
        "get_research_memory",
        "extract_kb_record",
    ),
    "library_memory": (
        "search_online_literature",
        "library_search",
        "library_read",
        "library_cards",
        "library_card_add",
        "library_extract_attacks",
        "living_memory_read",
        "living_memory_append",
        "living_memory_archive",
        "get_research_memory",
        "extract_kb_record",
    ),
    "games_oracle": (
        "start_game",
        "game_query",
        "game_submit",
        "game_submit_key",
        "game_challenge",
        "game_guess",
        "game_replay",
    ),
    "compute_workspace": (
        "read_file",
        "write_file",
        "run_python",
        "get_gpu",
        "submit_compute_job",
        "get_compute_job",
        "list_compute_jobs",
        "cancel_compute_job",
    ),
    "blind_review": (
        "submit_blind_review_draft",
        "reconcile_blind_review",
        "verify_evidence",
        "list_evidence",
    ),
}

_GROUP_TRIGGER_KEYWORDS: Dict[str, tuple[str, ...]] = {
    "cryptanalysis_solvers": (
        "差分", "线性", "回旋镖", "不可能", "零相关", "可分", "积分", "立方", "密钥恢复", "猜测",
        "雪崩", "sha2", "rotational", "rx", "diff", "linear", "hull", "boomerang", "impossible",
        "division", "integral", "cube", "key recovery", "stitch", "distinguisher", "区分器",
        "joint", "tikz", "svg", "传播图", "自定义密码", "体检", "custom", "designer",
    ),
    "formal_dag_repro": (
        "复现", "论文", "模型", "导出", "sat", "smt", "cnf", "z3", "milp", "dag", "claasp",
        "reproduce", "paper", "graph", "图谱", "技能", "skill", "方法卡",
    ),
    "research_planning": (
        "计划", "规划", "实验", "假设", "前沿", "推进", "战役", "证据", "抽取", "候选",
        "plan", "campaign", "hypothesis", "frontier", "experiment", "evidence", "extract",
        "有没有人做过", "有人做过", "值不值得", "有没有意义", "选题", "立项", "查重", "前人",
        "prior art", "worth doing", "feasibility", "novelty", "在线文献", "eprint", "arxiv",
        "组建团队", "分配任务", "产生研究员", "统筹", "研究团队", "首席研究员", "director", "spawn researchers",
        "推荐选题", "今天研究什么", "做什么好", "recommend topics", "watchlist", "防撞车",
        "论文草稿", "写论文", "overleaf", "latex", "bibtex", "draft paper", "毕设",
    ),
    "library_memory": (
        "pdf", "全文", "文献库", "知识卡", "活记忆", "library", "card", "memory", "摘录", "页码",
    ),
    "games_oracle": (
        "游戏", "挑战", "预言机", "game", "oracle", "challenge", "replay", "猜密钥",
    ),
    "compute_workspace": (
        "python", "脚本", "代码", "文件", "作业", "gpu", "异步", "workspace", "script", "job", "read_file", "write_file",
    ),
    "blind_review": (
        "盲审", "核查", "blind", "reconcile", "review",
    ),
}


def detect_tool_groups(goal: str) -> List[str]:
    """Deterministically infer relevant specialized tool groups from a Chinese/English goal."""
    low = (goal or "").lower()
    matched: List[str] = []
    for group in sorted(TOOL_GROUPS.keys()):
        if any(kw in low for kw in _GROUP_TRIGGER_KEYWORDS.get(group, ())):
            matched.append(group)
    # Also detect explicit tool names mentioned in the prompt!
    for group, names in TOOL_GROUPS.items():
        if group not in matched and any(n in low for n in names):
            matched.append(group)
    return matched


def route_tool_schemas(
    goal: str,
    base_schemas: List[Dict[str, Any]],
    *,
    active_groups: Optional[Sequence[str]] = None,
    max_auto_groups: int = 2,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Select a compact, deterministically ordered tool subset for DeepSeek precision & KV cache."""
    selected_groups: List[str] = []
    for g in detect_tool_groups(goal)[:max_auto_groups]:
        if g not in selected_groups:
            selected_groups.append(g)
    for g in active_groups or ():
        if g == "all":
            ordered_all = sorted(
                base_schemas,
                key=lambda item: str((item.get("function") or {}).get("name") or ""),
            )
            return ordered_all, ["all"]
        if g in TOOL_GROUPS and g not in selected_groups:
            selected_groups.append(g)

    wanted_names = set(CORE_TOOL_NAMES)
    for g in selected_groups:
        wanted_names.update(TOOL_GROUPS.get(g, ()))

    # Also keep any tool explicitly named verbatim in the goal prompt!
    low_goal = (goal or "").lower()
    for item in base_schemas:
        nm = str((item.get("function") or {}).get("name") or "")
        if nm and nm in low_goal:
            wanted_names.add(nm)

    # Preserve deterministic order (alphabetical by name) so KV prefix cache stays stable!
    filtered = [
        item for item in base_schemas
        if str((item.get("function") or {}).get("name") or "") in wanted_names
    ]
    filtered.sort(key=lambda item: str((item.get("function") or {}).get("name") or ""))
    return filtered, selected_groups


@dataclass
class ToolContext:
    conn: sqlite3.Connection
    workspace: Path = WORKSPACE_DIR
    role: Optional[str] = None
    isolation: str = "standard"
    deadline: Optional[float] = None  # time.monotonic() deadline
    session_id: Optional[int] = None
    max_concurrent_jobs: int = 2

    def _safe(self, path: str) -> Path:
        root = self.workspace.resolve()
        target = (root / path).resolve()
        if root != target and root not in target.parents:
            raise ValueError("path escapes the agent workspace")
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def remaining(self) -> Optional[float]:
        if self.deadline is None:
            return None
        return self.deadline - time.monotonic()


_SCHEMA_BY_NAME: Dict[str, Dict[str, Any]] = {
    str((item.get("function") or {}).get("name") or ""): (item.get("function") or {}).get("parameters") or {}
    for item in TOOL_SCHEMAS
}


def validate_tool_arguments(name: str, arguments: Dict[str, Any]) -> Optional[str]:
    """CipherLab-style single-turn static enum & required-field self-correction feedback."""
    import difflib

    schema = _SCHEMA_BY_NAME.get(name)
    if not schema or not isinstance(arguments, dict):
        return None
    required = schema.get("required") or []
    missing = [r for r in required if r not in arguments or arguments.get(r) is None]
    if missing:
        return f"工具 '{name}' 缺少必填参数：{missing}。请补全后重新调用。"
    props = schema.get("properties") or {}
    for key, val in arguments.items():
        pspec = props.get(key)
        if not isinstance(pspec, dict):
            continue
        enum = pspec.get("enum")
        if enum and val is not None and val not in enum:
            choices = [str(x) for x in enum]
            near = difflib.get_close_matches(str(val), choices, n=3, cutoff=0.45)
            hint = f" 你是否想填 {near}？" if near else ""
            return f"参数 '{key}' 值 '{val}' 不在允许枚举中。{hint} 可选值：{choices}"
    return None


def execute_tool(name: str, arguments: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    # Hard role boundary: enforce the allowlist before any side effect.
    if ctx.role and name not in ("finish", "load_skill", "load_tool_group") and not roles.tool_allowed(ctx.role, name):
        return {"ok": False, "result": f"tool '{name}' is not allowed for role '{ctx.role}'"}
    if ctx.deadline is not None and time.monotonic() >= ctx.deadline and name not in ("finish",):
        return {"ok": False, "result": "wall-clock deadline reached; stop calling tools and summarize"}
    arg_err = validate_tool_arguments(name, arguments)
    if arg_err:
        return {"ok": False, "result": arg_err}
    if name == "load_tool_group":
        grp = str(arguments.get("group") or "").strip().lower()
        if grp == "all":
            tools_list = sorted(
                str((item.get("function") or {}).get("name") or "") for item in TOOL_SCHEMAS
            )
            return {"ok": True, "result": {"group": "all", "unlocked_tools": tools_list, "count": len(tools_list)}}
        if grp not in TOOL_GROUPS:
            return {"ok": False, "result": f"unknown tool group: {grp}; choices={sorted(TOOL_GROUPS.keys())}"}
        return {
            "ok": True,
            "result": {
                "group": grp,
                "unlocked_tools": list(TOOL_GROUPS[grp]),
                "count": len(TOOL_GROUPS[grp]),
                "note": "已动态加载该工具分组，下一轮即可直接调用。",
            },
        }
    if name == "submit_blind_review_draft":
        from .. import blind_review

        try:
            res = blind_review.submit_first_draft(
                ctx.conn,
                int(arguments["review_id"]),
                reviewer=ctx.role or "verifier",
                independent_result=dict(arguments.get("independent_result") or {}),
                reasoning=str(arguments.get("reasoning") or ""),
            )
            return {"ok": True, "result": res}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "reconcile_blind_review":
        from .. import blind_review

        try:
            res = blind_review.reconcile_review(
                ctx.conn,
                int(arguments["review_id"]),
                lead=ctx.role or "lead",
                resolution_note=str(arguments.get("resolution_note") or ""),
            )
            return {"ok": True, "result": res}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "search_kb":
        return {"ok": True, "result": kb.search(ctx.conn, arguments["query"], int(arguments.get("limit", 10)))}
    if name == "get_cipher":
        record = kb.get_cipher(ctx.conn, arguments["slug"].lower())
        return {"ok": bool(record), "result": record}
    if name == "get_method_card":
        record = kb.get_method(ctx.conn, arguments["slug"].lower())
        return {"ok": bool(record), "result": record}
    if name == "list_method_cards":
        rows = kb.list_methods(
            ctx.conn,
            category=arguments.get("category"),
            status=arguments.get("status"),
        )
        return {"ok": True, "result": rows}
    if name == "get_capabilities":
        return {
            "ok": True,
            "result": {
                "capabilities": capabilities.matrix(),
                "plan_types": capabilities.supported_plan_types(),
            },
        }
    if name == "get_research_context":
        pack = context_lib.build(
            ctx.conn,
            cipher=arguments.get("cipher"),
            method=arguments.get("method"),
            goal=arguments.get("goal"),
            budget_chars=int(arguments.get("budget_chars", 12000)),
        )
        return {
            "ok": True,
            "result": {
                "summary": pack.get("summary"),
                "markdown": pack.get("markdown"),
                "char_count": pack.get("char_count"),
                "budget_chars": pack.get("budget_chars"),
            },
        }
    if name == "get_knowledge_graph":
        focus = arguments.get("focus")
        if not focus:
            report = graph.build_dict(ctx.conn)
            return {"ok": True, "result": report["stats"]}
        result = graph.focus(
            ctx.conn, str(focus),
            depth=int(arguments.get("depth", 2)),
            max_nodes=int(arguments.get("max_nodes", 80)),
        )
        if result.get("ok"):
            result["text"] = graph.focus_text(result)
            result["mermaid"] = graph.to_mermaid(result, int(arguments.get("max_nodes", 80)))
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "get_research_memory":
        rows = memory.relevant(
            ctx.conn,
            cipher=arguments.get("cipher"),
            method=arguments.get("method"),
            limit=int(arguments.get("limit", 10)),
        )
        if not rows:
            memory.sync_experiments(ctx.conn, limit=100)
            rows = memory.relevant(
                ctx.conn,
                cipher=arguments.get("cipher"),
                method=arguments.get("method"),
                limit=int(arguments.get("limit", 10)),
            )
        return {"ok": True, "result": rows}
    if name == "check_claim_contract":
        try:
            result = contracts.check_experiment(
                ctx.conn, str(arguments["experiment"]),
                record=bool(arguments.get("record", False)),
            )
            return {"ok": bool(result.get("ok")), "result": result}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "extract_kb_record":
        result = kb_extract.run(
            ctx.conn,
            paper=arguments.get("paper"),
            query_text=arguments.get("query"),
            limit=int(arguments.get("limit", 3)),
            mode=str(arguments.get("engine", "auto")),
            apply=bool(arguments.get("apply", False)),
        )
        return {
            "ok": bool(result.get("ok")),
            "result": {
                "papers": result.get("papers"),
                "records": result.get("records"),
                "errors": result.get("errors"),
                "engine": result.get("engine"),
                "candidates": result.get("candidates"),
                "markdown": (result.get("markdown") or "")[:12000],
            },
        }
    if name == "start_game":
        try:
            result = game.start(
                ctx.conn,
                game_type=arguments.get("game_type", "differential"),
                cipher=arguments.get("cipher", "gift"),
                rounds=int(arguments.get("rounds", 4)),
                variant=arguments.get("variant"),
                key_bits=arguments.get("key_bits"),
                threshold_log2=arguments.get("threshold_log2"),
                query_budget=int(arguments.get("query_budget", 2000)),
                samples=int(arguments.get("samples", 30000)),
                trials=int(arguments.get("trials", 20)),
            )
            return {"ok": True, "result": result}
        except (ValueError, RuntimeError) as exc:
            return {"ok": False, "result": str(exc)}
    if name == "game_query":
        try:
            result = game.query_oracle(
                ctx.conn, str(arguments["session"]), str(arguments["plaintext"])
            )
            return {"ok": True, "result": result}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "game_submit":
        try:
            result = game.submit(
                ctx.conn, str(arguments["session"]),
                str(arguments["input_diff"]), str(arguments["output_diff"]),
                samples=int(arguments.get("samples", 30000)),
            )
            return {"ok": bool(result.get("won")), "result": result}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "game_submit_key":
        try:
            result = game.submit_key(
                ctx.conn, str(arguments["session"]), str(arguments["key_hex"])
            )
            return {"ok": bool(result.get("won")), "result": result}
        except (ValueError, RuntimeError) as exc:
            return {"ok": False, "result": str(exc)}
    if name == "game_challenge":
        try:
            result = game.challenge(
                ctx.conn, str(arguments["session"]),
                str(arguments["m0"]), str(arguments["m1"]),
            )
            return {"ok": True, "result": result}
        except (ValueError, RuntimeError) as exc:
            return {"ok": False, "result": str(exc)}
    if name == "game_guess":
        try:
            result = game.guess(ctx.conn, str(arguments["session"]), int(arguments["bit"]))
            return {"ok": True, "result": result}
        except (ValueError, RuntimeError) as exc:
            return {"ok": False, "result": str(exc)}
    if name == "game_replay":
        try:
            result = game.replay(
                ctx.conn, str(arguments["session"]),
                trials=int(arguments.get("trials", 3)),
            )
            return {"ok": bool(result.get("wins")), "result": result}
        except (ValueError, RuntimeError) as exc:
            return {"ok": False, "result": str(exc)}
    if name == "search_differential":
        result = run_search(
            arguments.get("cipher", "present"),
            "differential",
            int(arguments["rounds"]),
            objective=arguments.get("objective", "weight"),
            timeout=float(arguments.get("timeout", 60)),
        )
        return {"ok": result.get("status") in ("optimal", "feasible"), "result": result}
    if name == "evaluate_distinguisher":
        method = str(arguments.get("method") or "differential").lower()
        kwargs = {
            "variant": arguments.get("variant"),
            "rounds": arguments.get("rounds"),
            "samples": int(arguments.get("samples", 20000)),
            "seed": arguments.get("seed"),
            "key_hex": arguments.get("key"),
        }
        if arguments.get("record"):
            exp = pipeline.run_distinguisher_experiment(
                ctx.conn, str(arguments["cipher"]), method=method,
                rounds=arguments.get("rounds"),
                input_diff=arguments.get("input_diff"),
                output_diff=arguments.get("output_diff"),
                input_mask=arguments.get("input_mask"),
                output_mask=arguments.get("output_mask"),
                variant=arguments.get("variant"),
                samples=int(arguments.get("samples", 20000)),
                seed=arguments.get("seed"),
                key_hex=arguments.get("key"),
            )
            return {"ok": True, "result": {"experiment": exp, "evaluation": exp.get("best_result")}}
        if method == "differential":
            result = distinguisher.evaluate_differential(
                str(arguments["cipher"]),
                input_diff=str(arguments["input_diff"]),
                output_diff=str(arguments["output_diff"]),
                **kwargs,
            )
        elif method == "linear":
            result = distinguisher.evaluate_linear(
                str(arguments["cipher"]),
                input_mask=str(arguments["input_mask"]),
                output_mask=str(arguments["output_mask"]),
                **kwargs,
            )
        else:
            raise ValueError("method must be differential or linear")
        return {"ok": True, "result": result}
    if name == "run_experiment":
        exp = pipeline.run_experiment(
            ctx.conn,
            arguments.get("cipher", "present"),
            arguments.get("method", "differential"),
            int(arguments["max_rounds"]),
            objective=arguments.get("objective", "weight"),
            timeout=float(arguments.get("timeout", 30)),
        )
        return {
            "ok": True,
            "result": {
                "id": exp["id"],
                "slug": exp["slug"],
                "status": exp.get("status"),
                "best_result": exp.get("best_result"),
                "benchmark_comparison": exp.get("benchmark_comparison"),
                "report_path": exp.get("report_path"),
            },
        }
    if name == "list_experiments":
        return {"ok": True, "result": pipeline.list_experiments(ctx.conn, int(arguments.get("limit", 10)))}
    if name == "get_experiment":
        exp = pipeline.get_experiment(ctx.conn, str(arguments["ident"]))
        return {"ok": bool(exp), "result": exp}
    if name == "read_file":
        path = ctx._safe(arguments["path"])
        return {"ok": True, "result": path.read_text(encoding="utf-8", errors="replace")}
    if name == "write_file":
        path = ctx._safe(arguments["path"])
        path.write_text(arguments["content"], encoding="utf-8")
        return {"ok": True, "result": f"wrote {path}"}
    if name == "run_python":
        code = arguments["code"]
        timeout = float(arguments.get("timeout", 120))
        remaining = ctx.remaining()
        if remaining is not None:
            if remaining <= 2:
                return {"ok": False, "result": "no wall-clock budget left for run_python"}
            timeout = min(timeout, max(1.0, remaining - 1.0))
        path = ctx._safe(f"agent_snippet_{int(time.time())}.py")
        path.write_text(code, encoding="utf-8")
        env = sandbox_env()
        try:
            proc = subprocess.run(
                [sys.executable, str(path)],
                cwd=str(ctx.workspace.resolve()),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "result": {"stdout": "", "stderr": f"timeout after {timeout}s"}}
        return {
            "ok": proc.returncode == 0,
            "result": {"returncode": proc.returncode, "stdout": proc.stdout[-12000:], "stderr": proc.stderr[-8000:]},
        }
    if name == "frontier_scan":
        query = arguments.get("query")
        directions = [("custom", query)] if query else None
        report = frontier.scan(directions=directions, since=arguments.get("since", "2025-01-01"),
                               limit=int(arguments.get("limit", 5)))
        return {"ok": True, "result": report}
    if name == "list_hypotheses":
        path = KB_DIR / "exploration" / "hypotheses.yaml"
        if not path.exists():
            return {"ok": True, "result": []}
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rows = data.get("hypotheses", [])[: int(arguments.get("limit", 20))]
        return {"ok": True, "result": rows}
    if name == "propose_hypothesis":
        path = KB_DIR / "exploration" / "agent-hypotheses.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
        items = (data or {}).get("hypotheses", [])
        items.append(
            {
                "time": dt.datetime.now().isoformat(timespec="seconds"),
                "title": arguments["title"],
                "target": arguments["target"],
                "idea": arguments["idea"],
                "why": arguments["why"],
                "next_step": arguments["next_step"],
                "risk": arguments.get("risk", "medium"),
                "status": "proposed",
            }
        )
        path.write_text(yaml.safe_dump({"hypotheses": items}, allow_unicode=True, sort_keys=False), encoding="utf-8")
        return {"ok": True, "result": f"appended hypothesis to {path}"}
    if name == "propose_task":
        path = KB_DIR / "exploration" / "agent-tasks.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
        items = (data or {}).get("tasks", [])
        items.append(
            {
                "time": dt.datetime.now().isoformat(timespec="seconds"),
                "title": arguments["title"],
                "description": arguments["description"],
                "priority": arguments.get("priority", "P1"),
                "status": "todo",
            }
        )
        path.write_text(yaml.safe_dump({"tasks": items}, allow_unicode=True, sort_keys=False), encoding="utf-8")
        return {"ok": True, "result": f"appended task to {path}"}
    if name == "run_hull":
        exp = pipeline.run_hull_experiment(
            ctx.conn,
            arguments.get("cipher", "present"),
            method=arguments.get("method", "differential"),
            rounds=int(arguments["rounds"]),
            max_trails=int(arguments.get("max_trails", 4)),
            timeout=float(arguments.get("timeout", 60)),
            same_weight=bool(arguments.get("same_weight", False)),
            endpoint_attempts=int(arguments.get("endpoint_attempts", 1)),
        )
        return {
            "ok": exp.get("status") == "completed",
            "result": {
                "id": exp["id"],
                "slug": exp["slug"],
                "status": exp.get("status"),
                "best": exp.get("best_result"),
                "report_path": exp.get("report_path"),
            },
        }
    if name == "sample_diff":
        exp = pipeline.run_sample_experiment(
            ctx.conn,
            rounds=int(arguments["rounds"]),
            input_diff=str(arguments["input_diff"]),
            output_diff=str(arguments["output_diff"]),
            samples=int(arguments.get("samples", 1_000_000)),
            device=arguments.get("device", "auto"),
        )
        return {
            "ok": exp.get("status") == "completed",
            "result": {
                "id": exp["id"],
                "slug": exp["slug"],
                "status": exp.get("status"),
                "best": exp.get("best_result"),
                "report_path": exp.get("report_path"),
            },
        }
    if name == "get_gpu":
        try:
            import torch

            return {
                "ok": True,
                "result": {
                    "torch": torch.__version__,
                    "cuda_available": torch.cuda.is_available(),
                    "devices": [torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())],
                },
            }
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "create_plan":
        try:
            row = plans.create_plan(
                ctx.conn,
                arguments["title"],
                arguments["spec"],
                source="agent",
                notes=arguments.get("notes"),
                validate=True,
            )
            return {"ok": True, "result": row}
        except ValueError as exc:
            return {"ok": False, "result": f"invalid plan spec: {exc}"}
    if name == "list_plans":
        return {"ok": True, "result": plans.list_plans(ctx.conn, limit=int(arguments.get("limit", 20)))}
    if name == "run_approved_plans":
        result = plans.run_approved(
            ctx.conn,
            limit=int(arguments.get("limit", 5)),
            timeout=float(arguments.get("timeout", 60)),
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "run_plan":
        try:
            result = plans.run_plan(ctx.conn, str(arguments["ident"]), timeout=float(arguments.get("timeout", 60)))
            return {"ok": bool(result.get("ok")), "result": result}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "scaffold_plan":
        try:
            result = plans.scaffold_plan(ctx.conn, str(arguments["ident"]))
            return {"ok": True, "result": result}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "get_plan":
        plan = plans.get_plan(ctx.conn, str(arguments["ident"]))
        return {"ok": bool(plan), "result": plan}
    if name == "fill_plan":
        try:
            result = plans.fill_plan(
                ctx.conn,
                str(arguments["ident"]),
                run=bool(arguments.get("run", True)),
                attempts=int(arguments.get("attempts", 2)),
                timeout=float(arguments.get("timeout", 120)),
                max_seconds=float(arguments.get("max_seconds", 600)),
                max_total_tokens=int(arguments.get("max_tokens", 12000)),
            )
            return {"ok": bool(result.get("ok")), "result": result}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "verify_evidence":
        result = evidence.verify_evidence(ctx.conn, int(arguments["evidence_id"]))
        return {"ok": bool(result and result.get("status") == "ok"), "result": result}
    if name == "list_evidence":
        return {
            "ok": True,
            "result": evidence.list_evidence(
                ctx.conn,
                experiment_id=arguments.get("experiment_id"),
                plan_id=arguments.get("plan_id"),
                limit=int(arguments.get("limit", 20)),
            ),
        }
    if name == "start_campaign":
        result = campaign.start(
            ctx.conn,
            arguments["title"],
            arguments["goal"],
            steps=int(arguments.get("steps", 3)),
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "run_campaign":
        result = campaign.run(
            ctx.conn,
            str(arguments["ident"]),
            steps=int(arguments.get("steps", 1)),
            autonomous=bool(arguments.get("autonomous", False)),
            fill=bool(arguments.get("fill", False)),
            timeout=float(arguments.get("timeout", 90)),
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "campaign_tree":
        result = campaign.tree(ctx.conn, str(arguments["ident"]))
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "load_skill":
        skill = skills_lib.get_skill(str(arguments.get("name") or ""))
        if not skill:
            available = [s["name"] for s in skills_lib.list_skills()]
            return {"ok": False, "result": f"skill not found: {arguments.get('name')}; available={available}"}
        return {"ok": True, "result": skill}
    if name == "living_memory_read":
        isolation = ctx.isolation or "standard"
        wanted = arguments.get("name")
        if wanted:
            try:
                key = living_memory.canonical_name(str(wanted))
            except ValueError as exc:
                return {"ok": False, "result": str(exc)}
            if key not in living_memory.visible_files(isolation):
                return {"ok": False, "result": f"layer {key} is not visible in isolation mode '{isolation}'"}
            return {"ok": True, "result": {"name": key, "text": living_memory.read_file(key)}}
        return {
            "ok": True,
            "result": {
                "isolation": isolation,
                "files": {key: living_memory.read_file(key) for key in living_memory.visible_files(isolation)},
                "status": [row for row in living_memory.status()
                           if row["name"] in living_memory.visible_files(isolation)],
            },
        }
    if name == "living_memory_append":
        isolation = ctx.isolation or "standard"
        if isolation != "standard":
            return {"ok": False, "result": f"living memory is read-only in isolation mode '{isolation}'"}
        try:
            key = living_memory.canonical_name(str(arguments["name"]))
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
        if key == "ARCHIVE_LOG":
            return {"ok": False, "result": "ARCHIVE_LOG is managed by archive, not append"}
        try:
            res = living_memory.append(key, str(arguments["text"]))
        except living_memory.MemoryBudgetError as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": True, "result": res}
    if name == "library_search":
        hits = library.search(
            ctx.conn, str(arguments["query"]), limit=int(arguments.get("limit", 8)),
            paper=arguments.get("paper"),
        )
        return {"ok": True, "result": hits}
    if name == "library_read":
        try:
            result = library.read_pages(
                ctx.conn, str(arguments["paper"]), pages=arguments.get("pages"),
                max_chars=int(arguments.get("max_chars", 12000)),
            )
            return {"ok": True, "result": result}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "library_cards":
        if ctx.isolation in ("clean_room", "zero_import"):
            return {"ok": False, "result": f"library cards are not visible in isolation mode '{ctx.isolation}'"}
        rows = library.list_cards(
            ctx.conn, status=arguments.get("status", "approved"),
            paper=arguments.get("paper"), limit=int(arguments.get("limit", 20)),
        )
        return {"ok": True, "result": rows}
    if name == "library_card_add":
        if ctx.isolation != "standard":
            return {"ok": False, "result": f"cannot add cards in isolation mode '{ctx.isolation}'"}
        try:
            card = library.add_card(
                ctx.conn, str(arguments["paper"]), str(arguments["title"]),
                str(arguments["body"]), pages=str(arguments.get("pages") or ""),
                created_by=f"agent:{ctx.role or 'agent'}", approve=False,
            )
            return {"ok": True, "result": card}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "submit_compute_job":
        timeout = float(arguments.get("timeout", 600))
        remaining = ctx.remaining()
        if remaining is not None:
            if remaining < 10:
                return {"ok": False, "result": "remaining wall-clock < 10s; refusing to submit a compute job"}
            timeout = min(timeout, max(5.0, remaining - 5.0))
        try:
            job = async_compute.submit_job(
                ctx.conn,
                code=str(arguments["code"]),
                timeout=timeout,
                label=arguments.get("label"),
                args=list(arguments.get("args") or []),
                max_concurrent=int(ctx.max_concurrent_jobs or 2),
                session_id=ctx.session_id,
                role=ctx.role,
            )
            job.pop("code", None)
            return {"ok": True, "result": job}
        except async_compute.ComputeLimitError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "get_compute_job":
        job = async_compute.get_job(ctx.conn, str(arguments["job_id"]))
        if not job:
            return {"ok": False, "result": f"compute job not found: {arguments['job_id']}"}
        job.pop("code", None)
        job["stdout_tail"] = str(job.get("stdout") or "")[-3000:]
        job["stderr_tail"] = str(job.get("stderr") or "")[-1500:]
        job.pop("stdout", None)
        job.pop("stderr", None)
        return {"ok": True, "result": job}
    if name == "list_compute_jobs":
        return {
            "ok": True,
            "result": async_compute.list_jobs(
                ctx.conn, status=arguments.get("status"), limit=int(arguments.get("limit", 10))
            ),
        }
    if name == "cancel_compute_job":
        try:
            job = async_compute.cancel_job(ctx.conn, str(arguments["job_id"]))
            job.pop("code", None)
            return {"ok": True, "result": job}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "analyze_sbox":
        from ..analysis import sbox_analyzer, spn_ciphers

        table = arguments.get("table")
        cipher_slug = str(arguments.get("cipher") or "").strip().lower()
        include_tables = bool(arguments.get("include_tables", False))
        export_constraints = str(arguments.get("export_constraints") or "").strip().lower()
        if table is not None:
            prof = sbox_analyzer.full_sbox_report(
                [int(x) for x in table],
                export_constraints=export_constraints,
                include_tables=include_tables,
            )
            return {"ok": True, "result": {"source": "custom", **prof}}
        if not cipher_slug:
            return {"ok": False, "result": "provide either 'cipher' or 'table'"}
        if cipher_slug in spn_ciphers.ALL_SPN_SPECS:
            spec = spn_ciphers.ALL_SPN_SPECS[cipher_slug]
            prof = sbox_analyzer.full_sbox_report(
                spec.sbox,
                export_constraints=export_constraints,
                include_tables=include_tables,
            )
            return {"ok": True, "result": {"cipher": cipher_slug, "source": "spn_spec", **prof}}
        record = kb.get_cipher(ctx.conn, cipher_slug)
        if not record:
            return {"ok": False, "result": f"cipher not found: {cipher_slug}"}
        profiles = []
        for comp in record.get("components") or []:
            if comp.get("kind") != "sbox":
                continue
            spec = comp.get("spec") or {}
            tables = spec.get("tables") or ([spec["table"]] if "table" in spec else [])
            for idx, tbl in enumerate(tables):
                if isinstance(tbl, list) and tbl:
                    try:
                        p = sbox_analyzer.full_sbox_report(
                            [int(x) for x in tbl],
                            export_constraints=export_constraints,
                            include_tables=include_tables,
                        )
                        profiles.append({"name": comp.get("name"), "index": idx, **p})
                    except Exception as exc:
                        profiles.append({"name": comp.get("name"), "index": idx, "error": str(exc)})
        if not profiles:
            return {"ok": False, "result": f"no S-box table found in KB for '{cipher_slug}'"}
        return {"ok": True, "result": {"cipher": cipher_slug, "sboxes": profiles}}
    if name == "check_impossible_differential":
        from ..analysis import impossible

        timeout = float(arguments.get("timeout", 20.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(1.0, rem - 2.0))
        cipher_slug = str(arguments["cipher"]).lower()
        rounds = int(arguments["rounds"])
        din = arguments.get("input_diff")
        dout = arguments.get("output_diff")
        if din and dout:
            res = impossible.check_for(
                cipher_slug, rounds, int(str(din), 16), int(str(dout), 16), timeout=timeout
            ).as_dict()
        else:
            res = impossible.search_single_bit(
                cipher_slug, rounds, max_pairs=int(arguments.get("max_pairs", 32)),
                timeout=min(timeout, 5.0),
            )
        return {"ok": True, "result": res}
    if name == "search_division_property":
        from ..analysis import division, integral_eval

        timeout = float(arguments.get("timeout", 15.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(1.0, rem - 2.0))
        active = integral_eval.parse_bits(str(arguments.get("active_bits", "0-15")))
        bits_arg = arguments.get("bits")
        bits = integral_eval.parse_bits(str(bits_arg)) if bits_arg else None
        res = division.search_for(
            str(arguments["cipher"]).lower(), int(arguments["rounds"]), active,
            timeout=timeout, bits=bits,
        ).as_dict()
        return {"ok": True, "result": res}
    if name == "search_boomerang":
        from ..analysis import boomerang

        timeout = float(arguments.get("timeout", 30.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(2.0, rem - 2.0))
        res = boomerang.plan_for(
            str(arguments["cipher"]).lower(),
            int(arguments["upper_rounds"]),
            int(arguments["lower_rounds"]),
            timeout=timeout,
            middle_rounds=int(arguments.get("middle_rounds", 1)),
        ).as_dict()
        return {"ok": True, "result": res}
    if name == "search_differential_linear":
        from ..analysis import differential_linear

        timeout = float(arguments.get("timeout", 30.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(2.0, rem - 2.0))
        res = differential_linear.plan_for(
            str(arguments["cipher"]).lower(),
            int(arguments["differential_rounds"]),
            int(arguments["linear_rounds"]),
            timeout=timeout,
            middle_rounds=int(arguments.get("middle_rounds", 1)),
        ).as_dict()
        return {"ok": True, "result": res}
    if name == "plan_key_recovery":
        from ..analysis import key_recovery

        timeout = float(arguments.get("timeout", 30.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(2.0, rem - 2.0))
        cipher_slug = str(arguments["cipher"]).lower()
        res = key_recovery.plan_from_search(
            cipher_slug,
            int(arguments["rounds"]),
            key_bits=int(arguments.get("key_bits", 80 if cipher_slug == "present" else 128)),
            recovery_rounds=int(arguments.get("recovery_rounds", 1)),
            target_pairs=int(arguments.get("target_pairs", 2)),
            timeout=timeout,
        ).as_dict()
        return {"ok": True, "result": res}
    if name == "estimate_attack_cost":
        from .. import attack as attack_lib

        if arguments.get("attack_id") is not None:
            res = attack_lib.from_attack_record(ctx.conn, int(arguments["attack_id"]))
            return {"ok": True, "result": res.as_dict() if hasattr(res, "as_dict") else res}
        method = str(arguments.get("method") or "differential").lower()
        prob = arguments.get("probability_log2")
        if prob is None:
            return {"ok": False, "result": "provide either 'attack_id' or 'probability_log2'"}
        if method.startswith("linear"):
            res = attack_lib.estimate_linear(
                cipher=str(arguments.get("cipher") or "unknown"),
                correlation_log2=float(prob),
                key_bits=int(arguments.get("key_bits") or 128),
                block_bits=int(arguments.get("block_bits") or 64),
                guessed_key_bits=int(arguments.get("guessed_key_bits") or 0),
                distinguisher_rounds=int(arguments.get("distinguisher_rounds") or 1),
                key_recovery_rounds=int(arguments.get("key_recovery_rounds") or 0),
            )
        else:
            res = attack_lib.estimate_differential(
                cipher=str(arguments.get("cipher") or "unknown"),
                probability_log2=float(prob),
                key_bits=int(arguments.get("key_bits") or 128),
                block_bits=int(arguments.get("block_bits") or 64),
                guessed_key_bits=int(arguments.get("guessed_key_bits") or 0),
                distinguisher_rounds=int(arguments.get("distinguisher_rounds") or 1),
                key_recovery_rounds=int(arguments.get("key_recovery_rounds") or 0),
            )
        return {"ok": True, "result": res.as_dict() if hasattr(res, "as_dict") else res}
    if name == "living_memory_archive":
        if ctx.isolation != "standard":
            return {"ok": False, "result": f"living memory is read-only in isolation mode '{ctx.isolation}'"}
        try:
            res = living_memory.archive(
                str(arguments["layer"]),
                matcher=arguments.get("matcher"),
            )
            return {"ok": True, "result": res}
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "search_skills":
        include_papers = ctx.isolation == "standard"
        hits = skills_lib.search_skills(
            str(arguments.get("query") or ""),
            tag=arguments.get("tag"),
            include_papers=include_papers,
            limit=int(arguments.get("limit", 10)),
        )
        return {"ok": True, "result": hits}
    if name == "solve_guess_and_determine":
        from ..analysis import autoguess

        timeout = float(arguments.get("timeout", 20.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(1.0, rem - 2.0))
        res = autoguess.solve_guess_and_determine(
            arguments.get("relations") or [],
            known=arguments.get("known") or [],
            targets=arguments.get("targets"),
            max_steps=int(arguments.get("max_steps", 10)),
            timeout=timeout,
        )
        return {"ok": True, "result": res}
    if name == "evaluate_avalanche":
        from ..analysis import avalanche

        res = avalanche.evaluate_avalanche(
            str(arguments["cipher"]),
            rounds=int(arguments["rounds"]) if arguments.get("rounds") is not None else None,
            mode=str(arguments.get("mode") or "plaintext"),
            trials=int(arguments.get("trials", 64)),
            max_input_bits=int(arguments["max_input_bits"]) if arguments.get("max_input_bits") else None,
        )
        return {"ok": True, "result": res}
    if name == "check_zero_correlation":
        from ..analysis import zero_correlation

        timeout = float(arguments.get("timeout", 20.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(1.0, rem - 2.0))
        cipher_slug = str(arguments["cipher"]).lower()
        rounds = int(arguments["rounds"])
        in_m = arguments.get("input_mask")
        out_m = arguments.get("output_mask")
        if in_m and out_m:
            res = zero_correlation.check_for(
                cipher_slug, rounds, int(str(in_m), 16), int(str(out_m), 16), timeout=timeout
            ).as_dict()
        else:
            res = zero_correlation.search_single_bit(
                cipher_slug, rounds, max_pairs=int(arguments.get("max_pairs", 32)),
                timeout=min(timeout, 5.0),
            )
        return {"ok": True, "result": res}
    if name == "search_cube_attack":
        from ..analysis import stream_cube

        res = stream_cube.search_cube(
            str(arguments["cipher"]).lower(),
            int(arguments["rounds"]),
            cube_size=int(arguments.get("cube_size", 3)),
            max_cubes=int(arguments.get("max_cubes", 24)),
        )
        return {"ok": True, "result": res}
    if name == "analyze_sha2_diff":
        from ..analysis import sha2_diff

        alg = str(arguments.get("algorithm") or "sha256").lower()
        mode = str(arguments.get("mode") or "diff").lower()
        if mode == "modify":
            block_size = 64 if alg == "sha256" else 128
            res = sha2_diff.single_step_message_modify(
                alg, b"\x00" * block_size,
                int(arguments.get("step", 0)),
                int(str(arguments.get("target_a", "12345678")), 16),
            )
        else:
            res = sha2_diff.sample_diff(
                alg,
                steps=int(arguments.get("steps", 8)),
                samples=int(arguments.get("samples", 64)),
            )
        return {"ok": True, "result": res}
    if name == "analyze_rotational_xor":
        from ..analysis import rotational_xor

        res = rotational_xor.evaluate_speck32_rx(
            rounds=int(arguments.get("rounds", 3)),
            gamma=int(arguments.get("gamma", 1)),
            samples=int(arguments.get("samples", 4096)),
        )
        return {"ok": True, "result": res}
    if name == "analyze_cipher_dag":
        from ..analysis import cipher_ir

        timeout = float(arguments.get("timeout", 20.0))
        rem = ctx.remaining()
        if rem is not None:
            timeout = min(timeout, max(2.0, rem - 2.0))
        res = cipher_ir.analyze_preset_dag(
            str(arguments.get("preset") or "present"),
            rounds=int(arguments.get("rounds", 2)),
            run_differential=bool(arguments.get("run_differential", True)),
            run_linear=bool(arguments.get("run_linear", True)),
            run_autoguess=bool(arguments.get("run_autoguess", True)),
            run_stats=bool(arguments.get("run_stats", True)),
            timeout=timeout,
        )
        return {"ok": True, "result": res}
    if name == "list_paper_reproductions":
        from ..analysis import paper_repro_suite

        items = paper_repro_suite.list_reproductions()
        cat = str(arguments.get("category") or "").strip().lower()
        if cat:
            items = [it for it in items if cat in it["category"].lower()]
        return {"ok": True, "result": {"count": len(items), "reproductions": items}}
    if name == "reproduce_paper":
        from ..analysis import paper_repro_suite

        try:
            res = paper_repro_suite.run_reproduction(str(arguments["paper"]))
            return {"ok": bool(res.get("verified")), "result": res}
        except KeyError as exc:
            return {"ok": False, "result": str(exc)}
    if name == "run_advanced_primitive":
        from ..analysis import advanced_primitives as ap

        prim = str(arguments["primitive"]).strip().lower()
        cipher = str(arguments.get("cipher") or "present").strip().lower()
        params = dict(arguments.get("params") or {})
        try:
            if prim == "impossible_boomerang":
                res = ap.check_impossible_boomerang(
                    cipher,
                    upper_rounds=int(params.get("upper_rounds", 1)),
                    lower_rounds=int(params.get("lower_rounds", 1)),
                    timeout=float(params.get("timeout", 15.0)),
                )
            elif prim == "super_sbox_inbound":
                res = ap.solve_super_sbox_inbound(
                    cipher if cipher in ("led", "midori", "skinny", "prince") else "led",
                    delta_in=params.get("delta_in", (1, 0, 0, 0)),
                    delta_out=params.get("delta_out"),
                )
            elif prim == "quantum_resources":
                res = ap.estimate_quantum_resources(
                    str(params.get("cipher_name") or cipher.upper()),
                    int(params.get("block_bits", 128)),
                    int(params.get("key_bits", 128)),
                    method=str(params.get("method", "grover")),
                )
            elif prim == "simon_even_mansour":
                res = ap.simulate_simon_even_mansour(
                    n_bits=int(params.get("n_bits", 6)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "diamond_herding":
                res = ap.build_diamond_structure(
                    hash_bits=int(params.get("hash_bits", 12)),
                    leaf_log2=int(params.get("leaf_log2", 4)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "ml_distinguisher":
                res = ap.evaluate_feature_distinguisher(
                    cipher if cipher in ("present", "gift", "speck32") else "present",
                    rounds=int(params.get("rounds", 3)),
                    input_diff=int(params.get("input_diff", 0xF)),
                    train_samples=int(params.get("train_samples", 800)),
                    test_samples=int(params.get("test_samples", 800)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "biclique_partition":
                res = ap.evaluate_biclique_partition(
                    str(params.get("cipher_name") or cipher.upper()),
                    key_bits=int(params.get("key_bits", 128)),
                    total_rounds=int(params.get("total_rounds", 32)),
                    biclique_rounds=int(params.get("biclique_rounds", 4)),
                    delta_bits=int(params.get("delta_bits", 8)),
                    nabla_bits=int(params.get("nabla_bits", 8)),
                    active_sbox_fraction=float(params.get("active_sbox_fraction", 0.45)),
                    matching_bits=int(params.get("matching_bits", 16)),
                )
            elif prim == "branch_number":
                res = ap.compute_linear_branch_number(
                    cipher if cipher in ("led", "midori", "skinny", "prince") else "led"
                )
            elif prim == "monomial_prediction":
                from ..analysis import nextgen_primitives as ngp

                res = ngp.monomial_prediction_spn(
                    cipher,
                    rounds=int(params.get("rounds", 2)),
                    active_bits=params.get("active_bits", (0, 1, 2, 3)),
                    keys=int(params.get("keys", 4)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "fast_correlation_lfsr":
                from ..analysis import nextgen_primitives as ngp

                res = ngp.fast_correlation_lfsr_attack(
                    taps=params.get("taps", (10, 3)),
                    bias_epsilon=float(params.get("bias_epsilon", 0.25)),
                    keystream_len=int(params.get("keystream_len", 768)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "mitm_preimage":
                from ..analysis import nextgen_primitives as ngp

                res = ngp.mitm_preimage_md(
                    target_digest=params.get("target_digest"),
                    chunk_bits=int(params.get("chunk_bits", 10)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "invariant_subspace":
                from ..analysis import nextgen_primitives as ngp

                res = ngp.detect_invariant_subspace(cipher)
            elif prim == "truncated_diff":
                from ..analysis import nextgen_primitives as ngp

                res = ngp.truncated_diff_search(
                    cipher if cipher in ("aes", "led", "midori", "skinny", "craft") else "skinny",
                    rounds=int(params.get("rounds", 4)),
                    related_tweakey=bool(params.get("related_tweakey", False)),
                    max_tk_cancellations=int(params.get("max_tk_cancellations", 2)),
                    timeout=float(params.get("timeout", 15.0)),
                )
            elif prim == "sponge_collision_zerosum":
                from ..analysis import nextgen_primitives as ngp

                res = ngp.sponge_truncated_collision_and_zerosum(
                    cipher if cipher in ("ascon", "sha3", "xoodoo", "gimli") else "ascon",
                    trunc_bits=int(params.get("trunc_bits", 16)),
                    zero_sum_rounds=int(params.get("zero_sum_rounds", 2)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "dag_linear_and_stats":
                from ..analysis import cipher_ir

                res = cipher_ir.analyze_preset_dag(
                    str(params.get("preset") or cipher),
                    rounds=int(params.get("rounds", 2)),
                    run_differential=bool(params.get("run_differential", True)),
                    run_linear=bool(params.get("run_linear", True)),
                    run_autoguess=bool(params.get("run_autoguess", True)),
                    run_stats=bool(params.get("run_stats", True)),
                    timeout=float(params.get("timeout", 20.0)),
                )
            elif prim == "sbox_invariants_and_equiv":
                from ..analysis import sbox_analyzer as sa
                from ..web_console import _sbox_registry

                reg = _sbox_registry()
                s1 = params.get("sbox") or (reg[cipher]["table"] if cipher in reg else reg["present"]["table"])
                inv = sa.sbox_cryptographic_invariants(s1)
                if "compare_sbox" in params or "compare_cipher" in params:
                    cc = str(params.get("compare_cipher", "gift")).lower()
                    s2 = params.get("compare_sbox") or (reg[cc]["table"] if cc in reg else reg["gift"]["table"])
                    inv["equivalence"] = sa.check_affine_equivalence(s1, s2)
                res = inv
            elif prim == "trail_realizability":
                from ..analysis import blind_bench

                res = blind_bench.verify_trail_realizability(
                    cipher,
                    rounds=int(params.get("rounds", 3)),
                    keys=int(params.get("keys", 8)),
                    pairs_per_key=int(params.get("pairs_per_key", 512)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "blind_benchmark":
                from ..analysis import blind_bench

                res = blind_bench.run_blind_discovery_benchmark(
                    timeout=float(params.get("timeout", 20.0)),
                    seed=int(params.get("seed", 2026)),
                )
            elif prim == "frontier_cipher_analysis":
                from ..analysis import frontier_ciphers as fc

                supported_fc = (
                    "blake3", "blake2s", "ripemd128", "siphash", "deoxys-bc", "poseidon2",
                    "poly1305", "chacha20-poly1305", "qarma64", "serpent",
                    "lowmc", "aria", "chaskey",
                )
                target = cipher if cipher in supported_fc else "deoxys-bc"
                if target == "blake3":
                    res = fc.analyze_blake3_diff(rounds=int(params.get("rounds", 2)))
                elif target == "blake2s":
                    res = fc.analyze_blake2s_diff(rounds=int(params.get("rounds", 2)))
                elif target == "ripemd128":
                    res = fc.analyze_ripemd128_diff(steps=int(params.get("steps", 16)))
                elif target == "siphash":
                    res = fc.analyze_siphash_diff(rounds=int(params.get("rounds", 2)))
                elif target == "poseidon2":
                    res = fc.analyze_poseidon2_cico(
                        rounds_full=int(params.get("rounds_full", 2)),
                        rounds_partial=int(params.get("rounds_partial", 1)),
                    )
                elif target == "poly1305":
                    res = fc.analyze_poly1305_nonce_reuse(seed=int(params.get("seed", 42)))
                elif target == "chacha20-poly1305":
                    res = fc.analyze_chacha20_poly1305_nonce_reuse(seed=int(params.get("seed", 42)))
                elif target == "qarma64":
                    res = fc.analyze_qarma64_audit(rounds=int(params.get("rounds", 5)))
                elif target == "serpent":
                    res = fc.analyze_serpent_sboxes(rounds=int(params.get("rounds", 4)))
                elif target == "lowmc":
                    res = fc.analyze_lowmc_algebraic(rounds=int(params.get("rounds", 2)))
                elif target == "aria":
                    res = fc.analyze_aria_involutional(rounds=int(params.get("rounds", 4)))
                elif target == "chaskey":
                    res = fc.analyze_chaskey_dl(rounds=int(params.get("rounds", 3)))
                else:
                    res = fc.analyze_deoxys_active(
                        rounds=int(params.get("rounds", 4)),
                        related_tweakey=bool(params.get("related_tweakey", True)),
                        tweakey_words=int(params.get("tweakey_words", 2)),
                    )
            elif prim == "export_formal_models":
                from ..analysis import model_exporter as me

                res = me.export_all_formats(
                    str(params.get("preset") or cipher),
                    rounds=int(params.get("rounds", 2)),
                    verify_live=bool(params.get("verify_live", True)),
                    include_content=bool(params.get("include_content", False)),
                )
            elif prim == "evolve_distinguisher":
                from ..analysis import evolve_distinguisher as ev
                from ..analysis import spn_ciphers as _spnc

                ev_allowed = set(_spnc.ALL_SPN_SPECS.keys()) | {"speck32", "siphash"}
                res = ev.evolve_differential_linear(
                    cipher if cipher in ev_allowed else "speck32",
                    rounds=int(params.get("rounds", 3)),
                    population_size=int(params.get("population_size", 12)),
                    generations=int(params.get("generations", 4)),
                    eval_samples=int(params.get("eval_samples", 256)),
                    heldout_samples=int(params.get("heldout_samples", 2048)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "spn_hull_clustering":
                from ..analysis import spn_ciphers as _spnc, spn_hull as _sh

                c_spn = cipher if cipher in _spnc.ALL_SPN_SPECS else "present"
                if bool(params.get("linear", False)):
                    res = _sh.estimate_linear_hull(
                        c_spn,
                        int(params.get("rounds", 2)),
                        max_trails=int(params.get("max_trails", 12)),
                        timeout=float(params.get("timeout", 20.0)),
                    )
                else:
                    res = _sh.estimate_diff_hull(
                        c_spn,
                        int(params.get("rounds", 2)),
                        max_trails=int(params.get("max_trails", 12)),
                        timeout=float(params.get("timeout", 20.0)),
                    )
            elif prim == "rebound_analyze":
                from ..analysis import rebound_analyzer as _ra, spn_ciphers as _spnc

                c_spn = cipher if cipher in _spnc.ALL_SPN_SPECS else "skinny"
                res = _ra.analyze_rebound(
                    c_spn,
                    inbound_rounds=int(params.get("inbound_rounds", 2)),
                    outbound_forward=int(params.get("outbound_forward", 2)),
                    outbound_backward=int(params.get("outbound_backward", 2)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "mitm_dag_analyze":
                from ..analysis import cipher_ir as _cir, mitm_analyzer as _ma

                preset = str(params.get("preset") or cipher).lower()
                if preset not in set(_cir.list_preset_dags()):
                    preset = "speck32" if "speck" in preset else "present"
                res = _ma.analyze_mitm_dag(
                    preset,
                    rounds=int(params.get("rounds", 3)),
                    key_bits=int(params.get("key_bits", 128)),
                    timeout=float(params.get("timeout", 15.0)),
                )
            elif prim == "empirical_verify":
                from ..analysis import empirical_verifier as _ev, spn_ciphers as _spnc

                c_ev = "speck32" if cipher == "speck" else ("simon32" if cipher == "simon" else (cipher if cipher in set(_spnc.ALL_SPN_SPECS.keys()) | {"speck32", "simon32"} else "present"))
                mode = str(params.get("mode") or "diff").lower()
                rounds = int(params.get("rounds", 2))
                in_d = int(str(params.get("input_diff", "0xf")), 0)
                out_d = int(str(params.get("output_diff", "0x1")), 0)
                samples = int(params.get("samples", 4096))
                seed = int(params.get("seed", 42))
                if mode == "dl":
                    res = _ev.verify_dl_empirical(c_ev, rounds, in_d, out_d, samples=samples, seed=seed)
                elif mode == "boomerang":
                    res = _ev.verify_boomerang_quartet_empirical(c_ev, rounds, in_d, out_d, samples=samples, seed=seed)
                else:
                    res = _ev.verify_differential_empirical(c_ev, rounds, in_d, out_d, samples=samples, seed=seed)
            elif prim == "audit_8bit_sboxes":
                from ..analysis import sbox_analyzer as _sa

                sname = str(params.get("name") or "").strip().lower()
                if sname:
                    reg8 = _sa.builtin_8bit_sboxes()
                    if sname not in reg8:
                        raise KeyError(f"unknown 8-bit S-box: {sname}")
                    lbl, tbl = reg8[sname]
                    res = _sa.profile_8bit_sbox(tbl, name=lbl)
                else:
                    res = _sa.audit_all_8bit_sboxes()
            elif prim == "dag_formal_prove":
                from ..analysis import cipher_ir as _cir

                preset = str(params.get("preset") or cipher).lower()
                if preset not in set(_cir.list_preset_dags()):
                    preset = "present"
                rounds = int(params.get("rounds", 2))
                in_val = int(str(params.get("input_value", "0x1")), 0)
                out_val = int(str(params.get("output_value", "0x1")), 0)
                dag = _cir.build_preset_dag(preset, rounds=rounds)
                in_d = {name: (in_val if i == 0 else 0) for i, name in enumerate(dag.inputs())}
                out_d = {name: (out_val if i == 0 else 0) for i, name in enumerate(dag.outputs())}
                if str(params.get("mode") or "impossible").lower() == "zero-correlation":
                    res = dag.check_zero_correlation(in_d, out_d, timeout=float(params.get("timeout", 15.0)))
                else:
                    res = dag.check_impossible_differential(in_d, out_d, timeout=float(params.get("timeout", 15.0)))
            elif prim == "wide_trail_audit":
                from ..analysis import wide_trail as _wt

                slug = str(params.get("slug") or "").strip().lower()
                if slug and slug in _wt.DIFFUSION_SPECS:
                    mat = _wt.analyze_diffusion_matrix(slug)
                    wtb = _wt.prove_wide_trail_active_bound(slug, rounds=int(params.get("rounds", 4)), timeout=float(params.get("timeout", 10.0)))
                    res = {"matrix": mat, "wide_trail_bound": wtb, "verified": bool(mat["verified"] and wtb["verified"])}
                else:
                    res = _wt.audit_all_diffusion_layers()
                    res["verified"] = bool(res.get("all_verified", False))
            elif prim == "conditional_cube_analyze":
                from ..analysis import conditional_cube as _cc

                c_cc = "trivium" if cipher == "trivium" else "ascon"
                rounds = int(params.get("rounds", 3 if c_cc == "ascon" else 288))
                res = _cc.analyze_conditional_cube(
                    c_cc,
                    rounds=rounds,
                    cube_dim=int(params.get("cube_dim", 4)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "physical_fault_suite":
                from ..analysis import fault_sidechannel as _fs

                mode = str(params.get("mode") or "suite").strip().lower()
                seed = int(params.get("seed", 42))
                if mode == "dfa":
                    res = _fs.run_aes128_dfa_piret_quisquater(seed=seed)
                elif mode == "cpa":
                    res = _fs.run_aes128_cpa_simulation(
                        num_traces=int(params.get("num_traces", 120)),
                        noise_sigma=float(params.get("noise_sigma", 1.2)),
                        seed=seed,
                    )
                elif mode == "sifa":
                    res = _fs.run_aes_sifa_simulation(seed=seed)
                else:
                    res = _fs.run_physical_cryptanalysis_suite(seed=seed)
            elif prim == "quantum_maxdepth_eval":
                from ..analysis import quantum_analyzer as _qa

                mode = str(params.get("mode") or "portfolio").strip().lower()
                if mode == "grover":
                    q_alias = {
                        "aes": "aes-128", "ascon": "ascon-128", "present": "present-128",
                        "gift": "gift-128", "skinny": "skinny-128-128", "saturnin": "saturnin-256",
                        "sha3": "sha3-256",
                    }
                    qc = str(params.get("cipher") or q_alias.get(cipher, cipher)).lower()
                    if qc not in _qa.QUANTUM_CIRCUIT_PROFILES:
                        qc = "aes-128"
                    res = _qa.evaluate_grover_maxdepth(qc)
                elif mode == "collision":
                    res = _qa.evaluate_quantum_collision(int(params.get("digest_bits", 256)))
                elif mode == "simon":
                    res = _qa.evaluate_simon_and_gms(str(params.get("construction") or "even-mansour").lower())
                else:
                    res = _qa.audit_quantum_portfolio()
            elif prim == "hash_collision_suite":
                from ..analysis import hash_collision_engine as _hc

                mode = str(params.get("mode") or "suite").strip().lower()
                seed = int(params.get("seed", 42))
                if mode == "md4_multistep":
                    res = _hc.analyze_md4_modular_and_multistep(samples=128, seed=seed)
                elif mode == "sha256_neutral":
                    res = _hc.analyze_sha256_neutral_bits(target_step=10, trials=64, seed=seed)
                elif mode == "expandable_preimage":
                    res = _hc.run_expandable_second_preimage(state_bits=16, k=5, seed=seed)
                elif mode == "diamond_herding":
                    res = _hc.run_diamond_herding_attack(state_bits=16, k=4, seed=seed)
                else:
                    res = _hc.run_hash_collision_suite(seed=seed)
            elif prim == "neural_distinguisher_train":
                from ..analysis import neural_distinguisher as _nd

                c_nd = "simon32" if "simon" in cipher else "speck32"
                res = _nd.train_and_evaluate_neural_distinguisher(
                    c_nd,
                    rounds=int(params.get("rounds", 5)),
                    train_samples=int(params.get("train_samples", 1200)),
                    test_samples=int(params.get("test_samples", 800)),
                    seed=int(params.get("seed", 42)),
                )
            elif prim == "algebraic_stream_ao_eval":
                from ..analysis import algebraic_stream_ao as _ao

                mode = str(params.get("mode") or "both").strip().lower()
                seed = int(params.get("seed", 42))
                if mode == "courtois_meier":
                    res = _ao.run_courtois_meier_algebraic_attack(lfsr_len=int(params.get("lfsr_len", 16)), seed=seed)
                elif mode == "ao_cico":
                    res = _ao.evaluate_ao_groebner_and_freelunch()
                else:
                    cm = _ao.run_courtois_meier_algebraic_attack(lfsr_len=16, seed=seed)
                    ao = _ao.evaluate_ao_groebner_and_freelunch()
                    res = {"courtois_meier": cm, "ao_cico": ao, "verified": bool(cm["verified"] and ao["verified"])}
            elif prim == "tweakey_cpsat_analyze":
                from ..analysis import tweakey_analyzer as _tk

                c_tk = str(params.get("cipher") or cipher or "").strip().lower()
                r_tk = int(params.get("rounds", 5))
                if c_tk in _tk.TWEAKEY_SPECS:
                    res = _tk.compare_tweakey_models(c_tk, rounds=r_tk, timeout=float(params.get("timeout", 10.0)))
                else:
                    res = _tk.audit_all_tweakey_ciphers(rounds=r_tk, timeout=float(params.get("timeout", 10.0)))
            elif prim == "arx_dl_analyze":
                from ..analysis import arx_dl_analyzer as _ad

                c_ad = str(params.get("cipher") or "").strip().lower()
                if c_ad in _ad.ARX_DL_DEFAULT_ROUNDS:
                    res = _ad.sweep_arx_differential_linear(c_ad, rounds=params.get("rounds"), samples=int(params.get("samples", 2048)), seed=int(params.get("seed", 42)))
                else:
                    res = _ad.audit_all_arx_dl(samples=int(params.get("samples", 2048)), seed=int(params.get("seed", 42)))
            elif prim == "sbox_connectivity_audit":
                from ..analysis import connectivity_analyzer as _ca

                res = _ca.audit_all_sbox_connectivity(
                    bits=str(params.get("bits") or "all"),
                    cipher=str(params.get("cipher") or "").strip() or None,
                )
                if bool(params.get("include_division", False)):
                    res["spn_division_audit"] = _ca.audit_spn_division_bounds()
            elif prim == "impossible_zc_prove":
                from ..analysis import impossible_zc_analyzer as _iz

                c_iz = str(params.get("cipher") or "").strip().lower()
                if c_iz in _iz.SPN_TRUNCATED_SPECS:
                    sp = _iz.SPN_TRUNCATED_SPECS[c_iz]
                    mode_iz = str(params.get("mode") or "impossible")
                    r_iz = int(params.get("rounds") or (sp.known_zc_rounds if mode_iz == "zc" else sp.known_id_rounds))
                    res = _iz.prove_spn_impossible_or_zc(c_iz, r_iz, mode=mode_iz)
                elif c_iz:
                    res = _iz.prove_gfn_umethod_impossible(c_iz)
                else:
                    res = _iz.audit_all_impossible_and_zc()
            elif prim == "invariant_subspace_audit":
                from ..analysis import invariant_subspace_prover as _isp

                m_inv = str(params.get("mode") or "all").strip().lower()
                if m_inv == "sbox4":
                    res = _isp.audit_all_sbox4_invariants()
                elif m_inv == "midori":
                    res = _isp.prove_midori64_nonlinear_invariant(samples=int(params.get("samples") or 500))
                elif m_inv == "printcipher":
                    res = _isp.prove_printcipher48_invariant_subspace(samples=int(params.get("samples") or 500))
                elif m_inv == "aes":
                    res = _isp.prove_aes128_subspace_trails()
                else:
                    res = _isp.audit_all_invariants()
            elif prim == "algebraic_slide_rx_audit":
                from ..analysis import algebraic_slide_prover as _asp

                m_srx = str(params.get("mode") or "all").strip().lower()
                if m_srx == "slide":
                    res = _asp.prove_slide_and_advanced_slide()
                elif m_srx == "symmetry":
                    res = _asp.prove_related_key_symmetries()
                elif m_srx == "bcd":
                    res = _asp.prove_higher_order_bcd_degrees()
                elif m_srx == "rx":
                    res = _asp.prove_rx_differential_arx()
                else:
                    res = _asp.audit_all_algebraic_slide_rx()
            elif prim == "aead_mode_security_lab":
                from ..analysis import aead_mode_security_lab as _mlab

                res = _mlab.run_mode_security_lab(mode=str(params.get("mode") or "all"))
            elif prim == "kb_freshness_audit":
                from ..analysis import kb_freshness_auditor as _kba

                res = _kba.run_kb_freshness_audit(ctx.conn)
            elif prim == "fpe_cryptanalysis_lab":
                from ..analysis import fpe_cryptanalysis_lab as _flab

                res = _flab.run_fpe_cryptanalysis_lab(mode=str(params.get("mode") or "all"))
            elif prim == "sponge_zk_cryptanalysis_lab":
                from ..analysis import sponge_zk_cryptanalysis_lab as _slab

                res = _slab.run_sponge_zk_cryptanalysis_lab(mode=str(params.get("mode") or "all"))
            elif prim == "telecom_kdf_mode_lab":
                from ..analysis import telecom_kdf_mode_lab as _tklab

                res = _tklab.run_telecom_kdf_mode_lab(mode=str(params.get("mode") or "all"))
            elif prim == "quantum_circuit_depth_lab":
                from ..analysis import quantum_circuit_depth_lab as _qlab

                res = _qlab.run_quantum_circuit_depth_lab(mode=str(params.get("mode") or "all"))
            elif prim == "sidechannel_masking_fault_lab":
                from ..analysis import sidechannel_masking_fault_lab as _mlab

                res = _mlab.run_sidechannel_masking_fault_lab(mode=str(params.get("mode") or "all"))
            elif prim == "key_wrap_xts_committing_lab":
                from ..analysis import key_wrap_xts_committing_lab as _clab

                res = _clab.run_key_wrap_xts_committing_lab(mode=str(params.get("mode") or "all"))
            elif prim == "key_recovery_stitcher":
                from ..analysis import key_recovery_stitcher as _kr

                if params.get("single_cipher"):
                    dr_p = params.get("dist_rounds")
                    res = _kr.stitch_key_recovery(
                        cipher=str(params.get("single_cipher") or cipher or "present"),
                        dist_rounds=int(dr_p) if dr_p is not None else None,
                        r_in=int(params.get("r_in", 1)),
                        r_out=int(params.get("r_out", 1)),
                        attack_mode=str(params.get("attack_mode") or "differential"),
                    )
                else:
                    res = _kr.run_key_recovery_stitching_lab(mode=str(params.get("mode") or "all"))
            elif prim == "zk_algebraic_solver":
                from ..analysis import zk_algebraic_solver as _zk

                res = _zk.run_zk_algebraic_solver(mode=str(params.get("mode") or "all"))
            elif prim == "symagent_eval_ablation_suite":
                from .. import evals_benchmark as _eb

                res = _eb.run_eval_ablation_suite(
                    ctx.conn,
                    record_db=bool(params.get("record_db", False)),
                    export_paths=bool(params.get("export_paths", False)),
                )
            else:
                return {"ok": False, "result": f"unknown primitive: {prim}"}
            ok_flag = bool(res.get("verified", True))
            return {"ok": ok_flag, "result": res}
        except (ValueError, KeyError) as exc:
            return {"ok": False, "result": str(exc)}
    if name == "semantic_kb_search":
        from .. import semantic_search

        res = semantic_search.hybrid_search(
            ctx.conn,
            str(arguments["query"]),
            kind=arguments.get("kind") or None,
            limit=int(arguments.get("limit", 12)),
        )
        return {"ok": True, "result": res}
    if name == "audit_custom_cipher":
        from ..analysis import custom_cipher_auditor

        try:
            raw_spec = str(arguments.get("spec") or "").strip()
            spec_in = custom_cipher_auditor.CUSTOM_CIPHER_TEMPLATES.get(raw_spec, raw_spec)
            res = custom_cipher_auditor.audit_custom_cipher(
                spec_in,
                dist_rounds=int(arguments.get("dist_rounds") or 3),
                r_in=int(arguments.get("r_in") if arguments.get("r_in") is not None else 1),
                r_out=int(arguments.get("r_out") if arguments.get("r_out") is not None else 1),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "joint_key_recovery":
        from ..analysis import key_recovery_stitcher as _kr

        try:
            c = str(arguments.get("cipher") or "present").strip().lower()
            am = str(arguments.get("attack_mode") or "differential").strip().lower()
            tr = max(3, min(8, int(arguments.get("total_rounds") or 5)))
            if bool(arguments.get("sweep", False)):
                res = _kr.joint_sweep_spn_splits(c, total_rounds=tr, attack_mode=am)
            else:
                ri = max(0, min(3, int(arguments.get("r_in") if arguments.get("r_in") is not None else 1)))
                ro = max(0, min(3, int(arguments.get("r_out") if arguments.get("r_out") is not None else 1)))
                res = _kr.joint_optimize_spn_key_recovery(c, total_rounds=tr, r_in=ri, r_out=ro, attack_mode=am)
                if bool(arguments.get("include_diagrams", True)):
                    res["diagram_svg"] = _kr.render_attack_svg(res)
                    res["diagram_tikz"] = _kr.render_attack_tikz(res)
            return {"ok": bool(res.get("verified", True)), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "render_attack_diagram":
        from ..analysis import key_recovery_stitcher as _kr

        try:
            c = str(arguments.get("cipher") or "present").strip().lower()
            am = str(arguments.get("attack_mode") or "differential").strip().lower()
            ri = max(0, min(3, int(arguments.get("r_in") if arguments.get("r_in") is not None else 1)))
            ro = max(0, min(3, int(arguments.get("r_out") if arguments.get("r_out") is not None else 1)))
            dr_raw = arguments.get("dist_rounds")
            dr = int(dr_raw) if dr_raw is not None else None
            if bool(arguments.get("joint", False)):
                tr = ri + ro + (dr or 3)
                st = _kr.joint_optimize_spn_key_recovery(c, total_rounds=tr, r_in=ri, r_out=ro, attack_mode=am)
            else:
                st = _kr.stitch_key_recovery(c, dist_rounds=dr, r_in=ri, r_out=ro, attack_mode=am)
            return {
                "ok": True,
                "result": {
                    "cipher": c,
                    "attack_mode": st.get("attack_mode", am),
                    "verified": bool(st.get("verified", True)),
                    "diagram_svg": _kr.render_attack_svg(st),
                    "diagram_tikz": _kr.render_attack_tikz(st),
                },
            }
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "library_extract_attacks":
        try:
            res = kb_extract.extract_from_library_paper(
                ctx.conn,
                str(arguments["paper_id"]),
                mode=str(arguments.get("mode") or "auto"),
                apply=bool(arguments.get("apply", False)),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "assess_research_value":
        from .. import prior_art

        try:
            tr = arguments.get("target_rounds")
            res = prior_art.assess_research_value(
                ctx.conn,
                str(arguments.get("goal") or ""),
                cipher=arguments.get("cipher") or None,
                method=arguments.get("method") or None,
                target_rounds=int(tr) if tr is not None else None,
                attack_model=arguments.get("attack_model") or None,
                online=bool(arguments.get("online", True)),
                since=str(arguments.get("since") or "2018-01-01"),
                auto_ingest_drafts=bool(arguments.get("auto_ingest_drafts", False)),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "search_online_literature":
        from .. import prior_art

        try:
            cslug = str(arguments.get("cipher") or "").strip().lower() or None
            cname = None
            if cslug:
                crow = kb.get_cipher(ctx.conn, cslug)
                if crow:
                    cname = str(crow.get("name") or "")
            res = prior_art.search_online_literature(
                ctx.conn,
                str(arguments.get("query") or ""),
                cipher_name=cname,
                cipher_slug=cslug,
                method=arguments.get("method") or None,
                since=str(arguments.get("since") or "2020-01-01"),
                limit_per_source=int(arguments.get("limit_per_source") or 5),
                auto_ingest_drafts=bool(arguments.get("auto_ingest_drafts", False)),
            )
            return {"ok": True, "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "run_autonomous_research_team":
        from .. import director as _dir

        try:
            res = _dir.run_autonomous_research(
                ctx.conn,
                str(arguments.get("topic") or ""),
                mode=str(arguments.get("mode") or "auto"),
                online_prior_art=bool(arguments.get("online_prior_art", True)),
                max_researchers=int(arguments.get("max_researchers") or 5),
                parallel=bool(arguments.get("parallel", True)),
                workspace=ctx.workspace,
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "recommend_research_topics":
        from .. import prior_art

        try:
            res = prior_art.recommend_research_topics(
                ctx.conn,
                family=(str(arguments.get("family") or "").strip() or None),
                limit=int(arguments.get("limit") or 8),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "draft_research_paper":
        from .. import paper_drafter

        try:
            res = paper_drafter.draft_paper_from_director_run(
                ctx.conn,
                int(arguments["run_id"]),
                style=str(arguments.get("style") or "zh_thesis"),
                author=str(arguments.get("author") or "SymAgent Autonomous Research Team"),
                title=(str(arguments.get("title") or "").strip() or None),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "generate_literature_review":
        from .. import lit_review

        try:
            res = lit_review.generate_literature_review(
                ctx.conn,
                ciphers=arguments.get("ciphers") or None,
                family=(str(arguments.get("family") or "").strip() or None),
                method=(str(arguments.get("method") or "").strip() or None),
                query_text=(str(arguments.get("query") or "").strip() or None),
                since_year=int(arguments["since_year"]) if arguments.get("since_year") else None,
                limit_papers=int(arguments.get("limit_papers") or 35),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "manage_research_project":
        from .. import projects as _proj

        try:
            act = str(arguments.get("action") or "list").strip().lower()
            if act == "list":
                return {"ok": True, "result": {"projects": _proj.list_projects(ctx.conn)}}
            if act == "create":
                res = _proj.create_project(
                    ctx.conn,
                    str(arguments.get("title") or ""),
                    description=str(arguments.get("description") or ""),
                    target_ciphers=arguments.get("target_ciphers"),
                    notes_md=str(arguments.get("notes_md") or ""),
                )
                return {"ok": bool(res.get("ok")), "result": res}
            if act == "get":
                proj = _proj.get_project(ctx.conn, arguments.get("project_id") or arguments.get("title"))
                return {"ok": proj is not None, "result": proj or "project not found"}
            if act == "attach":
                res = _proj.attach_item(
                    ctx.conn,
                    int(arguments["project_id"]),
                    kind=str(arguments.get("kind") or "note"),
                    item_ref=str(arguments.get("item_ref") or ""),
                    title=str(arguments.get("title") or ""),
                )
                return {"ok": bool(res.get("ok")), "result": res}
            if act == "update_notes":
                res = _proj.update_project(
                    ctx.conn,
                    int(arguments["project_id"]),
                    notes_md=str(arguments.get("notes_md") or ""),
                )
                return {"ok": bool(res.get("ok")), "result": res}
            return {"ok": False, "result": f"unknown action: {act}"}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "hunt_kb_and_research_gaps":
        from .. import notifications

        try:
            res = notifications.hunt_kb_and_research_gaps(ctx.conn, limit=int(arguments.get("limit") or 10))
            if bool(arguments.get("include_notifications", True)):
                res["notifications"] = notifications.get_live_notifications(ctx.conn)
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "get_budget_and_scorecard":
        from .. import scorecard as _sc
        from .. import usage as _usage

        try:
            sc = _sc.build(ctx.conn, include_graph=False)
            out: Dict[str, Any] = {
                "ok": True,
                "kb": sc["kb"],
                "scores": sc["scores"],
                "budget": _usage.check_budget_status(ctx.conn),
                "preflight_estimate": _usage.estimate_director_run_cost_usd(
                    researchers=int(arguments.get("researchers") or 5),
                    model=str(arguments.get("model") or "deepseek-chat"),
                ),
            }
            if bool(arguments.get("include_latex", True)):
                out["latex_table"] = _sc.to_latex_table(sc)
            return {"ok": True, "result": out}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "generate_cipher_dossier":
        from .. import dossier as _dossier

        try:
            res = _dossier.generate_cipher_dossier(
                ctx.conn,
                str(arguments.get("cipher") or ""),
                run_solvers=bool(arguments.get("run_solvers", True)),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "get_security_heatmap":
        from .. import heatmap as _heatmap

        try:
            rep = _heatmap.build_security_heatmap(ctx.conn)
            out = dict(rep)
            if bool(arguments.get("include_latex", False)):
                out["latex_table"] = _heatmap.to_latex_table(rep)
            if bool(arguments.get("include_csv", False)):
                out["csv"] = _heatmap.to_csv(rep)
            return {"ok": True, "result": out}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "run_cipher_playground":
        from .. import playground as _pg

        try:
            res = _pg.run_cipher_playground(
                ctx.conn,
                str(arguments.get("cipher") or "present"),
                key_hex=arguments.get("key_hex"),
                iv_hex=arguments.get("iv_hex"),
                plaintext_hex=arguments.get("plaintext_hex"),
                variant=arguments.get("variant"),
                counter=arguments.get("counter"),
                flip_target=str(arguments.get("flip_target") or "plaintext"),
                flip_bit=int(arguments.get("flip_bit") or 0),
                sweep_bits=int(arguments.get("sweep_bits") or 0),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "assess_cipher_portfolio":
        from .. import portfolio as _pf

        try:
            rep = _pf.assess_cipher_portfolio(
                ctx.conn,
                portfolio=arguments.get("portfolio"),
                ciphers=arguments.get("ciphers"),
                run_kats=bool(arguments.get("run_kats", True)),
            )
            out = dict(rep)
            if bool(arguments.get("include_latex", False)):
                out["latex_table"] = _pf.to_latex_table(rep)
            if bool(arguments.get("include_csv", False)):
                out["csv"] = _pf.to_csv(rep)
            return {"ok": True, "result": out}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "smart_cipher_picker":
        from .. import kb_dispatch as _kbd

        try:
            resolve_q = str(arguments.get("resolve") or "").strip()
            if resolve_q:
                res = _kbd.get_cipher_manifest(ctx.conn, resolve_q)
                return {"ok": bool(res.get("ok")), "result": res}
            res = _kbd.smart_select_ciphers(
                ctx.conn,
                status=arguments.get("status"),
                family=arguments.get("family"),
                solver=arguments.get("solver"),
                min_key_bits=arguments.get("min_key_bits"),
                pq_ready=bool(arguments.get("pq_ready", False)),
                query_text=arguments.get("query"),
                limit=int(arguments.get("limit") or 20),
            )
            return {"ok": True, "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "auto_analyze_cipher":
        from .. import kb_dispatch as _kbd

        try:
            res = _kbd.auto_analyze_cipher(
                ctx.conn,
                str(arguments.get("cipher") or "present"),
                depth=str(arguments.get("depth") or "standard"),
            )
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "get_daily_research_briefing":
        from .. import automation_hub as _ah

        try:
            mode = str(arguments.get("mode") or "briefing").strip().lower()
            if mode == "batch_audit":
                raw_c = arguments.get("ciphers")
                c_list = [x.strip() for x in str(raw_c).replace("，", ",").split(",") if x.strip()] if raw_c else None
                res = _ah.run_batch_cipher_audit(
                    ctx.conn,
                    status=arguments.get("status"),
                    portfolio_id=arguments.get("portfolio_id"),
                    ciphers=c_list,
                    limit=int(arguments.get("limit") or 15),
                )
            else:
                res = _ah.generate_daily_briefing(ctx.conn)
            return {"ok": bool(res.get("ok")), "result": res}
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
    if name == "finish":
        return {"ok": True, "result": {"finished": True, "summary": arguments.get("summary", "")}}
    return {"ok": False, "result": f"unknown tool: {name}"}
