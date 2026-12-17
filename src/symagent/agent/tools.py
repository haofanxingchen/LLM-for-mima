from __future__ import annotations

import datetime as dt
import json
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .. import (campaign, capabilities, checkpoints as checkpoints_lib, context_fs,
                contracts, distinguisher, evidence, frontier, game, graph, kb,
                kb_extract, library as pdf_library, live_memory, memory,
                oracle as oracle_lib, plans, roles, session_memory, skills as skills_lib)
from ..analysis.registry import run_search
from ..async_compute import AsyncComputeManager
from ..config import KB_DIR, WORKSPACE_DIR, sandbox_env
from ..research import context as context_lib
from ..research import pipeline
from ..sandbox import run_python_code, safe_workspace_path

_COMPUTE_MANAGER: Optional[AsyncComputeManager] = None


def get_compute_manager() -> AsyncComputeManager:
    global _COMPUTE_MANAGER
    if _COMPUTE_MANAGER is None:
        _COMPUTE_MANAGER = AsyncComputeManager(max_workers=2)
    return _COMPUTE_MANAGER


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
            "description": "Run a full recorded experiment (plan -> search -> verify -> database -> report) for a range of rounds. For cipher='aes' with method='integral' or 'key-recovery', max_rounds must be 4 and this runs the 4-round Square integral key-recovery attack. For cipher='aes' with method='fault-analysis', 'blackbox-campaign' or 'method-transfer', max_rounds must be 10 (fault-model DFA, black-box negative campaign, or cross-cipher method-transfer lab respectively; none is a black-box AES break).",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "default": "present"},
                    "method": {"type": "string", "default": "differential"},
                    "max_rounds": {"type": "integer", "default": 4},
                    "objective": {"type": "string", "enum": ["weight", "active"], "default": "weight"},
                    "timeout": {"type": "number", "default": 30},
                    "engine": {"type": "string", "default": "auto"},
                    "sets": {"type": "integer", "default": 3},
                    "active_byte": {"type": "integer", "default": 0},
                    "faults_per_byte": {"type": "integer", "default": 5},
                    "seed": {"type": "integer", "default": 0},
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
            "name": "memory_status",
            "description": "Return bounded live-memory files, byte budgets and hashes.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_live_memory",
            "description": "Read one bounded live-memory file visible under the current isolation mode.",
            "parameters": {
                "type": "object",
                "properties": {"name": {"type": "string", "description": "e.g. PRIMITIVES.md, GRAVEYARD.md, ASSUMPTIONS.md"}},
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_live_memory",
            "description": "Write or append a bounded live-memory file. Rejects writes over the hard byte budget unless archive_overflow=true.",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "content": {"type": "string"},
                    "mode": {"type": "string", "enum": ["replace", "append"], "default": "replace"},
                    "archive_overflow": {"type": "boolean", "default": False},
                },
                "required": ["name", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_challenges",
            "description": "List pinned-oracle challenges and whether their oracle script hashes match the pinned SHA-256.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify_oracle",
            "description": "Verify a challenge witness with the pinned oracle script and record a receipt.",
            "parameters": {
                "type": "object",
                "properties": {
                    "challenge_id": {"type": "string"},
                    "witness": {"type": "object"},
                },
                "required": ["challenge_id", "witness"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_review",
            "description": "Submit an independent review verdict/witness for a challenge after a passed oracle receipt.",
            "parameters": {
                "type": "object",
                "properties": {
                    "challenge_id": {"type": "string"},
                    "witness": {"type": "object"},
                    "reasoning": {"type": "string"},
                },
                "required": ["challenge_id", "witness", "reasoning"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "archive_challenge_report",
            "description": "Archive a final verified report for a challenge after the oracle receipt and independent-review gate pass.",
            "parameters": {
                "type": "object",
                "properties": {"challenge_id": {"type": "string"}, "out_path": {"type": "string"}},
                "required": ["challenge_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_library_paper",
            "description": "Search full-text pages of ingested PDF papers (optionally only documents with approved knowledge cards).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "doc_id": {"type": "integer"},
                    "approved_only": {"type": "boolean", "default": False},
                    "limit": {"type": "integer", "default": 10},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_library_paper",
            "description": "Read a page range from an ingested PDF document.",
            "parameters": {
                "type": "object",
                "properties": {
                    "doc_id": {"type": "integer"},
                    "page_start": {"type": "integer", "default": 1},
                    "page_end": {"type": "integer"},
                    "max_chars": {"type": "integer", "default": 12000},
                },
                "required": ["doc_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_knowledge_cards",
            "description": "List knowledge cards filtered by status (pending/approved/rejected) or topic.",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {"type": "string"},
                    "topic": {"type": "string"},
                    "limit": {"type": "integer", "default": 30},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_knowledge_card",
            "description": "Get one knowledge card and its revision history.",
            "parameters": {
                "type": "object",
                "properties": {"card_key": {"type": "string"}},
                "required": ["card_key"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_compute_job",
            "description": "Submit a sandboxed Python compute job in the background; returns a durable job id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "timeout_seconds": {"type": "number", "default": 120},
                    "wait_seconds": {"type": "number", "default": 0},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_compute_job",
            "description": "Get status/stdout/stderr of a background compute job.",
            "parameters": {
                "type": "object",
                "properties": {"job_id": {"type": "integer"}},
                "required": ["job_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_compute_jobs",
            "description": "List recent background compute jobs.",
            "parameters": {
                "type": "object",
                "properties": {"status": {"type": "string"}, "limit": {"type": "integer", "default": 20}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cancel_compute_job",
            "description": "Cancel a queued or running background compute job.",
            "parameters": {
                "type": "object",
                "properties": {"job_id": {"type": "integer"}},
                "required": ["job_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "post_board",
            "description": "Post a short update/request to the shared multi-agent board.",
            "parameters": {
                "type": "object",
                "properties": {
                    "body": {"type": "string"},
                    "kind": {"type": "string", "default": "update"},
                },
                "required": ["body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_board",
            "description": "Read recent shared board messages for this session.",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "default": 50}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "save_checkpoint",
            "description": "Save a resumable checkpoint for the current agent session.",
            "parameters": {
                "type": "object",
                "properties": {"kind": {"type": "string", "default": "manual"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_checkpoints",
            "description": "List checkpoints for the current agent session.",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "default": 20}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "restore_checkpoint",
            "description": "Restore a previous checkpoint into its agent session.",
            "parameters": {
                "type": "object",
                "properties": {"checkpoint_id": {"type": "integer"}},
                "required": ["checkpoint_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_skills",
            "description": "List procedural SKILL.md playbooks available to the current role.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "load_skill",
            "description": "Load a procedural SKILL.md playbook with metadata, revision, allowed-tools and full instructions.",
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
            "name": "context_ls",
            "description": "List a directory in the unified symagent:// context filesystem (resources/memories/skills) with L0 abstracts.",
            "parameters": {
                "type": "object",
                "properties": {"uri": {"type": "string", "default": ""}, "limit": {"type": "integer", "default": 200}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "context_tree",
            "description": "Show a depth-limited tree of a symagent:// context directory with L0 abstracts.",
            "parameters": {
                "type": "object",
                "properties": {"uri": {"type": "string", "default": ""}, "depth": {"type": "integer", "default": 2}, "limit": {"type": "integer", "default": 200}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "context_read",
            "description": "Read a symagent:// context entry at level 0 (abstract), 1 (overview) or 2 (detail).",
            "parameters": {
                "type": "object",
                "properties": {
                    "uri": {"type": "string"},
                    "level": {"type": "integer", "default": 2},
                    "max_chars": {"type": "integer", "default": 12000},
                    "page_start": {"type": "integer"},
                    "page_end": {"type": "integer"},
                },
                "required": ["uri"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "context_find",
            "description": "Directory-aware retrieval over symagent:// resources/memories/skills with L0/L1 previews and a recorded retrieval trace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "target_uri": {"type": "string", "default": ""},
                    "level": {"type": "integer"},
                    "limit": {"type": "integer", "default": 10},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "context_traces",
            "description": "List recent retrieval traces (query, scope, results, level).",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "default": 20}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "commit_session",
            "description": "Archive the current (or given) agent session, summarize it, extract durable research memories and write memory_diff.json.",
            "parameters": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "integer"},
                    "keep_last": {"type": "integer", "default": 0},
                    "reason": {"type": "string", "default": "manual"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "revoke_knowledge_card",
            "description": "Revoke a knowledge card with reason and mark dependent cards as needs_recheck (dependency-tracked revocation).",
            "parameters": {
                "type": "object",
                "properties": {
                    "card_key": {"type": "string"},
                    "reason": {"type": "string"},
                    "reviewer": {"type": "string", "default": "steward"},
                },
                "required": ["card_key", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "aes_attack",
            "description": "AES attacks: mode=attack runs 4-round AES-128 Square integral key recovery; mode=distinguish checks the 3-full-round integral distinguisher (AES-128/192/256); mode=plan returns the 4-14 round literature landscape; mode=fault runs full 10-round AES-128 key recovery ONLY under an explicit single-bit fault-injection model at the final-round input (NOT a black-box break); mode=campaign runs the bounded single-key black-box 10-round AES-128 method-combination negative-result audit; mode=transfer runs the cross-cipher method-transfer lab (negative result, recovers NO key); mode=retracing runs the public 5-round AES-128 retracing boomerang/yoyo full key recovery in the adaptive chosen-plaintext/ciphertext model (5/10 rounds, NOT full AES). Use record=true to store experiment/report/evidence.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["attack", "distinguish", "plan", "fault", "campaign", "transfer", "retracing"], "default": "attack"},
                    "variant": {"type": "string", "enum": ["AES-128", "AES-192", "AES-256"], "default": "AES-128"},
                    "rounds": {"type": "integer", "description": "attack: 4; distinguish: 3; fault: 10; campaign: 10; transfer: 10; retracing: 5; plan: any (defaults depend on mode)"},
                    "sets": {"type": "integer", "default": 3, "description": "number of 256-text integral sets"},
                    "active_byte": {"type": "integer", "default": 0},
                    "faults_per_byte": {"type": "integer", "default": 5, "description": "fault mode: single-bit faults per byte position"},
                    "seed": {"type": "integer", "default": 0},
                    "key": {"type": "string", "description": "optional fixed 16-byte key hex"},
                    "trials": {"type": "integer", "default": 3},
                    "full_rounds": {"type": "boolean", "default": True},
                    "yoyo_trials": {"type": "integer", "default": 12, "description": "transfer mode: yoyo trials per round count"},
                    "sat_timeout": {"type": "number", "default": 8.0, "description": "transfer mode: SAT subprocess timeout seconds"},
                    "rotation_seeds": {"type": "array", "items": {"type": "integer"}, "description": "retracing mode: optional four RNG seeds for column rotations"},
                    "record": {"type": "boolean", "default": False},
                },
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
]


@dataclass
class ToolContext:
    conn: sqlite3.Connection
    workspace: Path = WORKSPACE_DIR
    role: str = "researcher"
    isolation_mode: str = "standard"
    worker_name: Optional[str] = None
    session_id: Optional[int] = None

    def _safe(self, path: str) -> Path:
        if not roles.path_allowed(path, self.isolation_mode, self.worker_name):
            raise ValueError(f"path not visible under isolation_mode={self.isolation_mode}")
        return safe_workspace_path(self.workspace, path, create_parent=True)


def execute_tool(name: str, arguments: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    if not roles.tool_allowed(name, ctx.role, ctx.isolation_mode):
        return {
            "ok": False,
            "result": {
                "error": f"tool '{name}' is not allowed for role={ctx.role} isolation={ctx.isolation_mode}"
            },
        }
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
        extra: Dict[str, Any] = {}
        for key in ("sets", "active_byte", "faults_per_byte", "seed"):
            if key in arguments and arguments.get(key) is not None:
                extra[key] = int(arguments[key])
        exp = pipeline.run_experiment(
            ctx.conn,
            arguments.get("cipher", "present"),
            arguments.get("method", "differential"),
            int(arguments["max_rounds"]),
            objective=arguments.get("objective", "weight"),
            timeout=float(arguments.get("timeout", 30)),
            engine=str(arguments.get("engine") or "auto"),
            config_extra=extra or None,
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
        result = run_python_code(code, workspace=ctx.workspace, timeout=timeout)
        return {
            "ok": bool(result.get("ok")),
            "result": {
                "returncode": result.get("returncode"),
                "status": result.get("status"),
                "timed_out": bool(result.get("timed_out")),
                "duration_ms": result.get("duration_ms"),
                "stdout": (result.get("stdout") or "")[-12000:],
                "stderr": (result.get("stderr") or "")[-8000:],
            },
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
    if name == "memory_status":
        return {"ok": True, "result": live_memory.memory_status(ctx.workspace)}
    if name == "read_live_memory":
        try:
            result = live_memory.read_memory(ctx.workspace, arguments["name"],
                                             isolation_mode=ctx.isolation_mode)
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "write_live_memory":
        try:
            result = live_memory.write_memory(
                ctx.workspace, arguments["name"], arguments["content"],
                mode=arguments.get("mode", "replace"),
                isolation_mode=ctx.isolation_mode,
                archive_overflow=bool(arguments.get("archive_overflow", False)),
            )
        except (ValueError, live_memory.MemoryBudgetError) as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "list_challenges":
        rows = []
        for item in oracle_lib.list_challenges():
            status = oracle_lib.challenge_status(item)
            rows.append({
                "challenge_id": item.get("challenge_id"),
                "title": item.get("title"),
                "require_independent_review": bool(item.get("require_independent_review", False)),
                "oracle_valid": status["ok"],
                "oracle_sha256": status.get("expected_sha256"),
                "specification_markdown": item.get("specification_markdown"),
            })
        return {"ok": True, "result": rows}
    if name == "verify_oracle":
        result = oracle_lib.verify_oracle(
            ctx.conn, str(arguments["challenge_id"]), arguments.get("witness") or {},
            session_id=ctx.session_id, author=ctx.worker_name or ctx.role,
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "submit_review":
        result = oracle_lib.submit_review(
            ctx.conn, str(arguments["challenge_id"]), arguments.get("witness") or {},
            str(arguments.get("reasoning", "")), session_id=ctx.session_id,
            reviewer=ctx.worker_name or ctx.role,
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "archive_challenge_report":
        result = oracle_lib.archive_report(
            ctx.conn, str(arguments["challenge_id"]), arguments.get("out_path"),
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "search_library_paper":
        hits = pdf_library.search_pages(
            ctx.conn, str(arguments.get("query", "")),
            doc_id=arguments.get("doc_id"),
            limit=int(arguments.get("limit", 10)),
            approved_only=bool(arguments.get("approved_only", False)),
        )
        return {"ok": True, "result": hits}
    if name == "read_library_paper":
        result = pdf_library.read_pages(
            ctx.conn, int(arguments["doc_id"]),
            page_start=int(arguments.get("page_start", 1)),
            page_end=arguments.get("page_end"),
            max_chars=int(arguments.get("max_chars", 12000)),
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "list_knowledge_cards":
        rows = pdf_library.list_cards(
            ctx.conn, status=arguments.get("status"),
            topic=arguments.get("topic"), limit=int(arguments.get("limit", 30)),
        )
        return {"ok": True, "result": rows}
    if name == "get_knowledge_card":
        card = pdf_library.get_card(ctx.conn, str(arguments["card_key"]))
        return {"ok": bool(card), "result": card}
    if name == "submit_compute_job":
        try:
            job = get_compute_manager().submit(
                ctx.conn, str(arguments["code"]),
                timeout_seconds=float(arguments.get("timeout_seconds", 120)),
                requested_by=ctx.worker_name or ctx.role,
                session_id=ctx.session_id,
                workspace=str(ctx.workspace),
            )
            wait_seconds = float(arguments.get("wait_seconds", 0) or 0)
            if wait_seconds > 0:
                job = get_compute_manager().wait(ctx.conn, int(job["id"]), timeout=wait_seconds)
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": True, "result": job}
    if name == "get_compute_job":
        job = get_compute_manager().get(ctx.conn, int(arguments["job_id"]))
        return {"ok": bool(job), "result": job}
    if name == "list_compute_jobs":
        rows = get_compute_manager().list(
            ctx.conn, limit=int(arguments.get("limit", 20)), status=arguments.get("status"),
        )
        return {"ok": True, "result": rows}
    if name == "cancel_compute_job":
        result = get_compute_manager().cancel(ctx.conn, int(arguments["job_id"]))
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "post_board":
        try:
            result = roles.post_board(
                ctx.conn, str(arguments["body"]),
                author=ctx.worker_name or ctx.role, role=ctx.role,
                kind=str(arguments.get("kind", "update")), session_id=ctx.session_id,
            )
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "read_board":
        rows = roles.read_board(
            ctx.conn, session_id=ctx.session_id, limit=int(arguments.get("limit", 50)),
        )
        return {"ok": True, "result": rows}
    if name == "save_checkpoint":
        if ctx.session_id is None:
            return {"ok": False, "result": "no active session_id for checkpoint"}
        try:
            result = checkpoints_lib.save_checkpoint(
                ctx.conn, int(ctx.session_id), kind=str(arguments.get("kind", "manual")),
            )
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "list_checkpoints":
        rows = checkpoints_lib.list_checkpoints(
            ctx.conn, session_id=ctx.session_id, limit=int(arguments.get("limit", 20)),
        )
        return {"ok": True, "result": rows}
    if name == "restore_checkpoint":
        result = checkpoints_lib.restore_checkpoint(ctx.conn, int(arguments["checkpoint_id"]))
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "list_skills":
        query_text = arguments.get("query")
        rows = (skills_lib.find_skills(str(query_text), role=ctx.role)
                if query_text else skills_lib.list_skills(role=ctx.role))
        return {"ok": True, "result": rows}
    if name == "load_skill":
        skill = skills_lib.get_skill(str(arguments["name"]), role=ctx.role)
        if not skill:
            return {"ok": False, "result": {"error": "skill not found or invalid"}}
        if not skill.get("role_allowed"):
            return {"ok": False, "result": {"error": f"skill not available for role={ctx.role}"}}
        return {"ok": True, "result": skill}
    if name == "context_ls":
        return {"ok": True, "result": context_fs.list_dir(
            ctx.conn, str(arguments.get("uri", "")), limit=int(arguments.get("limit", 200)),
        )}
    if name == "context_tree":
        return {"ok": True, "result": context_fs.tree(
            ctx.conn, str(arguments.get("uri", "")), depth=int(arguments.get("depth", 2)),
            limit=int(arguments.get("limit", 200)),
        )}
    if name == "context_read":
        try:
            result = context_fs.read(
                ctx.conn, str(arguments["uri"]), level=int(arguments.get("level", 2)),
                max_chars=int(arguments.get("max_chars", 12000)),
                page_start=arguments.get("page_start"), page_end=arguments.get("page_end"),
            )
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "context_find":
        try:
            result = context_fs.find(
                ctx.conn, str(arguments.get("query", "")),
                target_uri=str(arguments.get("target_uri", "")),
                level=arguments.get("level"),
                limit=int(arguments.get("limit", 10)),
                session_id=ctx.session_id,
            )
        except ValueError as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "context_traces":
        return {"ok": True, "result": context_fs.list_traces(ctx.conn, limit=int(arguments.get("limit", 20)))}
    if name == "commit_session":
        sid = arguments.get("session_id", ctx.session_id)
        if sid is None:
            return {"ok": False, "result": "no session_id available"}
        result = session_memory.commit_session(
            ctx.conn, int(sid), keep_last=int(arguments.get("keep_last", 0)),
            reason=str(arguments.get("reason", "manual")),
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "revoke_knowledge_card":
        result = pdf_library.revoke_card(
            ctx.conn, str(arguments["card_key"]), str(arguments.get("reason", "")),
            reviewer=str(arguments.get("reviewer", "steward")),
        )
        return {"ok": bool(result.get("ok")), "result": result}
    if name == "aes_attack":
        from ..analysis import (aes_blackbox_campaign, aes_fault, aes_integral,
                                aes_method_transfer, aes_retracing_boomerang)

        mode = str(arguments.get("mode") or "attack").lower()
        variant = str(arguments.get("variant") or "AES-128")
        default_rounds = (10 if mode in ("fault", "campaign", "transfer")
                          else 5 if mode == "retracing"
                          else 3 if mode == "distinguish" else 4)
        rounds_arg = arguments.get("rounds")
        rounds = default_rounds if rounds_arg is None else int(rounds_arg)
        seed = int(arguments.get("seed", 0))
        active_byte = int(arguments.get("active_byte", 0))
        key_hex = arguments.get("key")
        if mode == "retracing":
            if variant.upper().replace("_", "-") not in ("AES-128", "AES128"):
                return {"ok": False, "result": "AES retracing-boomerang attack currently targets AES-128 only"}
            try:
                if arguments.get("record"):
                    exp = pipeline.run_aes_retracing_boomerang_experiment(
                        ctx.conn, rounds=rounds, seed=seed, key_hex=key_hex,
                        max_base_pairs=int(arguments.get("max_base_pairs", 512)),
                        max_friend_pairs=int(arguments.get("max_friend_pairs", 256)),
                        rotation_seeds=arguments.get("rotation_seeds"),
                    )
                    best = exp.get("best_result") or {}
                    return {
                        "ok": bool(best.get("verified")),
                        "result": {
                            "experiment_id": exp.get("id"), "slug": exp.get("slug"),
                            "status": exp.get("status"), "report_path": exp.get("report_path"),
                            "benchmark_comparison": exp.get("benchmark_comparison"),
                            "best_result": best,
                        },
                    }
                result = aes_retracing_boomerang.retracing_boomerang_attack(
                    rounds=rounds, seed=seed, key_hex=key_hex,
                    max_base_pairs=int(arguments.get("max_base_pairs", 512)),
                    max_friend_pairs=int(arguments.get("max_friend_pairs", 256)),
                    rotation_seeds=arguments.get("rotation_seeds"),
                )
                result["verification"] = aes_retracing_boomerang.verify_attack(
                    result, expected_key_hex=key_hex,
                )
            except Exception as exc:
                return {"ok": False, "result": str(exc)}
            return {"ok": bool(result.get("verified")), "result": result}
        if mode == "transfer":
            if variant.upper().replace("_", "-") not in ("AES-128", "AES128"):
                return {"ok": False, "result": "AES method-transfer lab currently targets AES-128 only"}
            kwargs = {
                "rounds": rounds, "seed": seed,
                "cube_dim8": int(arguments.get("cube_dim8", 4)),
                "cube_dim12": int(arguments.get("cube_dim12", 1)),
                "cube_dim16": int(arguments.get("cube_dim16", 4)),
                "cube_dim20": int(arguments.get("cube_dim20", 1)),
                "structured_cubes": int(arguments.get("structured_cubes", 3)),
                "yoyo_trials": int(arguments.get("yoyo_trials", 12) or 12),
                "sat_timeout": float(arguments.get("sat_timeout", 8.0) or 8.0),
                "sat_partial_tests": tuple(
                    int(x) for x in arguments.get("sat_partial_tests", (8, 16))
                ),
            }
            try:
                if arguments.get("record"):
                    exp = pipeline.run_aes_method_transfer_experiment(ctx.conn, **kwargs)
                    best = exp.get("best_result") or {}
                    return {
                        "ok": bool(best.get("verified")),
                        "result": {
                            "experiment_id": exp.get("id"), "slug": exp.get("slug"),
                            "status": exp.get("status"), "report_path": exp.get("report_path"),
                            "benchmark_comparison": exp.get("benchmark_comparison"),
                            "best_result": best,
                        },
                    }
                result = aes_method_transfer.run_transfer_lab(**kwargs)
            except Exception as exc:
                return {"ok": False, "result": str(exc)}
            return {"ok": bool(result.get("verified")), "result": result}
        if mode == "campaign":
            if variant.upper().replace("_", "-") not in ("AES-128", "AES128"):
                return {"ok": False, "result": "AES black-box campaign currently targets AES-128 only"}
            try:
                if arguments.get("record"):
                    exp = pipeline.run_aes_blackbox_campaign_experiment(
                        ctx.conn, rounds=rounds, seed=seed,
                        active_timeout=float(arguments.get("active_timeout", 3.0)),
                        active_workers=2,
                        integral_trials=max(1, int(arguments.get("trials", 2) or 2)),
                        local_inversion_trials=max(1, int(arguments.get("local_inversion_trials", 30) or 30)),
                    )
                    best = exp.get("best_result") or {}
                    return {
                        "ok": bool(best.get("verified")),
                        "result": {
                            "experiment_id": exp.get("id"),
                            "slug": exp.get("slug"),
                            "status": exp.get("status"),
                            "report_path": exp.get("report_path"),
                            "benchmark_comparison": exp.get("benchmark_comparison"),
                            "best_result": best,
                        },
                    }
                result = aes_blackbox_campaign.run_campaign(
                    rounds=rounds, seed=seed,
                    active_timeout=float(arguments.get("active_timeout", 3.0)),
                    active_workers=2,
                    integral_trials=max(1, int(arguments.get("trials", 2) or 2)),
                    local_inversion_trials=max(1, int(arguments.get("local_inversion_trials", 30) or 30)),
                )
            except Exception as exc:
                return {"ok": False, "result": str(exc)}
            return {"ok": bool(result.get("verified")), "result": result}
        if mode == "plan":
            result = aes_integral.plan(rounds, variant=variant)
            return {"ok": True, "result": result}
        if mode == "distinguish":
            try:
                result = aes_integral.distinguish(
                    rounds, trials=int(arguments.get("trials", 3)),
                    active_byte=active_byte, seed=seed, key_hex=key_hex,
                    full_rounds=bool(arguments.get("full_rounds", True)),
                    variant=variant,
                )
            except Exception as exc:
                return {"ok": False, "result": str(exc)}
            return {"ok": result.get("error") is None, "result": result}
        if mode not in ("attack", "fault"):
            return {"ok": False, "result": f"unknown aes_attack mode: {mode}"}
        if variant.upper().replace("_", "-") not in ("AES-128", "AES128"):
            return {
                "ok": False,
                "result": "AES Square/fault key recovery currently supports AES-128 only; "
                          "use mode='distinguish' for AES-192/256",
            }
        if mode == "fault":
            faults_per_byte = int(arguments.get("faults_per_byte", 5) or 5)
            try:
                if arguments.get("record"):
                    exp = pipeline.run_aes_fault_experiment(
                        ctx.conn, rounds=rounds, faults_per_byte=faults_per_byte,
                        seed=seed, key_hex=key_hex,
                    )
                    best = exp.get("best_result") or {}
                    return {
                        "ok": bool(best.get("verified")),
                        "result": {
                            "experiment_id": exp.get("id"),
                            "slug": exp.get("slug"),
                            "status": exp.get("status"),
                            "report_path": exp.get("report_path"),
                            "benchmark_comparison": exp.get("benchmark_comparison"),
                            "best_result": best,
                        },
                    }
                result = aes_fault.fault_attack(
                    rounds=rounds, faults_per_byte=faults_per_byte,
                    key_hex=key_hex, seed=seed,
                )
            except Exception as exc:
                return {"ok": False, "result": str(exc)}
            return {"ok": bool(result.get("verified")), "result": result}
        try:
            if arguments.get("record"):
                exp = pipeline.run_aes_attack_experiment(
                    ctx.conn, rounds=rounds, sets=int(arguments.get("sets", 3)),
                    active_byte=active_byte, seed=seed, key_hex=key_hex,
                )
                best = exp.get("best_result") or {}
                return {
                    "ok": bool(best.get("verified")),
                    "result": {
                        "experiment_id": exp.get("id"),
                        "slug": exp.get("slug"),
                        "status": exp.get("status"),
                        "report_path": exp.get("report_path"),
                        "benchmark_comparison": exp.get("benchmark_comparison"),
                        "best_result": best,
                    },
                }
            result = aes_integral.square_attack(
                rounds, sets=int(arguments.get("sets", 3)), active_byte=active_byte,
                key_hex=key_hex, seed=seed,
            )
        except Exception as exc:
            return {"ok": False, "result": str(exc)}
        return {"ok": bool(result.get("verified")), "result": result}
    if name == "finish":
        return {"ok": True, "result": {"finished": True, "summary": arguments.get("summary", "")}}
    return {"ok": False, "result": f"unknown tool: {name}"}
