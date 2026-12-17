from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

from .config import DB_PATH

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS papers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    authors TEXT,
    year INTEGER,
    venue TEXT,
    category TEXT,
    subcategory TEXT,
    abstract TEXT,
    url TEXT,
    file_path TEXT,
    tags TEXT,
    status TEXT DEFAULT 'seed',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ciphers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    family TEXT,
    structure TEXT,
    block_bits INTEGER,
    key_bits INTEGER,
    rounds INTEGER,
    year INTEGER,
    standard TEXT,
    description TEXT,
    spec_json TEXT,
    verified INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cipher_variants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cipher_slug TEXT NOT NULL,
    name TEXT NOT NULL,
    block_bits INTEGER,
    key_bits INTEGER,
    rounds INTEGER,
    notes TEXT,
    UNIQUE(cipher_slug, name)
);

CREATE TABLE IF NOT EXISTS components (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cipher_slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    spec_json TEXT,
    properties_json TEXT,
    source TEXT
);

CREATE TABLE IF NOT EXISTS test_vectors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cipher_slug TEXT NOT NULL,
    variant TEXT,
    key_hex TEXT,
    plaintext_hex TEXT,
    ciphertext_hex TEXT,
    iv_hex TEXT,
    counter INTEGER DEFAULT 0,
    source TEXT,
    verified INTEGER DEFAULT 0,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS attacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cipher_slug TEXT NOT NULL,
    variant TEXT,
    attack_type TEXT,
    model TEXT,
    access_model TEXT,
    balanced_bits INTEGER,
    distinguisher_rounds INTEGER,
    rounds_broken INTEGER,
    total_rounds INTEGER,
    time_log2 REAL,
    data_log2 REAL,
    memory_log2 REAL,
    probability_log2 REAL,
    source_slug TEXT,
    year INTEGER,
    verified INTEGER DEFAULT 0,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS standards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    standard_id TEXT,
    title TEXT NOT NULL,
    organization TEXT,
    year INTEGER,
    status TEXT,
    algorithms TEXT,
    scope TEXT,
    url TEXT,
    verified INTEGER DEFAULT 0,
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS code_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    category TEXT,
    language TEXT,
    solver TEXT,
    description TEXT,
    repo_url TEXT,
    path TEXT,
    tags TEXT
);

-- Method cards: executable methodology knowledge (teacher sub-library 1).
-- The full card is kept in spec_json so the schema can evolve without a
-- migration for every new field.
CREATE TABLE IF NOT EXISTS method_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    name_zh TEXT,
    name_en TEXT,
    category TEXT,
    attack_type TEXT,
    status TEXT,
    summary TEXT,
    spec_json TEXT,
    source TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    cipher_slug TEXT NOT NULL,
    variant TEXT,
    method TEXT,
    objective TEXT,
    target_rounds INTEGER,
    status TEXT DEFAULT 'running',
    config_json TEXT,
    best_result_json TEXT,
    benchmark_json TEXT,
    report_path TEXT,
    started_at TEXT,
    finished_at TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id INTEGER NOT NULL,
    round_index INTEGER,
    status TEXT,
    objective_value REAL,
    result_json TEXT,
    artifact_path TEXT,
    log TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(experiment_id) REFERENCES experiments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id INTEGER NOT NULL,
    run_id INTEGER,
    metric TEXT NOT NULL,
    value REAL,
    unit TEXT,
    verified INTEGER DEFAULT 0,
    details_json TEXT,
    FOREIGN KEY(experiment_id) REFERENCES experiments(id) ON DELETE CASCADE,
    FOREIGN KEY(run_id) REFERENCES runs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id INTEGER,
    role TEXT,
    message TEXT,
    payload_json TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(experiment_id) REFERENCES experiments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    source TEXT,
    hypothesis_key TEXT,
    kind TEXT,
    spec_json TEXT,
    status TEXT DEFAULT 'proposed',
    experiment_id INTEGER,
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id INTEGER,
    plan_id INTEGER,
    kind TEXT NOT NULL,
    path TEXT,
    sha256 TEXT,
    payload_json TEXT,
    signature TEXT,
    key_id TEXT,
    signed_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(experiment_id) REFERENCES experiments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS llm_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT,
    model TEXT,
    purpose TEXT,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    total_tokens INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Persistent agent sessions: an auditable, resumable LLM research trace.
CREATE TABLE IF NOT EXISTS agent_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    goal TEXT NOT NULL,
    status TEXT DEFAULT 'running',
    provider TEXT,
    model TEXT,
    summary TEXT,
    tokens INTEGER DEFAULT 0,
    tool_calls INTEGER DEFAULT 0,
    messages_json TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT
);

-- Persistent research memory: lessons, claims and decisions distilled from
-- experiments/campaigns.  It is deliberately separate from the immutable
-- experiment log: memory is a retrieval layer that can be revised/retired.
CREATE TABLE IF NOT EXISTS research_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    cipher_slug TEXT,
    method TEXT,
    title TEXT NOT NULL,
    body TEXT,
    status TEXT DEFAULT 'active',
    confidence REAL,
    source_kind TEXT,
    source_id TEXT,
    tags TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(kind, source_kind, source_id)
);

CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    module TEXT,
    category TEXT,
    priority TEXT,
    status TEXT DEFAULT 'todo',
    owner TEXT,
    deliverable TEXT,
    notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_attacks_cipher ON attacks(cipher_slug, attack_type);
CREATE INDEX IF NOT EXISTS idx_attacks_source ON attacks(source_slug);
CREATE INDEX IF NOT EXISTS idx_attacks_year ON attacks(year);
CREATE INDEX IF NOT EXISTS idx_cipher_variants_cipher ON cipher_variants(cipher_slug);
CREATE INDEX IF NOT EXISTS idx_components_cipher ON components(cipher_slug);
CREATE INDEX IF NOT EXISTS idx_test_vectors_cipher ON test_vectors(cipher_slug);
CREATE INDEX IF NOT EXISTS idx_method_cards_category ON method_cards(category, status);
CREATE INDEX IF NOT EXISTS idx_papers_category ON papers(category, subcategory);
CREATE INDEX IF NOT EXISTS idx_papers_year ON papers(year);
CREATE INDEX IF NOT EXISTS idx_papers_url ON papers(url);
CREATE INDEX IF NOT EXISTS idx_standards_org ON standards(organization, year);
CREATE INDEX IF NOT EXISTS idx_experiments_cipher ON experiments(cipher_slug, method);
CREATE INDEX IF NOT EXISTS idx_experiments_status ON experiments(status);
CREATE INDEX IF NOT EXISTS idx_runs_experiment ON runs(experiment_id);
CREATE INDEX IF NOT EXISTS idx_results_experiment ON results(experiment_id);
CREATE INDEX IF NOT EXISTS idx_events_experiment ON events(experiment_id);
CREATE INDEX IF NOT EXISTS idx_plans_status ON plans(status);
CREATE INDEX IF NOT EXISTS idx_plans_hypothesis ON plans(hypothesis_key);
CREATE INDEX IF NOT EXISTS idx_plans_experiment ON plans(experiment_id);
CREATE INDEX IF NOT EXISTS idx_evidence_experiment ON evidence(experiment_id);
CREATE INDEX IF NOT EXISTS idx_evidence_plan ON evidence(plan_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_created ON llm_usage(created_at);
CREATE INDEX IF NOT EXISTS idx_memory_cipher ON research_memory(cipher_slug, method, status);
CREATE INDEX IF NOT EXISTS idx_memory_kind ON research_memory(kind, status);

-- Local differential-distinguisher game sessions.  The key is stored locally
-- for the demo oracle; this is not a production security boundary.
CREATE TABLE IF NOT EXISTS game_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cipher TEXT NOT NULL,
    rounds INTEGER NOT NULL,
    key_hex TEXT,
    query_budget INTEGER DEFAULT 2000,
    queries_used INTEGER DEFAULT 0,
    threshold_log2 REAL,
    samples INTEGER DEFAULT 30000,
    status TEXT DEFAULT 'open',
    input_diff TEXT,
    output_diff TEXT,
    estimate_log2 REAL,
    ci_low_log2 REAL,
    result_json TEXT,
    game_type TEXT DEFAULT 'differential',
    controller_url TEXT,
    controller_session TEXT,
    variant TEXT,
    key_bits INTEGER,
    trials INTEGER DEFAULT 20,
    wins INTEGER DEFAULT 0,
    replay_of INTEGER,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_game_status ON game_sessions(status, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_status ON agent_sessions(status, created_at);

-- Durable asynchronous compute jobs (sandboxed Python/SAT-like raw code).
CREATE TABLE IF NOT EXISTS compute_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL DEFAULT 'python',
    code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    timeout_seconds REAL NOT NULL DEFAULT 120,
    requested_by TEXT,
    session_id INTEGER,
    workspace TEXT,
    pid INTEGER,
    stdout TEXT,
    stderr TEXT,
    returncode INTEGER,
    timed_out INTEGER DEFAULT 0,
    error TEXT,
    result_json TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_compute_jobs_status ON compute_jobs(status, id);

-- Full-text PDF library: document metadata, extracted pages, and approved
-- knowledge cards with revision history (page-level retrieval).
CREATE TABLE IF NOT EXISTS pdf_documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT UNIQUE NOT NULL,
    filename TEXT,
    title TEXT,
    authors TEXT,
    topic TEXT,
    year INTEGER,
    page_count INTEGER DEFAULT 0,
    storage_path TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS pdf_pages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id INTEGER NOT NULL,
    page_no INTEGER NOT NULL,
    text TEXT,
    UNIQUE(doc_id, page_no),
    FOREIGN KEY(doc_id) REFERENCES pdf_documents(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS knowledge_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_key TEXT UNIQUE NOT NULL,
    doc_id INTEGER,
    paper_slug TEXT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    pages TEXT,
    topic TEXT,
    kind TEXT DEFAULT 'general',
    depends_on TEXT DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    version INTEGER NOT NULL DEFAULT 1,
    reviewer TEXT,
    review_note TEXT,
    digest TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS knowledge_card_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_key TEXT NOT NULL,
    version INTEGER NOT NULL,
    title TEXT,
    body TEXT,
    pages TEXT,
    kind TEXT DEFAULT 'general',
    depends_on TEXT DEFAULT '[]',
    status TEXT,
    reviewer TEXT,
    review_note TEXT,
    digest TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(card_key, version)
);

-- Pinned-oracle receipts and independent review gate for fixed challenges.
CREATE TABLE IF NOT EXISTS oracle_receipts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id TEXT NOT NULL,
    session_id INTEGER,
    author TEXT,
    witness_json TEXT NOT NULL,
    witness_hash TEXT NOT NULL,
    oracle_sha256 TEXT,
    status TEXT NOT NULL,
    result_json TEXT,
    receipt_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS independent_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id TEXT NOT NULL,
    session_id INTEGER,
    reviewer TEXT,
    witness_json TEXT,
    witness_hash TEXT,
    status TEXT NOT NULL,
    reasoning TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_oracle_receipts_challenge ON oracle_receipts(challenge_id, id);
CREATE INDEX IF NOT EXISTS idx_independent_reviews_challenge ON independent_reviews(challenge_id, id);

-- Agent session checkpoints (bounded; latest 64 retained per session).
CREATE TABLE IF NOT EXISTS agent_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    kind TEXT DEFAULT 'auto',
    status TEXT,
    state_json TEXT,
    message_count INTEGER,
    tokens INTEGER,
    tool_calls INTEGER,
    digest TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_agent_checkpoints_session ON agent_checkpoints(session_id, id);

-- Multi-agent shared board (role-isolated workers post/read updates here).
CREATE TABLE IF NOT EXISTS agent_board (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    author TEXT,
    role TEXT,
    kind TEXT DEFAULT 'update',
    body TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_agent_board_session ON agent_board(session_id, id);

-- Retrieval traces for the virtual context filesystem (OpenViking-inspired).
CREATE TABLE IF NOT EXISTS retrieval_traces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    query TEXT NOT NULL,
    target_uri TEXT,
    level INTEGER,
    results_json TEXT,
    result_count INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_retrieval_traces_created ON retrieval_traces(created_at, id);

-- Unified full-text index.  trigram tokenizer supports substring search and CJK
-- (for queries of at least 3 characters); short queries fall back to LIKE.
CREATE VIRTUAL TABLE IF NOT EXISTS search_docs USING fts5(
    kind UNINDEXED,
    slug UNINDEXED,
    title,
    body,
    tags,
    tokenize='trigram'
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: Optional[Path] = None) -> sqlite3.Connection:
    db_path = Path(path or DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    columns = {row[1] for row in conn.execute("PRAGMA table_info(evidence)")}
    for name, ddl in (
        ("signature", "TEXT"),
        ("key_id", "TEXT"),
        ("signed_at", "TEXT"),
    ):
        if name not in columns:
            conn.execute(f"ALTER TABLE evidence ADD COLUMN {name} {ddl}")
    vector_columns = {row[1] for row in conn.execute("PRAGMA table_info(test_vectors)")}
    if "counter" not in vector_columns:
        conn.execute("ALTER TABLE test_vectors ADD COLUMN counter INTEGER DEFAULT 0")
    attack_columns = {row[1] for row in conn.execute("PRAGMA table_info(attacks)")}
    for name, ddl in (
        ("access_model", "TEXT"),
        ("balanced_bits", "INTEGER"),
    ):
        if name not in attack_columns:
            conn.execute(f"ALTER TABLE attacks ADD COLUMN {name} {ddl}")
    game_columns = {row[1] for row in conn.execute("PRAGMA table_info(game_sessions)")}
    for name, ddl in (
        ("game_type", "TEXT DEFAULT 'differential'"),
        ("controller_url", "TEXT"),
        ("controller_session", "TEXT"),
        ("variant", "TEXT"),
        ("key_bits", "INTEGER"),
        ("trials", "INTEGER DEFAULT 20"),
        ("wins", "INTEGER DEFAULT 0"),
        ("replay_of", "INTEGER"),
    ):
        if name not in game_columns:
            conn.execute(f"ALTER TABLE game_sessions ADD COLUMN {name} {ddl}")
    agent_columns = {row[1] for row in conn.execute("PRAGMA table_info(agent_sessions)")}
    for name, ddl in (
        ("role", "TEXT DEFAULT 'researcher'"),
        ("isolation_mode", "TEXT DEFAULT 'standard'"),
        ("worker_name", "TEXT"),
        ("workspace", "TEXT"),
        ("memory_hashes", "TEXT"),
    ):
        if name not in agent_columns:
            conn.execute(f"ALTER TABLE agent_sessions ADD COLUMN {name} {ddl}")
    card_columns = {row[1] for row in conn.execute("PRAGMA table_info(knowledge_cards)")}
    for name, ddl in (
        ("kind", "TEXT DEFAULT 'general'"),
        ("depends_on", "TEXT DEFAULT '[]'"),
    ):
        if name not in card_columns:
            conn.execute(f"ALTER TABLE knowledge_cards ADD COLUMN {name} {ddl}")
    rev_columns = {row[1] for row in conn.execute("PRAGMA table_info(knowledge_card_revisions)")}
    for name, ddl in (
        ("kind", "TEXT DEFAULT 'general'"),
        ("depends_on", "TEXT DEFAULT '[]'"),
    ):
        if name not in rev_columns:
            conn.execute(f"ALTER TABLE knowledge_card_revisions ADD COLUMN {name} {ddl}")
    conn.commit()


def init_db(path: Optional[Path] = None) -> sqlite3.Connection:
    conn = connect(path)
    conn.executescript(SCHEMA)
    _migrate(conn)
    conn.commit()
    return conn


def query(conn: sqlite3.Connection, sql: str, params: Iterable[Any] = ()) -> List[sqlite3.Row]:
    return list(conn.execute(sql, tuple(params)))


def query_one(conn: sqlite3.Connection, sql: str, params: Iterable[Any] = ()) -> Optional[sqlite3.Row]:
    return conn.execute(sql, tuple(params)).fetchone()


def jdump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False)


def jload(value: Optional[str], default: Any = None) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
