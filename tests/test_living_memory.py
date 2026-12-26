import json

import pytest

from symagent import living_memory
from symagent.db import init_db


def test_append_dedupe_and_status(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    res = living_memory.append("GRAVEYARD", "- [present: 5-round hull] -> 只有 1 条 trail (#t1)")
    assert res["added"] == 1
    again = living_memory.append("GRAVEYARD", "- [present: 5-round hull] -> 只有 1 条 trail (#t1)")
    assert again["added"] == 0
    names = [row["name"] for row in living_memory.status()]
    assert "GRAVEYARD" in names
    row = next(r for r in living_memory.status() if r["name"] == "GRAVEYARD")
    assert row["cap"] == 3072 and row["bytes"] <= row["cap"]


def test_hard_byte_cap_and_archive(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    big = "- " + ("x" * 4000)
    with pytest.raises(living_memory.MemoryBudgetError) as excinfo:
        living_memory.append("GRAVEYARD", big)
    assert "硬上限" in str(excinfo.value)
    living_memory.append("GRAVEYARD", "- first line to archive")
    archived = living_memory.archive("GRAVEYARD")
    assert archived["moved"] >= 1
    assert "first line to archive" in living_memory.read_file("ARCHIVE_LOG")
    assert "first line to archive" not in living_memory.read_file("GRAVEYARD")


def test_visibility_by_isolation(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    living_memory.ensure()
    living_memory.append("SYMBOLIC_CARDS", "- [K3|Verified] secret track detail")
    living_memory.append("PRIMITIVES", "- AES S-box test vector verified")
    zero = living_memory.injection_text(isolation="zero_import")
    assert "AES S-box test vector verified" in zero
    assert "secret track detail" not in zero
    clean = living_memory.injection_text(isolation="clean_room")
    assert "secret track detail" not in clean
    standard = living_memory.injection_text(isolation="standard")
    assert "secret track detail" in standard


def test_sync_from_db_is_idempotent_and_budget_safe(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_MEMORY_DIR", str(tmp_path / "mem"))
    conn = init_db(tmp_path / "mem.sqlite3")
    from symagent import memory

    for i in range(30):
        memory.add(conn, "lesson", f"sm4/differential 失败 {i}", "预算截断教训 " * 10,
                   cipher_slug="sm4", method="differential", source_kind="test", source_id=str(i))
    for i in range(15):
        memory.add(conn, "result", f"present/differential {i} 轮 2^(-{i})", "verified",
                   cipher_slug="present", method="differential", source_kind="test2", source_id=str(i),
                   confidence=0.9)
    first = living_memory.sync_from_db(conn)
    assert first["graveyard"] >= 1
    # GRAVEYARD must never exceed its hard cap, even with many lesson rows.
    gy = living_memory.read_file("GRAVEYARD")
    assert len(gy.encode("utf-8")) <= living_memory.MEMORY_FILES["GRAVEYARD"]["cap"]
    second = living_memory.sync_from_db(conn)
    assert second["graveyard"] == 0
    assert second["cards_k3"] == 0
    # negative-results.yaml entries were synced
    assert "(#neg:" in gy
    conn.close()
