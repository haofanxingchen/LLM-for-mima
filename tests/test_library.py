import json

import pytest

from symagent import library
from symagent.db import init_db


def _make_pdf(path, pages):
    fitz = pytest.importorskip("fitz")
    doc = fitz.open()
    for title, body in pages:
        page = doc.new_page()
        page.insert_text((72, 72), title, fontsize=16)
        page.insert_text((72, 110), body, fontsize=11)
    doc.set_metadata({"title": "Test Cipher Paper", "author": "A. Researcher"})
    doc.save(str(path))
    doc.close()


def test_add_pdf_pages_search_and_read(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_LIBRARY_DIR", str(tmp_path / "lib"))
    pdf = tmp_path / "paper.pdf"
    _make_pdf(pdf, [
        ("1 Introduction", "Differential cryptanalysis of PRESENT with 5 rounds."),
        ("2 Method", "We use SAT solver modeling with DDT constraints for active S-boxes."),
    ])
    conn = init_db(tmp_path / "lib.sqlite3")
    res = library.add_file(conn, pdf, paper_slug="present")
    assert res["exists"] is False
    assert res["total_pages"] == 2
    assert res["title"] == "Test Cipher Paper"
    assert len(res["paper_id"]) == 64
    again = library.add_file(conn, pdf)
    assert again["exists"] is True
    hits = library.search(conn, "SAT solver DDT")
    assert hits and hits[0]["page"] == 2
    page1 = library.read_pages(conn, res["paper_id"], pages="1")
    assert "Differential cryptanalysis" in page1["text"]
    assert "page 2" not in page1["text"].lower()
    both = library.read_pages(conn, "Test Cipher Paper")
    assert "[Page 1]" in both["text"] and "[Page 2]" in both["text"]
    assert library.stats(conn)["papers"] == 1
    conn.close()


def test_auto_excerpt_card_is_pending_and_idempotent(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_LIBRARY_DIR", str(tmp_path / "lib"))
    src = tmp_path / "excerpt.txt"
    src.write_text("A Study of PRESENT\nAbstract\nWe revisit 5-round differential characteristics.\n", encoding="utf-8")
    conn = init_db(tmp_path / "lib3.sqlite3")
    paper = library.add_file(conn, src, title="A Study of PRESENT")
    first = library.auto_excerpt_card(conn, paper["paper_id"])
    assert first["created"] is True
    card = first["card"]
    assert card["status"] == "pending"
    assert "原文摘录" in card["body"] and "5-round differential" in card["body"]
    assert card["pages"] == "1" and card["created_by"] == "auto-excerpt"
    second = library.auto_excerpt_card(conn, paper["paper_id"])
    assert second["created"] is False
    assert len(library.list_cards(conn, status="pending")) == 1
    conn.close()


def test_add_text_and_card_review_workflow(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_LIBRARY_DIR", str(tmp_path / "lib"))
    src = tmp_path / "notes.md"
    src.write_text("# Notes\n\nPRESENT has 31 rounds and a 4-bit S-box.\n", encoding="utf-8")
    conn = init_db(tmp_path / "lib2.sqlite3")
    paper = library.add_file(conn, src, paper_slug="present", title="PRESENT Notes", year=2007)
    card = library.add_card(conn, paper["paper_id"], "PRESENT S-box", "4-bit S-box with DDT max 4", pages="1",
                            created_by="agent:steward")
    assert card["status"] == "pending" and card["version"] == 1
    assert library.list_cards(conn, status="approved") == []
    pending = library.list_cards(conn, status="pending")
    assert pending and pending[0]["paper_title"] == "PRESENT Notes"
    reviewed = library.review_card(conn, card["id"], approve=True, reviewer="tester", note="checked")
    assert reviewed["status"] == "approved"
    approved = library.approved_cards_for_paper(conn, paper["paper_id"])
    assert len(approved) == 1
    # A second card with same title creates version 2 (latest version only listed once).
    v2 = library.add_card(conn, paper["paper_id"], "PRESENT S-box", "Updated body", pages="1")
    assert v2["version"] == 2
    cards = library.list_cards(conn, paper=paper["paper_id"])
    assert len(cards) == 1 and cards[0]["version"] == 2
    withdrawn = library.withdraw_card(conn, v2["id"], reviewer="tester", note="superseded")
    assert withdrawn["status"] == "withdrawn"
    with pytest.raises(ValueError):
        library.add_card(conn, "missing-paper", "x", "y")
    conn.close()
