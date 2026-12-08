from symagent import frontier


def test_frontier_markdown_contains_entries_and_warning():
    report = {
        "since": "2025-01-01",
        "limit": 1,
        "directions": [
            {
                "slug": "differential",
                "query": "differential cryptanalysis",
                "count": 1,
                "entries": [
                    {
                        "year": 2026,
                        "title": "Differential Cryptanalysis of PRESENT",
                        "venue": "ePrint",
                        "url": "https://example.org",
                        "_source": "eprint",
                    }
                ],
            }
        ],
        "errors": [],
    }
    md = frontier.to_markdown(report)
    assert "differential" in md
    assert "Differential Cryptanalysis of PRESENT" in md
    assert "不是新颖性证明" in md
