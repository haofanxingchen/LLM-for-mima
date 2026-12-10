from argparse import Namespace

from symagent import cli


def test_compare_collects_rows_and_returns_success(monkeypatch, capsys):
    def fake_run_search(cipher, method, rounds, objective="weight", timeout=30.0, engine="auto", **kwargs):
        return {
            "status": "optimal",
            "probability_log2": -2.0 * rounds,
            "active_sboxes": rounds,
            "solve_seconds": 0.01,
        }

    monkeypatch.setattr(cli, "run_search", fake_run_search)
    args = Namespace(
        cipher="present",
        method="differential",
        max_rounds=2,
        objective="weight",
        timeout=30.0,
        engines="sat,cpsat",
        record=False,
        json=True,
    )
    assert cli.cmd_compare(args) == 0
    out = capsys.readouterr().out
    assert '"agree": true' in out
    assert '"rounds": 2' in out
