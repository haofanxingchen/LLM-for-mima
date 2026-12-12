import importlib.util

from symagent import capabilities
from symagent.analysis import backends


def test_pycryptosat_is_detected_as_cryptominisat():
    if importlib.util.find_spec("pycryptosat") is None:
        return
    rows = {row.name: row for row in backends.list_backends()}
    assert rows["cryptominisat"].available
    assert rows["cryptominisat"].adapter == "implemented"


def test_capability_matrix_has_core_backends():
    rows = capabilities.matrix()
    assert any(r["cipher"] == "present" and r["engine"] == "sat" for r in rows)
    assert any(r["cipher"] == "sm4" and r["method"] == "differential" for r in rows)
    assert any(r["cipher"] == "simon" and r["method"] == "differential-hull" for r in rows)
    assert capabilities.find("gift", "linear-hull")
    assert not capabilities.find("aes", "differential", "gpt")
    assert "research" in capabilities.supported_plan_types()
