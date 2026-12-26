import pytest

from symagent import async_compute
from symagent.db import init_db


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SYMAGENT_COMPUTE_DIR", str(tmp_path / "compute"))
    conn = init_db(tmp_path / "compute.sqlite3")
    yield conn, tmp_path
    conn.close()


def test_submit_wait_completed_and_outputs(env):
    conn, tmp_path = env
    code = (
        "import json, os\n"
        "out = os.environ['SYMAGENT_OUTPUT_DIR']\n"
        "json.dump({'answer': 42}, open(os.path.join(out, 'result.json'), 'w'))\n"
        "open(os.path.join(out, 'data.txt'), 'w').write('hello')\n"
        "print('job finished')\n"
    )
    job = async_compute.submit_job(conn, code=code, timeout=30, label="simple")
    assert job["status"] in ("queued", "running")
    done = async_compute.wait_job(conn, job["job_id"], timeout=30)
    assert done["status"] == "completed", done
    assert done["returncode"] == 0
    assert done["result"] == {"answer": 42}
    names = {o["name"] for o in done["outputs"]}
    assert {"result.json", "data.txt"}.issubset(names)
    assert "job finished" in (done.get("stdout") or "")
    out = async_compute.read_output(conn, job["job_id"], "data.txt")
    assert out["text"] == "hello"


def test_concurrency_limit_dedupe_and_cancel(env):
    conn, tmp_path = env
    sleeper = "import time\nprint('sleeping', flush=True)\ntime.sleep(30)\n"
    job1 = async_compute.submit_job(conn, code=sleeper, timeout=60, max_concurrent=2)
    dup = async_compute.submit_job(conn, code=sleeper, timeout=60, max_concurrent=2)
    assert dup["duplicate"] is True and dup["job_id"] == job1["job_id"]
    job2 = async_compute.submit_job(conn, code=sleeper + "#2\n", timeout=60, max_concurrent=2)
    with pytest.raises(async_compute.ComputeLimitError):
        async_compute.submit_job(conn, code="print('third')\n", timeout=10, max_concurrent=2)
    cancelled = async_compute.cancel_job(conn, job1["job_id"])
    assert cancelled["status"] == "cancelled"
    async_compute.cancel_job(conn, job2["job_id"])


def test_failing_and_timeout_jobs(env):
    conn, tmp_path = env
    fail = async_compute.submit_job(conn, code="raise SystemExit(3)\n", timeout=20)
    done = async_compute.wait_job(conn, fail["job_id"], timeout=20)
    assert done["status"] == "failed" and done["returncode"] == 3
    slow = async_compute.submit_job(conn, code="import time\ntime.sleep(20)\n", timeout=1)
    timed = async_compute.wait_job(conn, slow["job_id"], timeout=25)
    assert timed["status"] == "timeout"
