"""Precompute deterministic content-hashed explorer caches for sub-50ms cold Web startup."""
from __future__ import annotations

import time
from symagent.web.app import create_app


def main() -> None:
    app = create_app()
    client = app.test_client()
    routes = [
        "/api/sbox-explorer.json",
        "/api/tweakey-explorer.json?rounds=3",
        "/api/tweakey-explorer.json?rounds=4",
        "/api/tweakey-explorer.json?rounds=5",
        "/api/arx-explorer.json",
        "/api/connectivity.json",
        "/api/impossible-zc.json",
        "/api/invariant-audit.json",
        "/api/slide-rx-audit.json",
        "/api/key-recovery-lab.json",
        "/api/zk-algebraic-lab.json",
    ]
    print("=== Precomputing deterministic explorer disk caches ===")
    for r in routes:
        t0 = time.perf_counter()
        resp = client.get(r)
        dt = time.perf_counter() - t0
        assert resp.status_code == 200, f"{r} failed with {resp.status_code}"
        print(f"  [OK] {r:38s} -> {dt:.3f}s")


if __name__ == "__main__":
    main()
