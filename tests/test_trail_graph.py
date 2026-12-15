from symagent.analysis import trail_graph


def _lat_trail(rounds_states, sbox_lat=6, signs=None):
    trail = []
    for r, (state_in, state_out) in enumerate(zip(rounds_states, rounds_states[1:])):
        lat = sbox_lat if signs is None else signs[r]
        trail.append({
            "round": r + 1,
            "input_mask": f"{state_in:016x}",
            "after_sbox": f"{state_out:016x}",
            "after_p": f"{state_out:016x}",
            "sboxes": [{"index": 0, "din": 1, "dout": 1, "lat": lat}],
        })
    return {"trail": trail, "input_mask": f"{rounds_states[0]:016x}",
            "output_mask": f"{rounds_states[-1]:016x}"}


def test_trail_graph_aggregates_recombined_paths_and_clusters():
    # Three enumerated trails; edges (1->2->5) and (5->8) come from different
    # trails, so the DAG contains a recombined path 1->2->5->8 not enumerated.
    trails = [
        _lat_trail([0x1, 0x2, 0x5, 0x9]),
        _lat_trail([0x1, 0x3, 0x5, 0x8]),
        _lat_trail([0x1, 0x2, 0x6, 0x8]),
    ]
    result = trail_graph.analyze_trails(trails, cipher="toy", rounds=3, k_paths=8)
    assert result["ok"] is True
    assert result["trail_count"] == 3
    assert result["graph"]["layers"] == 3
    assert result["top_paths"]
    assert len(result["top_paths"][0]["edges"]) == 3
    node_paths = {tuple(p["nodes"]) for p in result["top_paths"]}
    assert ("0000000000000001", "0000000000000002", "0000000000000005", "0000000000000008") in node_paths
    assert result["clusters"]
    assert result["dominant_cluster_share"] > 0
    trail_nodes = {tuple(t["states"]) for t in result["trails"]}
    assert ("0000000000000001", "0000000000000002", "0000000000000005", "0000000000000008") not in trail_nodes


def test_trail_graph_real_present_linear_hull():
    from symagent.analysis.registry import run_search

    result = run_search(
        "present", "linear-hull", 4, timeout=30, max_trails=4, engine="trail-graph",
    )
    assert result["ok"] is True
    assert result["engine"] == "trail-graph"
    assert result["trail_count"] >= 1
    assert result["graph"]["node_count"] >= 2
    assert result["log2_sum_squares"] >= 2.0 * result["best_correlation_log2"] - 1e-6
    assert "not a complete linear hull" in result["note"]
