from symagent import roles
from symagent import skills as skills_lib


def test_skill_packs_load_and_bind_to_roles():
    names = {s["name"] for s in skills_lib.list_skills()}
    for expected in ("cryptanalytic-hypothesis", "compute-engineering", "knowledge-steward",
                     "literature-scout", "zero-import-verification", "paradigm-shift",
                     "distillation-curation"):
        assert expected in names
    skill = skills_lib.get_skill("compute-engineering")
    assert skill and "submit_compute_job" in skill["content"]
    scout = skills_lib.for_role("scout")
    assert any(s["name"] == "literature-scout" for s in scout)
    block = skills_lib.prompt_block("steward")
    assert "knowledge-steward" in block
    assert skills_lib.get_skill("no-such-skill") is None


def test_role_boundaries_and_prompt_contains_isolation():
    assert roles.tool_allowed("critic", "get_experiment") is True
    assert roles.tool_allowed("critic", "run_python") is False
    assert roles.tool_allowed("scout", "run_experiment") is False
    assert roles.tool_allowed("steward", "living_memory_append") is True
    assert roles.tool_allowed("verifier", "get_research_context") is False
    assert roles.tool_allowed("lead", "any_tool") is True
    prompt = roles.system_prompt("verifier", memory_block="## 共享活记忆\nPRIMITIVES only")
    assert "clean_room" in prompt and "PRIMITIVES only" in prompt
    assert "zero-import-verification" in prompt
    with_unknown = roles.get_role("CLEAN-ROOM")
    assert with_unknown["name"] == "clean_room"
    try:
        roles.get_role("nope")
        assert False
    except ValueError:
        pass
    assert len(roles.list_roles()) >= 8
