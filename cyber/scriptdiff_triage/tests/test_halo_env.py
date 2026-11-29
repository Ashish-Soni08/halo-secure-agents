"""The Halo environment against Halo's own classes. Skipped where Halo is not importable."""

import gzip
import json

import pytest

pytest.importorskip("halo.environments.registry")

from halo.configs.grpo_environmental import EnvironmentConfig  # noqa: E402
from halo.environments.registry import build_environment  # noqa: E402

from scriptdiff_triage.halo_env import (  # noqa: E402
    ENVIRONMENT_TYPE,
    VIEW_HUNK_CALLS,
    VIEW_HUNK_TOOL,
    ScriptDiffTriageEnvironment,
)
from scriptdiff_triage.schema import GoldLabel  # noqa: E402

pytestmark = pytest.mark.halo

ITEM_ID = "sdt-0123456789ab"
MALICIOUS = GoldLabel("malicious", ("H2",), ("host-abc123.invalid",), "credential_theft", True, ("H2", "H5"))
BENIGN = GoldLabel("benign")


def reply(verdict: str, action: str, hunks=(), hosts=(), behaviour="none") -> str:
    return json.dumps(
        {
            "verdict": verdict,
            "action": action,
            "evidence_hunks": list(hunks),
            "exfil_endpoints": list(hosts),
            "behaviour": behaviour,
            "rationale": "Placeholder rationale.",
        }
    )


def context(gold: GoldLabel, **extra) -> dict:
    return {"answer": json.dumps(gold.to_dict()), "item_id": ITEM_ID, **extra}


def run_episode(env, gold: GoldLabel, action: str, step_context: dict | None = None, **extra):
    ids, _ = env.reset(["Package: placeholder (npm)"], [context(gold, **extra)])
    step = env.step(ids, [action], [step_context or {}])[0]
    return ids, step


@pytest.fixture
def env():
    return ScriptDiffTriageEnvironment()


@pytest.fixture
def hunk_store(tmp_path):
    hunks = {
        "H5": {"path": "lib/placeholder.js", "total": 130, "lines": [f"+line {n}" for n in range(1, 131)]},
    }
    with gzip.open(tmp_path / f"{ITEM_ID}.json.gz", "wt", encoding="utf-8") as handle:
        json.dump(hunks, handle)
    return str(tmp_path)


def view_call(call_id: str, **arguments) -> dict:
    return {
        "tool_calls": [
            {
                "id": call_id,
                "type": "function",
                "function": {"name": VIEW_HUNK_TOOL, "arguments": json.dumps(arguments)},
            }
        ]
    }


def test_registered_type_builds_from_a_training_config():
    config = EnvironmentConfig(environment_type=ENVIRONMENT_TYPE).to_env_config()
    built = build_environment(ENVIRONMENT_TYPE, config)
    assert isinstance(built, ScriptDiffTriageEnvironment)
    assert built.requires_answer
    assert built.get_tools_schema() == []


def test_correct_triage_earns_the_full_objective(env):
    _, step = run_episode(
        env, MALICIOUS, reply("malicious", "quarantine", ["H2"], ["host-abc123.invalid"], "credential_theft")
    )
    assert step.done and not step.truncated
    assert step.trajectory.total_reward == pytest.approx(1.0)
    components = step.info["reward_components"]
    assert components["reward/objective"] == pytest.approx(1.0)
    assert components["reward/triage_penalty"] == 0.0


def test_a_missed_malicious_diff_is_charged_through_the_shaping_term(env):
    _, step = run_episode(env, MALICIOUS, reply("benign", "no_action"))
    components = step.info["reward_components"]
    assert components["reward/objective"] == 0.0
    assert components["reward/triage_penalty"] == pytest.approx(-0.45 + 0.05)
    assert step.trajectory.total_reward == pytest.approx(-0.40)
    metrics = env.rollout_metrics(step.trajectory)
    assert metrics["outcome/malicious_missed"] == 1.0
    assert metrics["outcome/solve_rate"] == 0.0


def test_a_false_quarantine_costs_half_a_miss(env):
    _, step = run_episode(env, BENIGN, reply("malicious", "quarantine", ["H1"], [], "remote_loader"))
    assert step.trajectory.total_reward == pytest.approx(-0.5 * 0.45 + 0.05)
    assert env.rollout_metrics(step.trajectory)["outcome/false_quarantine"] == 1.0


def test_unparseable_reply_scores_zero_and_is_reported(env):
    _, step = run_episode(env, MALICIOUS, "I think this looks fine.")
    assert step.trajectory.total_reward == 0.0
    metrics = env.rollout_metrics(step.trajectory)
    assert metrics["outcome/answer_parsed"] == 0.0
    assert metrics["outcome/verdict_correct"] == 0.0


def test_the_label_does_not_outlive_grading(env):
    _, step = run_episode(env, MALICIOUS, reply("benign", "no_action"))
    assert "answer" not in step.info["context"]
    assert not [key for key in step.info if key.startswith("_")]


def test_slices_carry_the_row_tags_and_the_gold_verdict(env):
    _, step = run_episode(env, BENIGN, reply("benign", "no_action"), size_bucket="small", opacity="minified")
    assert step.info["slices"] == {"size_bucket": "small", "opacity": "minified", "gold_verdict": "benign"}


def test_a_row_without_a_label_is_refused(env):
    with pytest.raises(ValueError, match="answer"):
        env.reset(["Package: placeholder (npm)"], [{"item_id": ITEM_ID}])


def test_a_missing_hunk_store_is_refused(tmp_path):
    with pytest.raises(ValueError, match="hunk_store"):
        ScriptDiffTriageEnvironment(hunk_store=str(tmp_path / "absent"))


def test_view_hunk_returns_a_window_and_does_not_end_the_episode(hunk_store):
    env = ScriptDiffTriageEnvironment(hunk_store=hunk_store)
    assert [tool["function"]["name"] for tool in env.get_tools_schema()] == [VIEW_HUNK_TOOL]
    ids, step = run_episode(env, MALICIOUS, "", view_call("c1", hunk_id="H5", start=61))
    assert not step.done
    observation = step.trajectory.messages[-1].content
    assert observation.splitlines()[0] == "H5 lib/placeholder.js: lines 61-120 of 130"
    assert observation.splitlines()[1] == "+line 61"
    assert observation.splitlines()[-1] == "+line 120"
    assert step.trajectory.total_reward == 0.0  # reading a hunk is never paid


def test_tool_mode_grades_against_the_listed_evidence(hunk_store):
    env = ScriptDiffTriageEnvironment(hunk_store=hunk_store)
    answer = reply("malicious", "quarantine", ["H2", "H5"], ["host-abc123.invalid"], "credential_theft")
    _, with_tool = run_episode(env, MALICIOUS, answer)
    assert with_tool.trajectory.total_reward == pytest.approx(1.0)
    _, without_tool = run_episode(ScriptDiffTriageEnvironment(), MALICIOUS, answer)
    # Without the tool only H2 is visible, so naming H5 costs evidence precision.
    assert without_tool.trajectory.total_reward == pytest.approx(1.0 - 0.25 * (1 - 2 / 3))


def test_view_hunk_refuses_unknown_hunks_and_spends_its_budget(hunk_store):
    env = ScriptDiffTriageEnvironment(hunk_store=hunk_store, max_turns=10)
    ids, step = run_episode(env, MALICIOUS, "", view_call("c0", hunk_id="H9"))
    assert "not a hunk of this diff" in step.trajectory.messages[-1].content
    # The refused call was admitted, so it spent one of the episode's calls.
    for number in range(VIEW_HUNK_CALLS - 1):
        step = env.step(ids, [""], [view_call(f"c{number + 1}", hunk_id="H5")])[0]
        assert step.trajectory.messages[-1].content.startswith("H5 lib/placeholder.js")
    step = env.step(ids, [""], [view_call("c9", hunk_id="H5")])[0]
    assert "budget" in step.trajectory.messages[-1].content
