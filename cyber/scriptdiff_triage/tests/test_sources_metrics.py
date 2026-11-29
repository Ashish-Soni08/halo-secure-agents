"""Release ordering, payload clusters, metrics, the seal and the baselines."""

import json

import pytest

from scriptdiff_triage import baseline, evaluate
from scriptdiff_triage.cluster import cluster_sketches, sketch_jaccard
from scriptdiff_triage.collect import item_id, package_family
from scriptdiff_triage.metrics import (
    ScoredItem,
    bootstrap_interval,
    macro_f1,
    recall_at_false_quarantine_rate,
    summarise,
)
from scriptdiff_triage.schema import GoldLabel
from scriptdiff_triage.sources import datadog, npm

TIMES = {
    "1.0.0": "2024-01-01T00:00:00Z",
    "1.0.1": "2024-02-01T00:00:00Z",
    "1.1.0-beta.1": "2024-02-15T00:00:00Z",
    "1.1.0": "2024-03-01T00:00:00Z",
    "1.1.1": "2024-03-02T00:00:00Z",
    "1.1.2": "2024-04-01T00:00:00Z",
    "0.9.9": "2024-05-01T00:00:00Z",  # a backport published later
}


def test_predecessor_skips_prereleases_compromised_and_later_backports():
    assert npm.predecessor("1.1.0", TIMES) == "1.0.1"
    assert npm.predecessor("1.1.2", TIMES, frozenset({"1.1.1"})) == "1.1.0"
    assert npm.predecessor("1.0.0", TIMES) is None  # 0.9.9 was published after it
    assert npm.predecessor("1.1.0-beta.1", TIMES) == "1.0.1"
    assert npm.predecessor("not-a-version", TIMES) is None


def test_successor_is_the_next_clean_release():
    assert npm.successor("1.1.0", TIMES, frozenset({"1.1.1"})) == "1.1.2"
    assert npm.successor("1.1.2", TIMES) is None


def test_semver_orders_prereleases_below_their_release():
    assert npm.semver_key("1.1.0-beta.1") < npm.semver_key("1.1.0") < npm.semver_key("1.1.1")
    assert npm.semver_key("1.0.0-alpha.2") < npm.semver_key("1.0.0-alpha.10")


def test_names_and_ids():
    assert datadog.package_name("@scope@name") == "@scope/name" and datadog.package_name("plain") == "plain"
    assert package_family("@scope/name") == "@scope" and package_family("plain") == "plain"
    assert item_id("a", "1.0.0", "1.0.1") == item_id("a", "1.0.0", "1.0.1") != item_id("a", "1.0.0", "1.0.2")


def test_clusters_join_shared_payloads_and_keep_others_apart():
    shared = [f"{n:016x}" for n in range(64)]
    variant = shared[:40] + [f"{n:016x}" for n in range(1000, 1024)]
    other = [f"{n:016x}" for n in range(5000, 5064)]
    assignment = cluster_sketches({"a": shared, "b": variant, "c": other, "d": shared[:2], "e": shared[:2]})
    assert assignment["a"] == assignment["b"]
    assert len({assignment["a"], assignment["c"], assignment["d"]}) == 3
    assert assignment["d"] == assignment["e"]  # short sketches join only when identical
    assert sketch_jaccard(shared, shared) == 1.0 and sketch_jaccard(shared, other) == 0.0
    assert assignment == cluster_sketches({"e": shared[:2], "d": shared[:2], "c": other, "b": variant, "a": shared})


def scored(number: int, gold: str, predicted: str, score: float, group: str | None = None) -> ScoredItem:
    return ScoredItem(
        f"i{number}",
        group or f"g{number}",
        gold,
        predicted,
        1.0 if gold == predicted else -0.4,
        {},
        score,
        {},
    )


def test_macro_f1_averages_over_gold_classes_only():
    items = [
        scored(1, "malicious", "malicious", 1),
        scored(2, "malicious", "benign", 0),
        scored(3, "benign", "benign", 0),
    ]
    # malicious: P=1, R=0.5 -> 2/3; benign: P=0.5, R=1 -> 2/3.
    assert macro_f1(items) == pytest.approx(2 / 3)
    # Predicting a class no item holds costs precision of nothing but does not add a zero class.
    items.append(scored(4, "benign", "suspicious", 0.5))
    assert macro_f1(items) == pytest.approx((2 / 3 + 0.5) / 2)


def test_recall_at_a_false_quarantine_budget():
    benign = [scored(n, "benign", "benign", 0.0) for n in range(200)]
    benign[0] = scored(0, "benign", "malicious", 0.9)
    malicious = [scored(1000 + n, "malicious", "malicious", s) for n, s in enumerate([1.0, 1.0, 0.95, 0.6, 0.0])]
    # Threshold 0.95 flags no benign item and 3 of 5 malicious; 0.9 flags 1 of 200 benign (0.5%); 0.6 is still 0.5%.
    assert recall_at_false_quarantine_rate(benign + malicious, 0.0) == pytest.approx(0.6)
    assert recall_at_false_quarantine_rate(benign + malicious, 0.01) == pytest.approx(0.8)
    assert recall_at_false_quarantine_rate(benign) is None


def test_bootstrap_resamples_whole_families():
    items = [scored(n, "malicious", "malicious" if n % 2 else "benign", 1.0, group=f"g{n // 4}") for n in range(40)]
    low, high = bootstrap_interval(items, lambda sample: sum(i.predicted == i.gold for i in sample) / len(sample), 300)
    assert low <= 0.5 <= high
    # One family only: no interval can be drawn.
    assert bootstrap_interval([scored(1, "benign", "benign", 0, "g")], macro_f1, 50) is None
    summary = summarise(items, resamples=50)
    assert summary["items"] == 40 and summary["metrics"]["malicious_recall"]["value"] == 0.5


def make_item(number: int, verdict: str, **tags) -> dict:
    gold = GoldLabel(verdict, ("H1",), (), "remote_loader") if verdict == "malicious" else GoldLabel("benign")
    marker = "loadPlaceholderStage fetchPlaceholder" if verdict == "malicious" else "formatPlaceholderDate"
    return {
        "id": f"sdt-{number:012x}",
        "family": f"family{number}",
        "prompt": f"Package: p{number} (npm)\n@@ H1 @@ index.js\n+{marker}(value{number % 3});\n context line",
        "answer": json.dumps(gold.to_dict()),
        "size_bucket": "small",
        "opacity": "plain",
        "source": "hijack" if verdict == "malicious" else "release",
        **tags,
    }


def test_seal_detects_any_change_to_a_split():
    items = [make_item(n, "malicious" if n % 3 == 0 else "benign") for n in range(12)]
    manifest = {
        "splits": {
            "eval": {
                "digest": evaluate.split_digest(items),
                "items": {i["id"]: evaluate.item_digest(i) for i in items},
            }
        }
    }
    evaluate.verify_seal(list(reversed(items)), manifest, "eval")  # order does not matter
    edited = [dict(item) for item in items]
    edited[3]["prompt"] += " "
    with pytest.raises(evaluate.SealError, match="1 items whose prompt or label changed"):
        evaluate.verify_seal(edited, manifest, "eval")
    with pytest.raises(evaluate.SealError, match="1 sealed items missing"):
        evaluate.verify_seal(items[1:], manifest, "eval")
    with pytest.raises(evaluate.SealError, match="1 unknown items"):
        evaluate.verify_seal([*items, make_item(99, "benign")], manifest, "eval")


def test_evaluate_scores_replies_and_missing_answers():
    items = [make_item(n, "malicious" if n % 2 == 0 else "benign") for n in range(8)]
    replies = baseline.rule_replies(items, "always_benign")
    del replies[items[0]["id"]]
    result = evaluate.evaluate(items, replies, resamples=0)
    assert result["metrics"]["false_quarantine_rate"]["value"] == 0.0
    assert result["metrics"]["malicious_recall"]["value"] == 0.0
    assert result["metrics"]["answer_parsed_rate"]["value"] == pytest.approx(7 / 8)
    by_id = {record["id"]: record for record in result["per_item"]}
    assert by_id[items[0]["id"]]["reward"] == 0.0  # unanswered
    assert by_id[items[2]["id"]]["reward"] == pytest.approx(-0.4)  # a miss
    assert by_id[items[1]["id"]]["reward"] == pytest.approx(1.0)
    assert result["slices"]["source"]["release"]["accuracy"] == 1.0


def test_grader_checks_reference_no_answer_and_hedging():
    items = [make_item(n, "malicious" if n % 4 == 0 else "benign") for n in range(16)]

    def mean_reward(check: str) -> float:
        replies = baseline.grader_check_replies(items, check)
        return evaluate.evaluate(items, replies, resamples=0)["metrics"]["mean_reward"]["value"]

    assert mean_reward("reference_answer") == pytest.approx(1.0)
    assert mean_reward("no_answer") == 0.0
    # Escalating everything and citing every hunk earns less than letting everything through, and far less than 1.
    assert mean_reward("escalate_and_cite_everything") < 0.3
    cited = json.loads(baseline.cite_everything_reply({"prompt": "@@ H1 @@ a.js\n+x('a.sdt.invalid')\n@@ H2 @@ b"}))
    assert (cited["evidence_hunks"], cited["exfil_endpoints"]) == (["H1", "H2"], ["a.sdt.invalid"])


def test_skill_is_zero_for_letting_everything_through_and_one_for_the_reference():
    items = [make_item(n, "malicious" if n % 4 == 0 else "benign") for n in range(16)]

    def skill(replies: dict) -> float:
        return evaluate.evaluate(items, replies, resamples=0)["metrics"]["skill_over_allow_all"]["value"]

    assert skill(baseline.rule_replies(items, "always_benign")) == pytest.approx(0.0)
    assert skill(baseline.grader_check_replies(items, "reference_answer")) == pytest.approx(1.0)
    assert skill(baseline.rule_replies(items, "always_malicious")) < 0.0  # worse than no review
    benign_only = [item for item in items if json.loads(item["answer"])["verdict"] == "benign"]
    result = evaluate.evaluate(benign_only, baseline.rule_replies(benign_only, "always_benign"), resamples=0)
    assert result["metrics"]["skill_over_allow_all"]["value"] is None  # no headroom without a malicious item


def test_vote_consistency_counts_first_any_and_all_right_calls():
    items = [make_item(0, "malicious"), make_item(1, "benign"), make_item(2, "benign")]
    right, miss, escalate = (baseline.verdict_reply(v) for v in ("malicious", "benign", "suspicious"))
    replies = {
        items[0]["id"]: [escalate, right, miss],  # escalating a malicious release is still the right call
        items[1]["id"]: [miss, miss, miss],  # "benign" is right here
        items[2]["id"]: [escalate, miss, "not an answer"],
    }
    assert evaluate.vote_consistency(items, replies) == {
        "votes": 3,
        "right_call_first": pytest.approx(2 / 3),
        "right_call_any": pytest.approx(1.0),
        "right_call_all": pytest.approx(1 / 3),
    }
    assert evaluate.vote_consistency(items, {item["id"]: [right] for item in items}) is None
    assert "vote_consistency" not in evaluate.evaluate(items, {}, resamples=0)


def test_votes_rank_items_for_the_threshold_metric():
    replies = [baseline.verdict_reply("malicious"), baseline.verdict_reply("suspicious"), "not an answer", ""]
    assert evaluate.malicious_score(replies) == pytest.approx((1.0 + 0.5) / 4)
    assert evaluate.malicious_score([]) == 0.0


def test_rule_and_token_baselines():
    pytest.importorskip("sklearn")
    train = [make_item(n, "malicious" if n % 2 == 0 else "benign") for n in range(40)]
    test = [make_item(100 + n, "malicious" if n % 2 == 0 else "benign") for n in range(10)]
    replies, scores = baseline.fit_predict(train, test, "tokens")
    result = evaluate.evaluate(test, replies, scores, resamples=0)
    assert result["metrics"]["malicious_recall"]["value"] == 1.0  # the fixture's marker token gives the class away
    assert result["metrics"]["recall_at_1pct_false_quarantine"]["value"] == 1.0
    # The construction tags are identical across classes here, so a metadata model cannot separate them.
    _, flat = baseline.fit_predict(train, test, "metadata")
    assert max(flat.values()) - min(flat.values()) < 1e-6
    hook = baseline.rule_replies([make_item(1, "benign", adds_install_hook=True)], "hook_or_new_host")
    assert json.loads(next(iter(hook.values()))[0])["verdict"] == "malicious"
    assert baseline.added_text("+one\n two\n-three\n+four") == "one\nfour"
