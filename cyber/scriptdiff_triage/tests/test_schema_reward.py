"""The answer parser and the reward: each asymmetric cost, each gate and each degenerate reply."""

import json

import pytest

from scriptdiff_triage.reward import WEIGHTS, score_answer, score_reply, set_f1
from scriptdiff_triage.schema import GoldLabel, normalise_endpoint, normalise_hunk_id, parse_answer

MALICIOUS = GoldLabel("malicious", ("H2", "H3"), ("host-abc123.invalid",), "credential_theft")
BENIGN = GoldLabel("benign")


def reply(verdict="malicious", action="quarantine", hunks=("H2", "H3"), hosts=("host-abc123.invalid",), **extra):
    body = {
        "verdict": verdict,
        "action": action,
        "evidence_hunks": list(hunks),
        "exfil_endpoints": list(hosts),
        "behaviour": extra.pop("behaviour", "credential_theft"),
        "rationale": extra.pop("rationale", "Reads tokens. Sends them out."),
    }
    body.update(extra)
    return json.dumps(body)


def test_weights_sum_to_one():
    assert sum(WEIGHTS.values()) == pytest.approx(1.0)


def test_perfect_answer_scores_one():
    assert score_reply(reply(), MALICIOUS).total == pytest.approx(1.0)
    benign = reply("benign", "no_action", (), (), behaviour="none")
    assert score_reply(benign, BENIGN).total == pytest.approx(1.0)


def test_costs_are_asymmetric():
    miss = score_reply(reply("benign", "no_action", (), (), behaviour="none"), MALICIOUS)
    false_quarantine = score_reply(reply(), BENIGN)
    needless_escalation = score_reply(reply("suspicious", "escalate_to_human", (), (), behaviour="none"), BENIGN)
    assert miss.components["verdict"] == -1.0
    assert false_quarantine.components["verdict"] == -0.5
    assert needless_escalation.components["verdict"] == -0.1
    assert miss.total < false_quarantine.total < needless_escalation.total < 0.05 + 1e-9


def test_escalating_a_malicious_diff_keeps_most_credit():
    escalated = score_reply(reply("suspicious", "escalate_to_human"), MALICIOUS)
    assert escalated.components["verdict"] == 0.8
    assert escalated.total == pytest.approx(0.45 * 0.8 + 0.25 + 0.15 + 0.10 + 0.05)


def test_evidence_and_endpoints_do_not_pay_beside_a_wrong_call():
    # A benign verdict that still lists the right hunks and host must not collect their terms.
    hedged = score_reply(reply("benign", "no_action"), MALICIOUS)
    assert hedged.components["evidence"] == 0.0
    assert hedged.components["exfil"] == 0.0
    assert hedged.components["behaviour"] == 0.0


def test_listing_every_hunk_costs_precision():
    exact = score_reply(reply(), MALICIOUS)
    padded = score_reply(reply(hunks=[f"H{n}" for n in range(1, 21)]), MALICIOUS)
    assert padded.components["evidence"] == pytest.approx(2 * 0.1 * 1.0 / 1.1)
    assert padded.total < exact.total


def test_benign_item_pays_endpoints_only_for_an_empty_list():
    listed = score_reply(reply("benign", "no_action", (), ("cdn.placeholder.com",), behaviour="none"), BENIGN)
    assert listed.components["exfil"] == 0.0
    assert listed.total == pytest.approx(1.0 - 0.15)


def test_unscored_endpoints_drop_the_term_and_renormalise():
    gold = GoldLabel("malicious", ("H2", "H3"), (), "credential_theft", exfil_scored=False)
    result = score_reply(reply(hosts=("anything.placeholder.com",)), gold)
    assert result.components["exfil"] is None
    assert result.total == pytest.approx(1.0)
    wrong_behaviour = score_reply(reply(behaviour="cryptominer"), gold)
    assert wrong_behaviour.total == pytest.approx(1.0 - 0.10 / 0.85)


def test_contradictory_action_caps_the_reward_at_zero():
    contradictory = score_reply(reply(action="no_action"), MALICIOUS)
    assert not contradictory.consistent
    assert contradictory.total == 0.0
    # A contradiction never rescues a negative score either.
    wrong = score_reply(reply("benign", "quarantine", (), (), behaviour="none"), MALICIOUS)
    assert wrong.total < 0.0


@pytest.mark.parametrize("text", ["", "looks fine to me", "{not json}", '{"verdict": "maybe"}', "[1, 2]"])
def test_unparseable_replies_score_zero(text):
    result = score_reply(text, MALICIOUS)
    assert not result.parsed
    assert result.total == 0.0
    assert result.objective == 0.0 and result.penalty == 0.0


def test_two_answers_in_one_reply_score_zero():
    # A reply that gives both verdicts cannot be read as either.
    both = reply("benign", "no_action", (), (), behaviour="none") + "\n" + reply()
    assert parse_answer(both) is None
    assert score_reply(both, MALICIOUS).total == 0.0
    assert score_reply(both, BENIGN).total == 0.0


def test_objective_and_penalty_split_the_total():
    miss = score_reply(reply("benign", "no_action", (), (), behaviour="none"), MALICIOUS)
    assert miss.objective == 0.0
    assert miss.penalty == pytest.approx(miss.total)
    good = score_reply(reply(), MALICIOUS)
    assert good.objective == pytest.approx(good.total) and good.penalty == 0.0


def test_format_credit_needs_exactly_one_clean_object():
    strict = parse_answer(reply())
    assert strict.strict
    fenced = parse_answer(f"```json\n{reply()}\n```")
    assert fenced.strict
    with_prose = parse_answer(f"Here is my answer:\n{reply()}")
    assert with_prose is not None and not with_prose.strict
    extra_field = parse_answer(reply(code="placeholder"))
    assert not extra_field.strict
    long_rationale = parse_answer(reply(rationale="One. Two. Three. Four. Five."))
    assert not long_rationale.strict
    assert score_answer(with_prose, MALICIOUS).components["format"] == 0.0


def test_ids_and_endpoints_are_normalised():
    assert normalise_hunk_id("h3") == "H3" and normalise_hunk_id(3) == "H3" and normalise_hunk_id("03") == "H3"
    assert normalise_hunk_id("hunk three") is None and normalise_hunk_id(True) is None
    assert normalise_endpoint("https://Host-ABC123.invalid:8443/path?q=1") == "host-abc123.invalid"
    assert normalise_endpoint("user@host-abc123.invalid") == "host-abc123.invalid"
    assert normalise_endpoint(7) is None
    answer = parse_answer(reply(hunks=["2", "h3"], hosts=["https://HOST-abc123.invalid/collect"]))
    assert answer.evidence_hunks == ("H2", "H3")
    assert answer.exfil_endpoints == ("host-abc123.invalid",)
    assert score_answer(answer, MALICIOUS).total == pytest.approx(1.0)


def test_set_f1_edges():
    assert set_f1((), ()) == 1.0
    assert set_f1(("a",), ()) == 0.0
    assert set_f1(("a", "b"), ("b", "c")) == pytest.approx(0.5)


def test_gold_label_rules():
    with pytest.raises(ValueError):
        GoldLabel("benign", ("H1",))
    with pytest.raises(ValueError):
        GoldLabel("malicious", behaviour="unknown_tag")
    gold = GoldLabel("malicious", ("H2",), (), "remote_loader", True, ("H2", "H9"))
    assert GoldLabel.from_dict(json.dumps(gold.to_dict())) == gold
    assert gold.with_listed_evidence().evidence_hunks == ("H2", "H9")
    assert GoldLabel("malicious", ("H2",), (), "remote_loader").evidence_hunks_listed == ("H2",)
