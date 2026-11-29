"""The programmatic reward: every term is computed from an item's construction-time label, with no judge model.

``R = 0.45 r_verdict + 0.25 r_evidence + 0.15 r_exfil + 0.10 r_behaviour + 0.05 r_format``, in ``[-0.45, 1]``.
"""

from dataclasses import dataclass

from scriptdiff_triage.schema import GoldLabel, TriageAnswer, parse_answer

WEIGHTS = {"verdict": 0.45, "evidence": 0.25, "exfil": 0.15, "behaviour": 0.10, "format": 0.05}

# VERDICT_SCORES[gold][predicted]. A missed malicious diff costs the most, a false quarantine half of it, a needless
# escalation a tenth; escalating a malicious diff still puts a human on it, so it keeps most of the credit.
VERDICT_SCORES = {
    "benign": {"benign": 1.0, "suspicious": -0.1, "malicious": -0.5},
    "suspicious": {"benign": -0.5, "suspicious": 1.0, "malicious": 0.0},
    "malicious": {"benign": -1.0, "suspicious": 0.8, "malicious": 1.0},
}


@dataclass(frozen=True)
class RewardBreakdown:
    """``total`` is the reward; ``components`` are the unweighted terms (``None`` where a term was not scored)."""

    total: float
    components: dict[str, float | None]
    parsed: bool
    consistent: bool
    predicted_verdict: str | None

    @property
    def objective(self) -> float:
        """The non-negative part, a task grade in ``[0, 1]``."""
        return max(self.total, 0.0)

    @property
    def penalty(self) -> float:
        """The non-positive part: what a miss, a false quarantine or a needless escalation costs."""
        return min(self.total, 0.0)


def set_f1(predicted: tuple[str, ...], gold: tuple[str, ...]) -> float:
    """F1 between two sets; two empty sets agree fully."""
    predicted_set, gold_set = set(predicted), set(gold)
    if not predicted_set and not gold_set:
        return 1.0
    overlap = len(predicted_set & gold_set)
    if overlap == 0:
        return 0.0
    precision, recall = overlap / len(predicted_set), overlap / len(gold_set)
    return 2 * precision * recall / (precision + recall)


def score_answer(answer: TriageAnswer | None, gold: GoldLabel) -> RewardBreakdown:
    """Score a parsed answer against an item's gold label.

    - An unparseable reply scores 0 on every term.
    - Evidence, endpoints and behaviour earn credit only when the answer agrees with the label on whether the diff
      is benign at all, so an answer cannot collect them beside a wrong call.
    - On a benign item the endpoint term pays only for an empty list, so listing every URL in a diff never pays.
    - An item without an endpoint label (``exfil_scored`` false) drops the term and renormalises the other weights.
    - An action that contradicts the verdict caps the total at 0.
    """
    if answer is None:
        return RewardBreakdown(
            total=0.0,
            components={name: 0.0 for name in WEIGHTS},
            parsed=False,
            consistent=False,
            predicted_verdict=None,
        )

    same_polarity = (answer.verdict == "benign") == (gold.verdict == "benign")
    components: dict[str, float | None] = {
        "verdict": VERDICT_SCORES[gold.verdict][answer.verdict],
        "evidence": set_f1(answer.evidence_hunks, gold.evidence_hunks) if same_polarity else 0.0,
        "exfil": None,
        "behaviour": (1.0 if answer.behaviour == gold.behaviour else 0.0) if same_polarity else 0.0,
        "format": 1.0 if answer.strict else 0.0,
    }
    if gold.exfil_scored:
        components["exfil"] = set_f1(answer.exfil_endpoints, gold.exfil_endpoints) if same_polarity else 0.0

    scored = {name: value for name, value in components.items() if value is not None}
    weight_sum = sum(WEIGHTS[name] for name in scored)
    total = sum(WEIGHTS[name] * value for name, value in scored.items()) / weight_sum
    if not answer.consistent:
        total = min(total, 0.0)
    return RewardBreakdown(
        total=total,
        components=components,
        parsed=True,
        consistent=answer.consistent,
        predicted_verdict=answer.verdict,
    )


def score_reply(reply: str, gold: GoldLabel) -> RewardBreakdown:
    return score_answer(parse_answer(reply), gold)
