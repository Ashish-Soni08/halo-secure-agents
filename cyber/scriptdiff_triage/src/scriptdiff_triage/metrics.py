"""Evaluation metrics over scored answers: verdict quality, rates at the operating point, slices and bootstrap CIs."""

import random
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from scriptdiff_triage.reward import RewardBreakdown
from scriptdiff_triage.schema import VERDICTS

BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_SEED = 20261129
# The verdict a missing or unparseable answer stands for in class metrics: it matches no gold class.
NO_VERDICT = "none"


@dataclass(frozen=True)
class ScoredItem:
    """One item's outcome. ``score`` orders items by how malicious the system holds them (higher = more)."""

    item_id: str
    group: str  # the unit resampled by the bootstrap: a package family
    gold: str
    predicted: str
    reward: float
    components: dict[str, float | None]
    score: float
    slices: dict[str, str]
    allow_reward: float = 0.0  # what answering benign with no action earns on this item


def scored_item(
    item_id: str,
    group: str,
    gold: str,
    breakdown: RewardBreakdown,
    slices: dict[str, str],
    score: float | None = None,
    allow_reward: float = 0.0,
) -> ScoredItem:
    predicted = breakdown.predicted_verdict or NO_VERDICT
    if score is None:
        score = {"malicious": 1.0, "suspicious": 0.5}.get(predicted, 0.0)
    return ScoredItem(
        item_id, group, gold, predicted, breakdown.total, dict(breakdown.components), score, slices, allow_reward
    )


def macro_f1(items: Sequence[ScoredItem]) -> float:
    """Mean F1 over the verdict classes the gold labels hold; a class predicted but never gold only costs precision."""
    scores = []
    for verdict in VERDICTS:
        gold = sum(1 for item in items if item.gold == verdict)
        if gold == 0:
            continue
        predicted = sum(1 for item in items if item.predicted == verdict)
        hit = sum(1 for item in items if item.gold == verdict and item.predicted == verdict)
        scores.append(0.0 if hit == 0 else 2 * hit / (gold + predicted))
    return sum(scores) / len(scores) if scores else 0.0


def _rate(items: Sequence[ScoredItem], gold: str, predicted: tuple[str, ...]) -> float | None:
    pool = [item for item in items if item.gold == gold]
    if not pool:
        return None
    return sum(1 for item in pool if item.predicted in predicted) / len(pool)


def recall_at_false_quarantine_rate(items: Sequence[ScoredItem], max_rate: float = 0.01) -> float | None:
    """The highest share of malicious items flagged by a score threshold that flags at most ``max_rate`` of the
    benign ones. ``None`` without both classes. With one answer per item the score has three levels, so this is 0
    unless the answers themselves already hold the false-quarantine rate under ``max_rate``."""
    benign = sorted((item.score for item in items if item.gold == "benign"), reverse=True)
    malicious = [item.score for item in items if item.gold == "malicious"]
    if not benign or not malicious:
        return None
    best = 0.0
    for threshold in sorted({item.score for item in items}, reverse=True):
        false_rate = sum(1 for score in benign if score >= threshold) / len(benign)
        if false_rate > max_rate:
            break
        best = sum(1 for score in malicious if score >= threshold) / len(malicious)
    return best


def _mean_component(items: Sequence[ScoredItem], name: str, gold: str | None = None) -> float | None:
    values = [
        item.components[name]
        for item in items
        if item.components.get(name) is not None and (gold is None or item.gold == gold)
    ]
    return sum(values) / len(values) if values else None


def skill_over_allow_all(items: Sequence[ScoredItem]) -> float | None:
    """Mean reward rescaled so that a reviewer who lets every release through scores 0 and a perfect one scores 1.
    Most releases are benign, so letting everything through earns a high mean reward while catching nothing; this is
    the share of the remaining headroom a system takes. Negative means worse than no review. ``None`` where letting
    everything through is already perfect (no malicious item)."""
    if not items:
        return None
    floor = sum(item.allow_reward for item in items) / len(items)
    if floor >= 1.0:
        return None
    return (sum(item.reward for item in items) / len(items) - floor) / (1.0 - floor)


METRICS: dict[str, Callable[[Sequence[ScoredItem]], float | None]] = {
    "macro_f1": macro_f1,
    "mean_reward": lambda items: sum(item.reward for item in items) / len(items) if items else None,
    "skill_over_allow_all": skill_over_allow_all,
    "malicious_recall": lambda items: _rate(items, "malicious", ("malicious",)),
    "malicious_caught": lambda items: _rate(items, "malicious", ("malicious", "suspicious")),
    "false_quarantine_rate": lambda items: _rate(items, "benign", ("malicious",)),
    "false_escalation_rate": lambda items: _rate(items, "benign", ("suspicious",)),
    "recall_at_1pct_false_quarantine": recall_at_false_quarantine_rate,
    "evidence_f1_malicious": lambda items: _mean_component(items, "evidence", "malicious"),
    "exfil_f1_malicious": lambda items: _mean_component(items, "exfil", "malicious"),
    "behaviour_accuracy_malicious": lambda items: _mean_component(items, "behaviour", "malicious"),
    "format_valid_rate": lambda items: _mean_component(items, "format"),
    "answer_parsed_rate": lambda items: (
        sum(1 for item in items if item.predicted != NO_VERDICT) / len(items) if items else None
    ),
}


def bootstrap_interval(
    items: Sequence[ScoredItem],
    statistic: Callable[[Sequence[ScoredItem]], float | None],
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
    level: float = 0.95,
) -> tuple[float, float] | None:
    """A percentile interval from resampling whole groups (package families), since a family's items are not
    independent. ``None`` when the statistic is undefined on the data or on most resamples."""
    by_group: dict[str, list[ScoredItem]] = defaultdict(list)
    for item in items:
        by_group[item.group].append(item)
    groups = sorted(by_group)
    if len(groups) < 2 or statistic(items) is None:
        return None
    rng = random.Random(seed)
    values = []
    for _ in range(resamples):
        sample: list[ScoredItem] = []
        for _ in groups:
            sample.extend(by_group[groups[rng.randrange(len(groups))]])
        value = statistic(sample)
        if value is not None:
            values.append(value)
    if len(values) < resamples // 2:
        return None
    values.sort()
    tail = (1 - level) / 2
    return values[int(tail * (len(values) - 1))], values[int((1 - tail) * (len(values) - 1))]


def summarise(items: Sequence[ScoredItem], resamples: int = BOOTSTRAP_RESAMPLES) -> dict:
    """Every metric with its interval, then the headline metrics per slice value."""
    summary: dict = {"items": len(items), "metrics": {}, "slices": {}}
    for name, statistic in METRICS.items():
        value = statistic(items)
        entry: dict = {"value": value}
        interval = bootstrap_interval(items, statistic, resamples) if value is not None and resamples else None
        if interval:
            entry["ci95"] = list(interval)
        summary["metrics"][name] = entry
    slice_names = sorted({name for item in items for name in item.slices})
    for slice_name in slice_names:
        values: dict[str, list[ScoredItem]] = defaultdict(list)
        for item in items:
            if slice_name in item.slices:
                values[item.slices[slice_name]].append(item)
        summary["slices"][slice_name] = {
            value: {
                "items": len(pool),
                "accuracy": sum(1 for item in pool if item.predicted == item.gold) / len(pool),
                "mean_reward": sum(item.reward for item in pool) / len(pool),
            }
            for value, pool in sorted(values.items())
        }
    return summary
