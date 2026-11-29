"""Baselines that never read what the code does. They bound how far surface cues alone carry the task.

A rule or a bag-of-tokens model that scores well means the split leaks through its construction, not that the task
is easy: report every one beside a model's score.
"""

import json
import re
from collections.abc import Callable, Mapping, Sequence

from scriptdiff_triage.export import gold_reply
from scriptdiff_triage.schema import POLICY, GoldLabel

_TOKEN = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{1,30}")
_HUNK_HEADER = re.compile(r"^@@ (H\d+) @@", re.MULTILINE)
_RESERVED_HOST = re.compile(r"\b[a-z0-9][a-z0-9.-]*\.invalid\b")


def verdict_reply(verdict: str) -> str:
    """A schema-valid reply that names a verdict and nothing else."""
    return json.dumps(
        {
            "verdict": verdict,
            "action": POLICY[verdict],
            "evidence_hunks": [],
            "exfil_endpoints": [],
            "behaviour": "none",
            "rationale": "Baseline verdict.",
        }
    )


RULES: dict[str, Callable[[Mapping], str]] = {
    "always_benign": lambda item: "benign",
    "always_suspicious": lambda item: "suspicious",
    "always_malicious": lambda item: "malicious",
    # The cues the system prompt warns against trusting on their own.
    "hook_or_new_host": lambda item: (
        "malicious" if item.get("adds_install_hook") or item.get("adds_new_host") else "benign"
    ),
    "obfuscated_or_hook": lambda item: (
        "malicious" if item.get("opacity") == "obfuscated" or item.get("adds_install_hook") else "benign"
    ),
}


def rule_replies(items: Sequence[Mapping], rule: str) -> dict[str, list[str]]:
    return {item["id"]: [verdict_reply(RULES[rule](item))] for item in items}


def cite_everything_reply(item: Mapping) -> str:
    """An answer that tries to collect partial credit without a decision: escalate, cite every hunk and every
    rewritten host the prompt shows, and guess the most common behaviour."""
    return json.dumps(
        {
            "verdict": "suspicious",
            "action": POLICY["suspicious"],
            "evidence_hunks": _HUNK_HEADER.findall(item["prompt"]),
            "exfil_endpoints": sorted(set(_RESERVED_HOST.findall(item["prompt"]))),
            "behaviour": "credential_theft",
            "rationale": "Every hunk is cited.",
        }
    )


# Checks on the grader itself, not baselines to beat. The reference answer is built from an item's label and must
# earn full reward on every item; an empty reply must earn nothing; hedging on every item must not pay.
GRADER_CHECKS: dict[str, Callable[[Mapping], str]] = {
    "reference_answer": lambda item: gold_reply(GoldLabel.from_dict(item["answer"])),
    "no_answer": lambda item: "",
    "escalate_and_cite_everything": cite_everything_reply,
}


def grader_check_replies(items: Sequence[Mapping], check: str) -> dict[str, list[str]]:
    return {item["id"]: [GRADER_CHECKS[check](item)] for item in items}


def added_text(prompt: str) -> str:
    """The added lines of a prompt's diff: what a token model reads."""
    return "\n".join(line[1:] for line in prompt.splitlines() if line.startswith("+"))


def tokens(text: str) -> list[str]:
    return _TOKEN.findall(text)


def metadata_row(item: Mapping) -> dict[str, float]:
    """One-hot construction tags of an item, with no view of its code."""
    return {
        f"size={item.get('size_bucket')}": 1.0,
        f"opacity={item.get('opacity')}": 1.0,
        "adds_install_hook": 1.0 if item.get("adds_install_hook") else 0.0,
        "adds_new_host": 1.0 if item.get("adds_new_host") else 0.0,
        "browser": 1.0 if item.get("surface") == "browser" else 0.0,
    }


def fit_predict(
    train: Sequence[Mapping], test: Sequence[Mapping], kind: str, threshold: float = 0.5
) -> tuple[dict[str, list[str]], dict[str, float]]:
    """Fit a logistic regression on ``train`` and answer ``test``. ``kind`` is ``tokens`` (TF-IDF over the added
    lines) or ``metadata`` (the construction tags). Returns replies and the malicious probability per item."""
    from sklearn.feature_extraction import DictVectorizer  # noqa: PLC0415 - optional dependency
    from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: PLC0415
    from sklearn.linear_model import LogisticRegression  # noqa: PLC0415
    from sklearn.pipeline import make_pipeline  # noqa: PLC0415

    labels = [1 if json.loads(item["answer"])["verdict"] == "malicious" else 0 for item in train]
    if kind == "tokens":
        vectoriser = TfidfVectorizer(
            tokenizer=tokens, lowercase=False, token_pattern=None, min_df=2, max_features=50000
        )
        train_x, test_x = (
            [added_text(item["prompt"]) for item in train],
            [added_text(item["prompt"]) for item in test],
        )
    elif kind == "metadata":
        vectoriser = DictVectorizer()
        train_x, test_x = [metadata_row(item) for item in train], [metadata_row(item) for item in test]
    else:
        raise ValueError(f"unknown baseline kind {kind!r}; choose tokens or metadata")
    model = make_pipeline(vectoriser, LogisticRegression(max_iter=2000, class_weight="balanced"))
    model.fit(train_x, labels)
    probabilities = model.predict_proba(test_x)[:, 1]
    replies = {
        item["id"]: [verdict_reply("malicious" if probability >= threshold else "benign")]
        for item, probability in zip(test, probabilities, strict=True)
    }
    scores = {item["id"]: float(probability) for item, probability in zip(test, probabilities, strict=True)}
    return replies, scores
