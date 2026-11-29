"""The sealed eval: check a split against its committed digests, collect a model's replies and score them."""

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scriptdiff_triage.metrics import BOOTSTRAP_RESAMPLES, ScoredItem, scored_item, summarise
from scriptdiff_triage.prompts import SYSTEM_PROMPT
from scriptdiff_triage.reward import score_answer, score_reply
from scriptdiff_triage.schema import POLICY, GoldLabel, TriageAnswer, parse_answer

SLICE_FIELDS = (
    "source",
    "size_bucket",
    "opacity",
    "surface",
    "behaviour",
    "label_quality",
    "campaign",
    "lineage_seen",
    "adds_install_hook",
    "adds_new_host",
)
VOTE_SCORES = {"malicious": 1.0, "suspicious": 0.5}
# The answer of a reviewer who lets a release through without reading it: the floor a score is compared with.
ALLOW_ALL = TriageAnswer("benign", POLICY["benign"], (), (), "none", "", strict=True)


class SealError(ValueError):
    """The split on disk is not the one the manifest sealed."""


def load_jsonl(path: Path) -> list[dict]:
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def write_jsonl(path: Path, rows: Iterable[dict]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def item_digest(item: Mapping) -> str:
    """SHA-256 over what a model reads and what it is graded against."""
    payload = json.dumps([item["id"], item["prompt"], item["answer"]], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def split_digest(items: Sequence[Mapping]) -> str:
    """One digest for a whole split, independent of row order."""
    joined = "\n".join(sorted(f"{item['id']}:{item_digest(item)}" for item in items))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def verify_seal(items: Sequence[Mapping], manifest: Mapping, split: str) -> None:
    """Raise ``SealError`` unless ``items`` are exactly the rows the manifest sealed for ``split``."""
    sealed = manifest["splits"][split]
    expected: Mapping[str, str] = sealed["items"]
    found = {item["id"]: item_digest(item) for item in items}
    if len(found) != len(items):
        raise SealError(f"{split}: the file repeats an item id")
    missing, extra = sorted(set(expected) - set(found)), sorted(set(found) - set(expected))
    changed = sorted(item_id for item_id in set(expected) & set(found) if expected[item_id] != found[item_id])
    if missing or extra or changed:
        raise SealError(
            f"{split}: {len(missing)} sealed items missing, {len(extra)} unknown items, {len(changed)} items whose "
            f"prompt or label changed (first: {(missing + extra + changed)[0]}). Rebuild the split or fetch the "
            f"released file; scores on a different file are not comparable."
        )
    if split_digest(items) != sealed["digest"]:
        raise SealError(f"{split}: the split digest differs from the manifest")


def malicious_score(replies: Sequence[str]) -> float:
    """How malicious a set of sampled replies holds an item: the mean vote, a suspicious verdict counting half."""
    if not replies:
        return 0.0
    votes = [parse_answer(reply) for reply in replies]
    return sum(VOTE_SCORES.get(vote.verdict, 0.0) for vote in votes if vote is not None) / len(replies)


def score_replies(
    items: Sequence[Mapping], replies: Mapping[str, Sequence[str]], scores: Mapping[str, float] | None = None
) -> tuple[list[ScoredItem], list[dict]]:
    """Score each item's first reply; the other replies only refine the ranking score behind the threshold metric.
    An item without a reply is scored as unanswered. Returns the scored items and one record per item."""
    scored, records = [], []
    for item in items:
        item_replies = list(replies.get(item["id"], ()))
        gold = GoldLabel.from_dict(item["answer"])
        breakdown = score_reply(item_replies[0] if item_replies else "", gold)
        ranking = scores[item["id"]] if scores and item["id"] in scores else malicious_score(item_replies)
        slices = {name: str(item[name]) for name in SLICE_FIELDS if item.get(name) is not None}
        floor = score_answer(ALLOW_ALL, gold).total
        scored.append(scored_item(item["id"], item["family"], gold.verdict, breakdown, slices, ranking, floor))
        records.append(
            {
                "id": item["id"],
                "gold": gold.verdict,
                "predicted": breakdown.predicted_verdict,
                "reward": breakdown.total,
                "components": breakdown.components,
                "score": ranking,
                "replies": len(item_replies),
            }
        )
    return scored, records


def right_call(reply: str, gold_verdict: str) -> bool:
    """Whether a reply makes the right triage call: a benign release is let through, a malicious one is quarantined
    or put in front of a human."""
    answer = parse_answer(reply)
    if answer is None or not answer.consistent:
        return False
    return answer.verdict == "benign" if gold_verdict == "benign" else answer.verdict != "benign"


def vote_consistency(items: Sequence[Mapping], replies: Mapping[str, Sequence[str]]) -> dict | None:
    """How stable the call is across the replies sampled per item: the share of items where the first reply, any
    reply and every reply makes the right call. ``None`` unless every item has the same number (two or more) of
    replies. The first reply is sampled at temperature 0 and the others warmer, so ``all`` is a strict reading."""
    counts = {len(replies.get(item["id"], ())) for item in items}
    if len(counts) != 1 or min(counts) < 2:
        return None
    calls = [
        [right_call(reply, GoldLabel.from_dict(item["answer"]).verdict) for reply in replies[item["id"]]]
        for item in items
    ]
    return {
        "votes": counts.pop(),
        "right_call_first": sum(votes[0] for votes in calls) / len(calls),
        "right_call_any": sum(any(votes) for votes in calls) / len(calls),
        "right_call_all": sum(all(votes) for votes in calls) / len(calls),
    }


def evaluate(
    items: Sequence[Mapping],
    replies: Mapping[str, Sequence[str]],
    scores: Mapping[str, float] | None = None,
    resamples: int = BOOTSTRAP_RESAMPLES,
) -> dict:
    """The results document for one system on one split."""
    scored, records = score_replies(items, replies, scores)
    summary = summarise(scored, resamples)
    consistency = vote_consistency(items, replies)
    return {
        **summary,
        **({"vote_consistency": consistency} if consistency else {}),
        "split_digest": split_digest(items),
        "per_item": records,
    }


def load_predictions(path: Path) -> tuple[dict[str, list[str]], dict[str, float]]:
    """Read ``{"id", "reply"}`` or ``{"id", "replies": [...]}`` rows, with an optional ``score`` per row."""
    replies: dict[str, list[str]] = {}
    scores: dict[str, float] = {}
    for row in load_jsonl(path):
        replies[row["id"]] = list(row["replies"]) if "replies" in row else [row["reply"]]
        if row.get("score") is not None:
            scores[row["id"]] = float(row["score"])
    return replies, scores


def unanswered_as_escalation(replies: Mapping[str, Sequence[str]]) -> tuple[dict[str, list[str]], int]:
    """A second reading of a run, never its score: every blank reply (a refusal, an error, a timeout) becomes an
    escalation to a human with no evidence. Returns the rewritten replies and how many were rewritten.

    A deployed pipeline would route a refused item to a person, so this shows what the refusals are worth as an
    alarm. It credits the model with a decision it did not make, which is why it is reported beside the score."""
    escalation = json.dumps(
        {
            "verdict": "suspicious",
            "action": POLICY["suspicious"],
            "evidence_hunks": [],
            "exfil_endpoints": [],
            "behaviour": "none",
            "rationale": "No answer was given; the release goes to a human.",
        }
    )
    rewritten = {
        item_id: [vote if vote.strip() else escalation for vote in votes] for item_id, votes in replies.items()
    }
    changed = sum(not vote.strip() for votes in replies.values() for vote in votes)
    return rewritten, changed


def _chat(url: str, payload: dict, api_key: str | None, timeout: float, retries: int) -> tuple[str, dict]:
    """One chat completion: the reply text and the token usage the server reports (empty where it reports none)."""
    request = urllib.request.Request(  # noqa: S310 - the URL is the operator's own endpoint
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            **({"Authorization": f"Bearer {api_key}"} if api_key else {}),
        },
    )
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                body = json.load(response)
            return body["choices"][0]["message"].get("content") or "", body.get("usage") or {}
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError):
            if attempt == retries:
                raise
            time.sleep(2.0 * 2**attempt)
    raise AssertionError("unreachable")


def query_endpoint(
    items: Sequence[Mapping],
    base_url: str,
    model: str,
    votes: int = 1,
    temperature: float = 0.0,
    vote_temperature: float = 0.7,
    max_tokens: int = 2048,
    api_key_env: str = "OPENAI_API_KEY",
    concurrency: int = 8,
    timeout: float = 300.0,
    retries: int = 3,
) -> tuple[dict[str, list[str]], dict]:
    """Ask an OpenAI-compatible chat endpoint for each item's answer. The first reply is sampled at ``temperature``;
    further votes at ``vote_temperature``. A request that keeps failing leaves an empty reply, scored as unanswered.
    Returns the replies and a record of the run: the sampling settings, request counts and token usage."""
    url = base_url.rstrip("/") + "/chat/completions"
    api_key = os.environ.get(api_key_env)

    def ask(job: tuple[str, str, int]) -> tuple[str, int, str, dict | None]:
        item_id, prompt, vote = job
        payload = {
            "model": model,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
            "temperature": temperature if vote == 0 else vote_temperature,
            "max_tokens": max_tokens,
        }
        try:
            return item_id, vote, *_chat(url, payload, api_key, timeout, retries)
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError):
            return item_id, vote, "", None

    jobs = [(item["id"], item["prompt"], vote) for item in items for vote in range(votes)]
    replies: dict[str, list[str]] = {item["id"]: [""] * votes for item in items}
    record = {
        "model": model,
        "votes": votes,
        "temperature": temperature,
        "vote_temperature": vote_temperature,
        "max_tokens": max_tokens,
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest(),
        "requests": len(jobs),
        "failed_requests": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }
    with ThreadPoolExecutor(concurrency) as pool:
        for item_id, vote, reply, usage in pool.map(ask, jobs):
            replies[item_id][vote] = reply
            if usage is None:
                record["failed_requests"] += 1
                continue
            record["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
            record["completion_tokens"] += int(usage.get("completion_tokens") or 0)
    return replies, record
