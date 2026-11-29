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
from scriptdiff_triage.reward import score_reply
from scriptdiff_triage.schema import GoldLabel, parse_answer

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
        scored.append(scored_item(item["id"], item["family"], gold.verdict, breakdown, slices, ranking))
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


def evaluate(
    items: Sequence[Mapping],
    replies: Mapping[str, Sequence[str]],
    scores: Mapping[str, float] | None = None,
    resamples: int = BOOTSTRAP_RESAMPLES,
) -> dict:
    """The results document for one system on one split."""
    scored, records = score_replies(items, replies, scores)
    summary = summarise(scored, resamples)
    return {**summary, "split_digest": split_digest(items), "per_item": records}


def load_predictions(path: Path) -> tuple[dict[str, list[str]], dict[str, float]]:
    """Read ``{"id", "reply"}`` or ``{"id", "replies": [...]}`` rows, with an optional ``score`` per row."""
    replies: dict[str, list[str]] = {}
    scores: dict[str, float] = {}
    for row in load_jsonl(path):
        replies[row["id"]] = list(row["replies"]) if "replies" in row else [row["reply"]]
        if row.get("score") is not None:
            scores[row["id"]] = float(row["score"])
    return replies, scores


def _chat(url: str, payload: dict, api_key: str | None, timeout: float, retries: int) -> str:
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
            return body["choices"][0]["message"].get("content") or ""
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
) -> dict[str, list[str]]:
    """Ask an OpenAI-compatible chat endpoint for each item's answer. The first reply is sampled at ``temperature``;
    further votes at ``vote_temperature``. A request that keeps failing leaves an empty reply, scored as unanswered."""
    url = base_url.rstrip("/") + "/chat/completions"
    api_key = os.environ.get(api_key_env)

    def ask(job: tuple[str, str, int]) -> tuple[str, int, str]:
        item_id, prompt, vote = job
        payload = {
            "model": model,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
            "temperature": temperature if vote == 0 else vote_temperature,
            "max_tokens": max_tokens,
        }
        try:
            return item_id, vote, _chat(url, payload, api_key, timeout, retries)
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError):
            return item_id, vote, ""

    jobs = [(item["id"], item["prompt"], vote) for item in items for vote in range(votes)]
    replies: dict[str, list[str]] = {item["id"]: [""] * votes for item in items}
    with ThreadPoolExecutor(concurrency) as pool:
        for item_id, vote, reply in pool.map(ask, jobs):
            replies[item_id][vote] = reply
    return replies
