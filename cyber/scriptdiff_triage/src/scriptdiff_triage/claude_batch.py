"""Claude baselines through Anthropic's Message Batches API: count a split's tokens, submit it, collect the replies.

The batch route costs half the live price and needs no open connection. Every item gets the task's own system
prompt and its prompt, nothing else: no tools, no forced JSON format, no fallback to another model. A refused item
is kept as an empty reply, which the eval scores as unanswered, so a score always belongs to one model.

Needs the ``claude`` extra (the ``anthropic`` package), imported only when a client is built.
"""

import hashlib
import os
from collections import Counter
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from scriptdiff_triage.prompts import SYSTEM_PROMPT

API_URL = "https://api.anthropic.com"
REASONING_LEVELS = ("off", "low", "medium", "high")
# How a model is asked not to reason at all. A model that is not listed cannot switch reasoning off: its floor is
# adaptive thinking at low effort.
THINKING_OFF: dict[str, dict[str, str]] = {
    "claude-sonnet-5-5": {"type": "between_tools"},
    "claude-haiku-5-5": {"type": "disabled"},
}


def build_client(api_key_env: str = "ANTHROPIC_API_KEY", base_url: str = API_URL) -> Any:
    """A client for Anthropic's API. The key is read from the named variable and the URL is set here, so neither a
    stray ``ANTHROPIC_BASE_URL`` nor another credential in the environment decides where the items are sent."""
    import anthropic  # noqa: PLC0415 - optional dependency

    api_key = os.environ.get(api_key_env)
    if not api_key:
        raise SystemExit(f"{api_key_env} is not set")
    return anthropic.Anthropic(api_key=api_key, base_url=base_url, max_retries=5)


def reasoning_params(model: str, reasoning: str) -> dict:
    """The request fields that set how much a model reasons. ``off`` is refused for a model that cannot do it."""
    if reasoning not in REASONING_LEVELS:
        raise ValueError(f"unknown reasoning level {reasoning!r}; choose one of {', '.join(REASONING_LEVELS)}")
    if reasoning != "off":
        return {"thinking": {"type": "adaptive"}, "output_config": {"effort": reasoning}}
    if model not in THINKING_OFF:
        raise ValueError(f"{model} cannot switch reasoning off; its lowest setting is --reasoning low")
    return {"thinking": dict(THINKING_OFF[model]), "output_config": {"effort": "low"}}


def message_params(item: Mapping, model: str, reasoning: str, max_tokens: int) -> dict:
    """One item as a Messages request. No sampling parameters: the current models reject them."""
    return {
        "model": model,
        "max_tokens": max_tokens,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": item["prompt"]}],
        **reasoning_params(model, reasoning),
    }


def count_tokens(client: Any, items: Sequence[Mapping], model: str, concurrency: int = 4) -> dict:
    """The exact input tokens of a split for one model, from the free counting endpoint. Counts differ by model."""

    def count(item: Mapping) -> int:
        return client.messages.count_tokens(
            model=model, system=SYSTEM_PROMPT, messages=[{"role": "user", "content": item["prompt"]}]
        ).input_tokens

    with ThreadPoolExecutor(concurrency) as pool:
        counts = list(pool.map(count, items))
    return {"model": model, "items": len(counts), "input_tokens": sum(counts), "largest_item": max(counts, default=0)}


def submit(client: Any, items: Sequence[Mapping], model: str, reasoning: str, max_tokens: int = 4096) -> dict:
    """Submit one batch for a split and return the record ``collect`` needs. This is the step that spends money."""
    requests = [
        {"custom_id": item["id"], "params": message_params(item, model, reasoning, max_tokens)} for item in items
    ]
    batch = client.messages.batches.create(requests=requests)
    return {
        "batch_id": batch.id,
        "mode": "batch",
        "model": model,
        "reasoning": reasoning,
        **reasoning_params(model, reasoning),
        "max_tokens": max_tokens,
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest(),
        "requests": len(requests),
    }


def collect(client: Any, record: Mapping) -> tuple[dict[str, list[str]], dict] | None:
    """The replies of a finished batch and its run record, or ``None`` while the batch is still processing.

    A reply is the text the model wrote. A refusal, an error and an expired request all leave an empty reply and are
    counted in the record, with the refusals by category."""
    batch = client.messages.batches.retrieve(record["batch_id"])
    if batch.processing_status != "ended":
        return None
    replies: dict[str, list[str]] = {}
    outcomes: Counter[str] = Counter()
    stop_reasons: Counter[str] = Counter()
    refusals: Counter[str] = Counter()
    tokens: Counter[str] = Counter()
    for entry in client.messages.batches.results(record["batch_id"]):
        outcomes[entry.result.type] += 1
        if entry.result.type != "succeeded":
            replies[entry.custom_id] = [""]
            continue
        message = entry.result.message
        stop_reasons[str(message.stop_reason)] += 1
        tokens["prompt_tokens"] += message.usage.input_tokens
        tokens["completion_tokens"] += message.usage.output_tokens
        if message.stop_reason == "refusal":
            category = getattr(message.stop_details, "category", None)
            refusals[str(category or "uncategorised")] += 1
            replies[entry.custom_id] = [""]
            continue
        replies[entry.custom_id] = ["".join(block.text for block in message.content if block.type == "text")]
    run = {
        **record,
        "outcomes": dict(outcomes),
        "stop_reasons": dict(stop_reasons),
        "refusals": dict(refusals),
        "prompt_tokens": tokens["prompt_tokens"],
        "completion_tokens": tokens["completion_tokens"],
    }
    return replies, run
