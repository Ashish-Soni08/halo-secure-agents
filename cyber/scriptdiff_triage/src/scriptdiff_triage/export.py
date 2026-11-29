"""Training-side views of a split: rows for Halo's environment trainer, SFT conversations and DPO pairs.

Targets are built from labels alone. A rationale is a fixed sentence per behaviour tag, never code.
"""

import hashlib
import json
from collections.abc import Mapping, Sequence

from scriptdiff_triage.prompts import SYSTEM_PROMPT
from scriptdiff_triage.schema import POLICY, GoldLabel

# The columns `ScriptDiffTriageEnvironment` reads beside prompt and answer (its `context_fields`).
HALO_CONTEXT_FIELDS = ("item_id", "source", "size_bucket", "opacity", "surface")

RATIONALES = {
    "card_skimmer": "The change adds code that reads payment form fields and sends them to a host this release introduced.",
    "credential_theft": "The change adds code that collects tokens, keys or environment secrets and sends them out.",
    "wallet_swap": "The change adds code that rewrites cryptocurrency addresses or transactions in transit.",
    "cryptominer": "The change adds code that mines cryptocurrency on the installing machine.",
    "fingerprinting": "The change adds code that profiles the host or browser and reports it to a new host.",
    "remote_loader": "The change adds code or a dependency that fetches a further stage from a remote host and runs it.",
    "install_hook": "The change adds an install-time script that runs code whose effect the diff does not show.",
    "none": "The change is ordinary maintenance and adds no code that sends data out or runs hidden steps.",
}


def gold_reply(gold: GoldLabel) -> str:
    """The answer a perfect reviewer gives for an item, in the task's schema."""
    rationale = RATIONALES[gold.behaviour]
    if gold.verdict == "malicious" and gold.evidence_hunks:
        rationale += f" The harmful code is in {', '.join(gold.evidence_hunks)}."
    return json.dumps(
        {
            "verdict": gold.verdict,
            "action": gold.action,
            "evidence_hunks": list(gold.evidence_hunks),
            "exfil_endpoints": list(gold.exfil_endpoints),
            "behaviour": gold.behaviour,
            "rationale": rationale,
        }
    )


def wrong_reply(gold: GoldLabel, item_id: str) -> str:
    """A well-formed answer with the costly mistake for the item's class: a miss for a malicious diff, a false
    quarantine (or, for one item in three, a needless escalation) for a benign one."""
    if gold.verdict == "malicious":
        return gold_reply(GoldLabel("benign"))
    verdict = "suspicious" if int(hashlib.sha256(item_id.encode()).hexdigest(), 16) % 3 == 0 else "malicious"
    return json.dumps(
        {
            "verdict": verdict,
            "action": POLICY[verdict],
            "evidence_hunks": ["H1"],
            "exfil_endpoints": [],
            "behaviour": "remote_loader",
            "rationale": "The change adds code whose purpose is unclear.",
        }
    )


def halo_row(item: Mapping) -> dict:
    """One row of the dataset Halo's environment trainer and eval script read."""
    return {
        "prompt": item["prompt"],
        "answer": item["answer"],
        "item_id": item["id"],
        **{name: item.get(name) or "" for name in HALO_CONTEXT_FIELDS if name != "item_id"},
    }


def sft_row(item: Mapping) -> dict:
    gold = GoldLabel.from_dict(item["answer"])
    return {
        "id": item["id"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": item["prompt"]},
            {"role": "assistant", "content": gold_reply(gold)},
        ],
    }


def dpo_row(item: Mapping) -> dict:
    gold = GoldLabel.from_dict(item["answer"])
    return {
        "id": item["id"],
        "prompt": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": item["prompt"]}],
        "chosen": gold_reply(gold),
        "rejected": wrong_reply(gold, item["id"]),
    }


FORMATS = {"halo": halo_row, "sft": sft_row, "dpo": dpo_row}


def export_rows(items: Sequence[Mapping], view: str) -> list[dict]:
    if view not in FORMATS:
        raise ValueError(f"unknown export format {view!r}; choose one of {sorted(FORMATS)}")
    return [FORMATS[view](item) for item in items]
