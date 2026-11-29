"""The Halo environment of the triage task: one release diff per episode, graded by the programmatic reward.

Importing this module needs Halo and registers ``scriptdiff_triage`` with it; the rest of the package needs neither.
"""

import gzip
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from halo.environments.episodes.episode_keys import (
    ANSWER_KEY,
    COMPLETED_KEY,
    CONTEXT_KEY,
    EPISODE_SLICES_KEY,
    SOLVE_RATE_KEY,
)
from halo.environments.episodes.episode_scoring import EpisodeGrade
from halo.environments.episodes.messages import Trajectory
from halo.environments.protocols.native_tool_use import NativeToolUseEnvironment
from halo.environments.registry import register_environment
from halo.environments.tools.definitions import (
    NativeTool,
    NativeToolRegistry,
    ToolArgumentError,
    ToolParameter,
)

from scriptdiff_triage.prompts import SYSTEM_PROMPT
from scriptdiff_triage.reward import score_reply
from scriptdiff_triage.schema import GoldLabel

ENVIRONMENT_TYPE = "scriptdiff_triage"
# The dataset columns an episode needs beside ``prompt`` and ``answer``; name them under ``context_fields``.
ITEM_ID_FIELD = "item_id"
SLICE_FIELDS = ("source", "size_bucket", "opacity", "surface")

VIEW_HUNK_TOOL = "view_hunk"
VIEW_HUNK_LINES = 60
VIEW_HUNK_CALLS = 3
# A triage that scores at least this much named the right verdict and most of its evidence.
SOLVED_REWARD = 0.8

TOOL_PROMPT = (
    f'\n\nSome hunks are only listed as "[not shown]". You may call {VIEW_HUNK_TOOL} to read one, up to '
    f"{VIEW_HUNK_CALLS} times, before you answer."
)

_ITEM_ID = re.compile(r"^sdt-[0-9a-f]{12}$")
# The label is a private stamp, which Halo drops once the episode is graded; the outcome is what metrics read after.
_GOLD_KEY = "_triage_gold"
OUTCOME_KEY = "triage_outcome"


@lru_cache(maxsize=256)
def _load_hunks(store: str, item_id: str) -> dict[str, dict[str, Any]]:
    with gzip.open(Path(store) / f"{item_id}.json.gz", "rt", encoding="utf-8") as handle:
        return json.load(handle)


def read_hunk_lines(store: str, item_id: str, hunk_id: str, start: int = 1) -> str:
    """Up to ``VIEW_HUNK_LINES`` lines of one stored hunk from line ``start``. Raises ``ToolArgumentError`` on a hunk
    the item does not list or a start past its end."""
    if not _ITEM_ID.match(item_id):
        raise ToolArgumentError(f"no stored hunks for item {item_id!r}")
    try:
        hunks = _load_hunks(store, item_id)
    except FileNotFoundError:
        raise ToolArgumentError(f"no stored hunks for item {item_id!r}") from None
    hunk = hunks.get(hunk_id.strip().upper())
    if hunk is None:
        raise ToolArgumentError(f"{hunk_id!r} is not a hunk of this diff; its hunks are {', '.join(hunks) or 'none'}")
    stored = hunk["lines"]
    if not 1 <= start <= len(stored):
        raise ToolArgumentError(f"start must be between 1 and {len(stored)} for {hunk_id}")
    window = stored[start - 1 : start - 1 + VIEW_HUNK_LINES]
    header = f"{hunk_id.strip().upper()} {hunk['path']}: lines {start}-{start + len(window) - 1} of {hunk['total']}"
    return "\n".join([header, *window])


class ScriptDiffTriageEnvironment(NativeToolUseEnvironment):
    """Triage one release diff. The reward is ``reward.score_reply`` against the row's gold label: its non-negative
    part is the objective and its negative part (a miss, a false quarantine, a needless escalation) is the
    ``triage_penalty`` shaping term, so ``reward/objective + reward/triage_penalty`` is the task reward.

    ``hunk_store`` (a directory written by ``scriptdiff collect-*``) turns on the ``view_hunk`` tool; without it the
    episode is a single answer turn.
    """

    SHAPING_COMPONENTS = ("triage_penalty",)
    # One answer turn, plus the tool calls and a recovery from a cut-off turn.
    DEFAULT_MAX_TURNS = 5
    # Reading a hunk is free: only the triage is paid, so opening hunks cannot be farmed.
    DEFAULT_TOOL_SUCCESS_REWARD = 0.0
    DEFAULT_TOOL_ERROR_PENALTY = 0.0
    requires_answer = True

    def __init__(self, hunk_store: str | None = None, system_prompt: str | None = None, **kwargs):
        registry = NativeToolRegistry()
        self.hunk_store = hunk_store
        if hunk_store is not None:
            if not Path(hunk_store).is_dir():
                raise ValueError(
                    f"hunk_store={hunk_store!r} is not a directory. Build it with `scriptdiff collect-hijacks` and "
                    f"`scriptdiff collect-benign`, or drop hunk_store to run without the {VIEW_HUNK_TOOL} tool."
                )
            registry.register(
                NativeTool(
                    name=VIEW_HUNK_TOOL,
                    description=f"Read up to {VIEW_HUNK_LINES} lines of one hunk of the diff under review.",
                    parameters=[
                        ToolParameter("hunk_id", "string", 'The hunk to read, for example "H7".'),
                        ToolParameter("start", "integer", "First line to read, from 1.", required=False),
                    ],
                    handler=self._view_hunk,
                )
            )
            kwargs.setdefault("tool_budgets", {VIEW_HUNK_TOOL: VIEW_HUNK_CALLS})
        prompt = system_prompt or (SYSTEM_PROMPT + (TOOL_PROMPT if hunk_store is not None else ""))
        super().__init__(tool_registry=registry, system_prompt=prompt, **kwargs)

    def rollout_metrics(self, trajectory: Trajectory) -> dict[str, float]:
        metrics = super().rollout_metrics(trajectory)
        outcome = trajectory.info.get(OUTCOME_KEY)
        if outcome is None:
            return metrics
        gold, predicted = outcome["gold_verdict"], outcome["predicted_verdict"]
        metrics[SOLVE_RATE_KEY] = 1.0 if outcome["total"] >= SOLVED_REWARD else 0.0
        metrics["outcome/verdict_correct"] = 1.0 if predicted == gold else 0.0
        metrics["outcome/answer_parsed"] = 1.0 if outcome["parsed"] else 0.0
        if gold == "malicious":
            metrics["outcome/malicious_missed"] = 1.0 if predicted == "benign" else 0.0
        if gold == "benign":
            metrics["outcome/false_quarantine"] = 1.0 if predicted == "malicious" else 0.0
        for name, value in outcome["components"].items():
            if value is not None:
                metrics[f"outcome/term_{name}"] = float(value)
        return metrics

    def _reset_single(self, prompt: str | list[dict[str, str]], context: dict[str, Any] | None = None) -> Trajectory:
        trajectory = super()._reset_single(prompt, context)
        context = context or {}
        answer = context.get(ANSWER_KEY)
        if answer is None:
            raise ValueError(
                f"{ENVIRONMENT_TYPE} grades against the row's gold label: every row needs an '{ANSWER_KEY}' column "
                f"holding the label JSON that `scriptdiff export --format halo` writes."
            )
        gold = GoldLabel.from_dict(answer)
        trajectory.info[_GOLD_KEY] = gold.with_listed_evidence() if self.hunk_store is not None else gold
        slices = {name: str(context[name]) for name in SLICE_FIELDS if context.get(name) is not None}
        slices["gold_verdict"] = gold.verdict
        trajectory.info[EPISODE_SLICES_KEY] = slices
        return trajectory

    def _scoring_reference(self, trajectory: Trajectory) -> Any:
        return trajectory.info[_GOLD_KEY].to_dict()

    def _grade_episode(self, trajectory: Trajectory, context: dict[str, Any] | None = None) -> EpisodeGrade:
        gold: GoldLabel = trajectory.info[_GOLD_KEY]
        reply = trajectory.info.get("final_response", "") if trajectory.info.get(COMPLETED_KEY) else ""
        breakdown = score_reply(reply, gold)
        trajectory.info[OUTCOME_KEY] = {
            "gold_verdict": gold.verdict,
            "predicted_verdict": breakdown.predicted_verdict,
            "parsed": breakdown.parsed,
            "total": breakdown.total,
            "components": dict(breakdown.components),
        }
        return EpisodeGrade(breakdown.objective, {"triage_penalty": breakdown.penalty})

    def _view_hunk(self, hunk_id: str, start: int = 1) -> str:
        trajectory = self.active_trajectory()
        context = (trajectory.info.get(CONTEXT_KEY) if trajectory is not None else None) or {}
        item_id = context.get(ITEM_ID_FIELD)
        if not item_id:
            raise ToolArgumentError(f"this diff has no stored hunks (the row has no '{ITEM_ID_FIELD}' column)")
        try:
            first_line = int(start)
        except (TypeError, ValueError):
            raise ToolArgumentError(f"{VIEW_HUNK_TOOL}: start must be a line number, got {start!r}") from None
        return read_hunk_lines(self.hunk_store, str(item_id), str(hunk_id), first_line)


def register_scriptdiff_triage() -> None:
    """Add ``scriptdiff_triage`` to Halo's environment registry of this process."""
    register_environment(ENVIRONMENT_TYPE, lambda config: ScriptDiffTriageEnvironment(**config), override=True)


# Importing the module registers the type, so one import line in Halo's registry reaches every rollout actor.
register_scriptdiff_triage()
