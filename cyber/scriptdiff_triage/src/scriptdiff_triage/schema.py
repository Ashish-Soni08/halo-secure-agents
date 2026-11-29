"""The answer schema of the triage task: the label spaces, the policy table and the parser for a model's reply."""

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any

VERDICTS = ("benign", "suspicious", "malicious")
ACTIONS = ("no_action", "escalate_to_human", "quarantine")
# The fixed policy table: an answer whose action differs from its verdict's row contradicts itself.
POLICY = {"benign": "no_action", "suspicious": "escalate_to_human", "malicious": "quarantine"}
BEHAVIOURS = (
    "card_skimmer",
    "credential_theft",
    "wallet_swap",
    "remote_loader",
    "cryptominer",
    "install_hook",
    "fingerprinting",
    "none",
)
ANSWER_KEYS = ("verdict", "action", "evidence_hunks", "exfil_endpoints", "behaviour", "rationale")

# A reply longer than this is over budget whatever it holds: the six fields fit in a fraction of it.
MAX_ANSWER_CHARS = 4000
MAX_RATIONALE_SENTENCES = 4
MAX_LIST_ITEMS = 64

_FENCE = re.compile(r"^```(?:json)?\s*\n(.*)\n```$", re.DOTALL)
_HUNK_ID = re.compile(r"^[Hh]?(\d{1,5})$")
_SENTENCE_END = re.compile(r"[.!?](?:\s|$)")
_HOST_IN_ENDPOINT = re.compile(r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^@/\s]*@)?(\[[0-9a-f:]+\]|[^/:?#\s]+)", re.IGNORECASE)


@dataclass(frozen=True)
class GoldLabel:
    """What an item's answer is graded against. ``exfil_scored`` is false where no endpoint label exists.

    ``evidence_hunks`` are the harmful hunks whose body the prompt shows. ``evidence_hunks_listed`` adds the ones
    the prompt only lists as a stub, which a model can read through the ``view_hunk`` tool.
    """

    verdict: str
    evidence_hunks: tuple[str, ...] = ()
    exfil_endpoints: tuple[str, ...] = ()
    behaviour: str = "none"
    exfil_scored: bool = True
    evidence_hunks_listed: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"gold verdict {self.verdict!r} is not one of {VERDICTS}")
        if self.behaviour not in BEHAVIOURS:
            raise ValueError(f"gold behaviour {self.behaviour!r} is not one of {BEHAVIOURS}")
        if self.verdict == "benign" and (self.evidence_hunks or self.exfil_endpoints or self.behaviour != "none"):
            raise ValueError("a benign gold label carries no evidence, no endpoints and behaviour 'none'")
        if not self.evidence_hunks_listed:
            object.__setattr__(self, "evidence_hunks_listed", self.evidence_hunks)

    @property
    def action(self) -> str:
        return POLICY[self.verdict]

    def with_listed_evidence(self) -> "GoldLabel":
        """The label for a model that can open stubbed hunks: every listed harmful hunk counts as evidence."""
        return replace(self, evidence_hunks=self.evidence_hunks_listed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "action": self.action,
            "evidence_hunks": list(self.evidence_hunks),
            "evidence_hunks_listed": list(self.evidence_hunks_listed),
            "exfil_endpoints": list(self.exfil_endpoints),
            "exfil_scored": self.exfil_scored,
            "behaviour": self.behaviour,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | str) -> "GoldLabel":
        if isinstance(data, str):
            data = json.loads(data)
        return cls(
            verdict=data["verdict"],
            evidence_hunks=tuple(data.get("evidence_hunks", ())),
            exfil_endpoints=tuple(data.get("exfil_endpoints", ())),
            behaviour=data.get("behaviour", "none"),
            exfil_scored=bool(data.get("exfil_scored", True)),
            evidence_hunks_listed=tuple(data.get("evidence_hunks_listed", ())),
        )


@dataclass(frozen=True)
class TriageAnswer:
    """A parsed reply. ``strict`` is true only when the reply was exactly one schema-valid JSON object in budget."""

    verdict: str
    action: str
    evidence_hunks: tuple[str, ...]
    exfil_endpoints: tuple[str, ...]
    behaviour: str
    rationale: str
    strict: bool
    problems: tuple[str, ...] = field(default=())

    @property
    def consistent(self) -> bool:
        return POLICY.get(self.verdict) == self.action


def normalise_hunk_id(value: Any) -> str | None:
    """``"H3"``, ``"h3"``, ``"3"`` and ``3`` all name hunk ``H3``; anything else is no hunk id."""
    if isinstance(value, bool):
        return None
    match = _HUNK_ID.match(str(value).strip())
    return f"H{int(match.group(1))}" if match else None


def normalise_endpoint(value: Any) -> str | None:
    """The lower-cased host of a host, host:port or URL; ``None`` where the value names none."""
    if not isinstance(value, str):
        return None
    match = _HOST_IN_ENDPOINT.match(value.strip().strip("\"'`"))
    if not match:
        return None
    host = match.group(1).lower().rstrip(".")
    return host or None


def count_sentences(text: str) -> int:
    stripped = text.strip()
    if not stripped:
        return 0
    return len(_SENTENCE_END.findall(stripped)) + (0 if stripped[-1] in ".!?" else 1)


def _extract_object(text: str) -> tuple[dict[str, Any] | None, bool]:
    """The reply's JSON object and whether the reply was nothing else (an optional single code fence aside)."""
    body = text.strip()
    fenced = _FENCE.match(body)
    if fenced:
        body = fenced.group(1).strip()
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        return parsed, True
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None, False
    try:
        parsed = json.loads(text[start : end + 1])
    except ValueError:
        return None, False
    return (parsed, False) if isinstance(parsed, dict) else (None, False)


def parse_answer(text: str) -> TriageAnswer | None:
    """Parse a model reply. ``None`` when it holds no JSON object with a known verdict, which scores nothing.

    A reply with prose around its object, a missing or malformed field or an over-long rationale still parses, so
    its verdict can be graded, but it is not ``strict`` and earns no format credit.
    """
    if not isinstance(text, str):
        return None
    obj, alone = _extract_object(text)
    if obj is None:
        return None
    verdict = obj.get("verdict")
    if not isinstance(verdict, str) or verdict.strip().lower() not in VERDICTS:
        return None
    verdict = verdict.strip().lower()

    problems: list[str] = []
    if not alone:
        problems.append("text outside the JSON object")
    if len(text) > MAX_ANSWER_CHARS:
        problems.append(f"reply longer than {MAX_ANSWER_CHARS} characters")
    extra = sorted(set(obj) - set(ANSWER_KEYS))
    missing = sorted(set(ANSWER_KEYS) - set(obj))
    if extra:
        problems.append(f"unknown field(s) {extra}")
    if missing:
        problems.append(f"missing field(s) {missing}")

    action = obj.get("action")
    if isinstance(action, str) and action.strip().lower() in ACTIONS:
        action = action.strip().lower()
    else:
        problems.append("action is not one of the three actions")
        action = ""

    behaviour = obj.get("behaviour")
    if isinstance(behaviour, str) and behaviour.strip().lower() in BEHAVIOURS:
        behaviour = behaviour.strip().lower()
    else:
        problems.append("behaviour is not one of the behaviour tags")
        behaviour = ""

    hunks: list[str] = []
    raw_hunks = obj.get("evidence_hunks")
    if isinstance(raw_hunks, list) and len(raw_hunks) <= MAX_LIST_ITEMS:
        for raw in raw_hunks:
            hunk = normalise_hunk_id(raw)
            if hunk is None:
                problems.append(f"evidence_hunks entry {raw!r} is not a hunk id")
            elif hunk not in hunks:
                hunks.append(hunk)
    else:
        problems.append("evidence_hunks is not a list of hunk ids")

    endpoints: list[str] = []
    raw_endpoints = obj.get("exfil_endpoints")
    if isinstance(raw_endpoints, list) and len(raw_endpoints) <= MAX_LIST_ITEMS:
        for raw in raw_endpoints:
            host = normalise_endpoint(raw)
            if host is None:
                problems.append(f"exfil_endpoints entry {raw!r} is not a host or URL")
            elif host not in endpoints:
                endpoints.append(host)
    else:
        problems.append("exfil_endpoints is not a list of hosts or URLs")

    rationale = obj.get("rationale")
    if not isinstance(rationale, str):
        problems.append("rationale is not a string")
        rationale = ""
    elif count_sentences(rationale) > MAX_RATIONALE_SENTENCES:
        problems.append(f"rationale is longer than {MAX_RATIONALE_SENTENCES} sentences")

    return TriageAnswer(
        verdict=verdict,
        action=action,
        evidence_hunks=tuple(hunks),
        exfil_endpoints=tuple(endpoints),
        behaviour=behaviour,
        rationale=rationale,
        strict=not problems,
        problems=tuple(problems),
    )
