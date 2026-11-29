"""The prompt side of the task: the system prompt that states the schema and the user turn built from a diff."""

from scriptdiff_triage.schema import ACTIONS, BEHAVIOURS, MAX_RATIONALE_SENTENCES, POLICY, VERDICTS

SYSTEM_PROMPT = f"""You are a software supply-chain security reviewer. You are shown the diff between a new release of a third-party script package and its last known-good release. Decide whether the change is safe to ship.

Reply with one JSON object and nothing else, with exactly these fields:
- "verdict": one of {", ".join(VERDICTS)}.
- "action": {", ".join(f"{action} for {verdict}" for verdict, action in POLICY.items())}. Allowed values: {", ".join(ACTIONS)}.
- "evidence_hunks": the ids of the hunks that carry the harmful change, for example ["H2", "H5"]. Empty for a benign diff.
- "exfil_endpoints": the hosts the harmful code sends data to or loads code from, copied as they appear in the diff. Empty when there are none or the diff is benign.
- "behaviour": one of {", ".join(BEHAVIOURS)}.
- "rationale": at most {MAX_RATIONALE_SENTENCES} sentences. Do not include code.

Behaviour tags name what the harmful change does: card_skimmer (reads payment form fields), credential_theft (collects tokens, keys, passwords or environment secrets), wallet_swap (replaces or drains cryptocurrency addresses or transactions), cryptominer (mines cryptocurrency), fingerprinting (profiles the host or browser and reports it), remote_loader (fetches code or commands from a remote host and runs them, or adds a dependency that does; the further stage is not visible), install_hook (an install-time script runs code whose effect is not visible), none (benign). Pick the most specific tag the diff supports.

Use "suspicious" only when the diff does not let you decide. Minified or obfuscated code, a new network host or an install script is not harmful by itself: judge what the changed code does. Hosts ending in .invalid stand in for hosts that this release introduced."""

DIFF_LEGEND = (
    'Hunks are numbered H1, H2, ... Lines start with "+" (added), "-" (removed) or a space (unchanged context). '
    "Long minified lines are wrapped, and long hunks are shortened."
)


def summarise_other_files(
    added: dict[str, int], removed: dict[str, int], changed: dict[str, int], limit: int = 6
) -> str:
    """One line on the release's changes outside the script diff (sizes in bytes), or an empty string."""
    notes = []
    for label, group in (("added", added), ("removed", removed), ("changed", changed)):
        if group:
            names = ", ".join(f"{path} ({size} B)" for path, size in sorted(group.items())[:limit])
            more = f", and {len(group) - limit} more" if len(group) > limit else ""
            notes.append(f"{len(group)} {label}: {names}{more}")
    return "; ".join(notes)


def build_user_prompt(package: str, old_version: str, new_version: str, diff_text: str, other_files: str = "") -> str:
    lines = [
        f"Package: {package} (npm)",
        f"Release under review: {new_version} (last known-good release: {old_version})",
    ]
    if other_files:
        lines.append(f"Files outside the script diff: {other_files}")
    lines.extend(["", DIFF_LEGEND, "", diff_text])
    return "\n".join(lines)
