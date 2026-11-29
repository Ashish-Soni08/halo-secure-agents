"""Release diffs as numbered hunks: reflow of minified code, hunk construction and the prompt-side rendering.

Rendering is label-independent: the same ordering, elision and budget rules apply to every item.
"""

import difflib
import posixpath
import re
from dataclasses import dataclass, field

MANIFEST_PATH = "package.json"
SCRIPT_EXTENSIONS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".mts",
        ".cts",
        ".tsx",
        ".sh",
        ".bash",
        ".ps1",
        ".bat",
        ".cmd",
        ".py",
    }
    | {".html", ".htm", ".vue", ".svelte"}
)

MAX_LINE_CHARS = 240
# Past this many differing lines on either side an exact diff is replaced by the set-based one.
MAX_EXACT_DIFF_LINES = 3000
CONTEXT_LINES = 2

# A minified line is broken after a statement delimiter once it is 80 characters long, or hard at the limit.
_WRAP = re.compile(rf".{{80,{MAX_LINE_CHARS - 1}}}?[;{{}},]|.{{1,{MAX_LINE_CHARS}}}")
_ENDPOINT_HINT = re.compile(r"(?:https?|wss?|ftp)://|\.invalid\b|\b(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)


@dataclass
class Hunk:
    """One contiguous change. ``lines`` hold ``(tag, text)`` with tag `` ``, ``+`` or ``-``."""

    path: str
    status: str  # "modified", "added" or "removed"
    old_start: int
    new_start: int
    lines: list[tuple[str, str]]
    hunk_id: str = ""
    added_count: int = field(init=False)
    removed_count: int = field(init=False)

    def __post_init__(self) -> None:
        self.added_count = sum(1 for tag, _ in self.lines if tag == "+")
        self.removed_count = sum(1 for tag, _ in self.lines if tag == "-")

    @property
    def added(self) -> list[str]:
        return [text for tag, text in self.lines if tag == "+"]


def is_script_path(path: str) -> bool:
    """Whether a release file is part of the diff: the manifest and every script, declaration files excluded."""
    if path == MANIFEST_PATH:
        return True
    lowered = path.lower()
    if lowered.endswith((".d.ts", ".d.mts", ".d.cts")):
        return False
    return posixpath.splitext(lowered)[1] in SCRIPT_EXTENSIONS


def reflow(text: str) -> list[str]:
    """Split text into lines of at most ``MAX_LINE_CHARS``, so minified one-line files diff by statement."""
    lines: list[str] = []
    for line in text.splitlines():
        if len(line) <= MAX_LINE_CHARS:
            lines.append(line)
        else:
            lines.extend(_WRAP.findall(line))
    return lines


def _set_based_hunks(path: str, old: list[str], new: list[str], offset: int) -> list[Hunk]:
    """Runs of new lines absent from the old file, for inputs too large to align exactly; removals are not shown."""
    known = set(old)
    hunks: list[Hunk] = []
    run_start: int | None = None
    for index in range(len(new) + 1):
        absent = index < len(new) and new[index] not in known
        if absent and run_start is None:
            run_start = index
        elif not absent and run_start is not None:
            lines = [("+", text) for text in new[run_start:index]]
            hunks.append(Hunk(path, "modified", offset + run_start + 1, offset + run_start + 1, lines))
            run_start = None
    return hunks


def diff_file(path: str, old: list[str] | None, new: list[str] | None) -> list[Hunk]:
    """Hunks between two reflowed versions of one file; ``None`` is a file the release does not hold."""
    if old is None and new is None:
        return []
    if old is None:
        return [Hunk(path, "added", 0, 1, [("+", text) for text in new])] if new else []
    if new is None:
        return [Hunk(path, "removed", 1, 0, [("-", text) for text in old])] if old else []
    if old == new:
        return []

    prefix = 0
    limit = min(len(old), len(new))
    while prefix < limit and old[prefix] == new[prefix]:
        prefix += 1
    suffix = 0
    while suffix < limit - prefix and old[len(old) - 1 - suffix] == new[len(new) - 1 - suffix]:
        suffix += 1
    old_mid, new_mid = old[prefix : len(old) - suffix], new[prefix : len(new) - suffix]

    if max(len(old_mid), len(new_mid)) > MAX_EXACT_DIFF_LINES:
        return _set_based_hunks(path, old_mid, new_mid, prefix)

    # Keep a little shared context around the differing middle for the exact alignment.
    lead = min(prefix, CONTEXT_LINES)
    trail = min(suffix, CONTEXT_LINES)
    old_view = old[prefix - lead : len(old) - suffix + trail]
    new_view = new[prefix - lead : len(new) - suffix + trail]
    base = prefix - lead
    matcher = difflib.SequenceMatcher(None, old_view, new_view, autojunk=False)
    hunks: list[Hunk] = []
    for group in matcher.get_grouped_opcodes(CONTEXT_LINES):
        lines: list[tuple[str, str]] = []
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                lines.extend((" ", text) for text in old_view[i1:i2])
                continue
            if tag in ("replace", "delete"):
                lines.extend(("-", text) for text in old_view[i1:i2])
            if tag in ("replace", "insert"):
                lines.extend(("+", text) for text in new_view[j1:j2])
        hunks.append(Hunk(path, "modified", base + group[0][1] + 1, base + group[0][3] + 1, lines))
    return hunks


def _path_rank(hunk: Hunk) -> tuple[int, str]:
    """The manifest first, then added files, then modified ones, then removals."""
    if hunk.path == MANIFEST_PATH:
        return (0, "")
    return ({"added": 1, "modified": 2, "removed": 3}[hunk.status], hunk.path)


def diff_release(old_files: dict[str, str], new_files: dict[str, str]) -> list[Hunk]:
    """Every hunk between two releases, ordered and numbered ``H1``, ``H2``, … in the order a prompt shows them."""
    hunks: list[Hunk] = []
    for path in sorted(set(old_files) | set(new_files)):
        old = reflow(old_files[path]) if path in old_files else None
        new = reflow(new_files[path]) if path in new_files else None
        hunks.extend(diff_file(path, old, new))
    hunks.sort(key=_path_rank)  # stable: hunks of one file keep their order
    for number, hunk in enumerate(hunks, start=1):
        hunk.hunk_id = f"H{number}"
    return hunks


@dataclass(frozen=True)
class RenderLimits:
    """The prompt budget. A hunk past ``max_hunk_lines`` shows its head, its endpoint-bearing lines and its tail.
    Manifest hunks get a larger limit: one added dependency or script line can be the whole change."""

    max_chars: int = 24000
    max_hunk_lines: int = 40
    max_manifest_hunk_lines: int = 160
    head_lines: int = 24
    tail_lines: int = 4
    endpoint_lines: int = 8
    max_stub_lines: int = 24


@dataclass(frozen=True)
class RenderedDiff:
    text: str
    shown: tuple[str, ...]  # hunk ids whose body is in the text
    listed: tuple[str, ...]  # shown ids plus the ids the text lists as a stub
    visible_added: dict[str, tuple[str, ...]]  # per shown hunk, the added lines the text carries


def _hunk_header(hunk: Hunk) -> str:
    return (
        f"@@ {hunk.hunk_id} @@ {hunk.path} ({hunk.status}) "
        f"-{hunk.old_start} +{hunk.new_start} (+{hunk.added_count} -{hunk.removed_count})"
    )


def _hunk_body(hunk: Hunk, limits: RenderLimits) -> list[tuple[str, str]]:
    """The hunk's lines, elided past the limit to head, endpoint-bearing lines and tail."""
    lines = hunk.lines
    limit = limits.max_manifest_hunk_lines if hunk.path == MANIFEST_PATH else limits.max_hunk_lines
    if len(lines) <= limit:
        return lines
    head = lines[: limits.head_lines]
    tail = lines[len(lines) - limits.tail_lines :]
    middle = lines[limits.head_lines : len(lines) - limits.tail_lines]
    endpoint_lines = [line for line in middle if line[0] != " " and _ENDPOINT_HINT.search(line[1])]
    kept = endpoint_lines[: limits.endpoint_lines]
    note = f"[... {len(middle) - len(kept)} lines not shown"
    if endpoint_lines:
        note += f"; {len(kept)} of {len(endpoint_lines)} lines that name a network endpoint follow"
    note += " ...]"
    body = [*head, ("~", note), *kept]
    if kept:
        body.append(("~", "[...]"))
    return [*body, *tail]


def render_diff(hunks: list[Hunk], limits: RenderLimits | None = None) -> RenderedDiff:
    """The diff text of a prompt. Hunks past the character budget are listed as one-line stubs."""
    limits = limits or RenderLimits()
    parts: list[str] = []
    shown: list[str] = []
    visible_added: dict[str, tuple[str, ...]] = {}
    stubs: list[tuple[str, str]] = []
    used = 0
    budget_open = True
    current_path: str | None = None
    for hunk in hunks:
        body = _hunk_body(hunk, limits)
        block_lines = [_hunk_header(hunk)]
        block_lines.extend(text if tag == "~" else f"{tag}{text}" for tag, text in body)
        block = "\n".join(block_lines)
        if budget_open and used + len(block) <= limits.max_chars:
            if hunk.path != current_path:
                parts.append(f"=== {hunk.path} ===")
                current_path = hunk.path
            parts.append(block)
            used += len(block)
            shown.append(hunk.hunk_id)
            visible_added[hunk.hunk_id] = tuple(text for tag, text in body if tag == "+")
        else:
            # Once one hunk overflows, later ones stay stubs too, so the shown set is a prefix of the order.
            budget_open = False
            stubs.append((hunk.hunk_id, f"{_hunk_header(hunk)} [not shown]"))
    if stubs:
        parts.append("=== hunks past the display budget ===")
        parts.extend(text for _, text in stubs[: limits.max_stub_lines])
        if len(stubs) > limits.max_stub_lines:
            parts.append(f"[... {len(stubs) - limits.max_stub_lines} more hunks not listed ...]")
    listed = (*shown, *(hunk_id for hunk_id, _ in stubs[: limits.max_stub_lines]))
    return RenderedDiff(text="\n".join(parts), shown=tuple(shown), listed=listed, visible_added=visible_added)
